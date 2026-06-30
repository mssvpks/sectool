"""Error Tracking router — Sentry-style error grouping and fingerprinting."""

import hashlib
import json
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ErrorEvent, ErrorGroup, User
from app.security import current_user, require_role

router = APIRouter(prefix="/api/errors", tags=["Error Tracking"])
_analyst = require_role("Admin", "Analyst")


def _fingerprint(exception_type: str, culprit: str | None) -> str:
    raw = f"{exception_type}:{culprit or ''}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _group_out(g: ErrorGroup) -> dict:
    return {
        "id": g.id, "fingerprint": g.fingerprint, "title": g.title,
        "culprit": g.culprit, "platform": g.platform,
        "service_name": g.service_name, "environment": g.environment,
        "status": g.status, "times_seen": g.times_seen,
        "first_seen": g.first_seen, "last_seen": g.last_seen,
        "assigned_to": g.assigned_to,
        "tags": json.loads(g.tags_json or "{}"),
    }


def _event_out(e: ErrorEvent) -> dict:
    return {
        "id": e.id, "group_id": e.group_id, "message": e.message,
        "stack_trace": e.stack_trace, "exception_type": e.exception_type,
        "service_name": e.service_name, "environment": e.environment,
        "release": e.release, "user_id": e.user_id, "request_url": e.request_url,
        "tags": json.loads(e.tags_json or "{}"),
        "timestamp": e.timestamp,
    }


# ── Ingest (called by SDK / agents) ──────────────────────────────────────────

@router.post("/ingest", status_code=201)
async def ingest_error(request: Request, db: Session = Depends(get_db)):
    """
    Public ingest endpoint — requires X-SecTool-App-Id header matching an org.
    Falls back to first org if header absent (dev mode).
    """
    from app.models import Organization
    app_id = request.headers.get("X-SecTool-App-Id")
    # In production, resolve org from app_id via Integration table; here use org_id=1 as default
    org_id = 1
    if app_id:
        from app.models import Integration
        intg = db.scalar(
            select(Integration).where(
                Integration.integration_type.in_(["rum", "error_tracking"]),
                Integration.config_json.contains(app_id),
            )
        )
        if intg:
            org_id = intg.organization_id

    payload = await request.json()
    exc_type = payload.get("exception_type", payload.get("type", "Error"))
    culprit = payload.get("culprit") or payload.get("function") or payload.get("filename")
    fp = _fingerprint(exc_type, culprit)
    message = payload.get("message", payload.get("title", exc_type))
    service = payload.get("service_name") or payload.get("service") or "unknown"
    env = payload.get("environment", "production")

    # Find or create group
    group = db.scalar(
        select(ErrorGroup).where(ErrorGroup.organization_id == org_id, ErrorGroup.fingerprint == fp)
    )
    now = datetime.now(timezone.utc)
    if group:
        group.times_seen += 1
        group.last_seen = now
        if group.status == "resolved":
            group.status = "unresolved"
    else:
        group = ErrorGroup(
            organization_id=org_id,
            fingerprint=fp,
            title=message[:500],
            culprit=culprit,
            platform=payload.get("platform", "python"),
            service_name=service,
            environment=env,
            status="unresolved",
            times_seen=1,
            tags_json=json.dumps(payload.get("tags", {})),
        )
        db.add(group)
        db.flush()

    event = ErrorEvent(
        organization_id=org_id,
        group_id=group.id,
        message=message,
        stack_trace=payload.get("stack_trace") or payload.get("stacktrace"),
        exception_type=exc_type,
        service_name=service,
        environment=env,
        release=payload.get("release"),
        user_id=str(payload.get("user_id") or payload.get("user") or ""),
        request_url=payload.get("request_url") or payload.get("url"),
        tags_json=json.dumps(payload.get("tags", {})),
    )
    db.add(event)
    db.commit()
    return {"group_id": group.id, "event_id": event.id, "fingerprint": fp}


# ── Error Groups ──────────────────────────────────────────────────────────────

@router.get("/groups")
def list_groups(
    status: str | None = None,
    service_name: str | None = None,
    environment: str | None = None,
    limit: int = 100,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    stmt = select(ErrorGroup).where(ErrorGroup.organization_id == user.organization_id)
    if status:
        stmt = stmt.where(ErrorGroup.status == status)
    if service_name:
        stmt = stmt.where(ErrorGroup.service_name == service_name)
    if environment:
        stmt = stmt.where(ErrorGroup.environment == environment)
    groups = db.scalars(stmt.order_by(desc(ErrorGroup.last_seen)).limit(limit)).all()
    return [_group_out(g) for g in groups]


@router.get("/groups/{group_id}")
def get_group(group_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    g = db.get(ErrorGroup, group_id)
    if not g or g.organization_id != user.organization_id:
        raise HTTPException(404)
    events = db.scalars(
        select(ErrorEvent).where(ErrorEvent.group_id == group_id).order_by(desc(ErrorEvent.timestamp)).limit(20)
    ).all()
    return {**_group_out(g), "recent_events": [_event_out(e) for e in events]}


@router.patch("/groups/{group_id}")
def update_group(group_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    g = db.get(ErrorGroup, group_id)
    if not g or g.organization_id != user.organization_id:
        raise HTTPException(404)
    for k in {"status", "assigned_to"}:
        if k in payload:
            setattr(g, k, payload[k])
    db.commit()
    db.refresh(g)
    return _group_out(g)


@router.post("/groups/bulk-update")
def bulk_update_groups(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    """Bulk resolve/ignore a list of group IDs."""
    ids = payload.get("ids", [])
    new_status = payload.get("status", "resolved")
    groups = db.scalars(
        select(ErrorGroup).where(ErrorGroup.organization_id == user.organization_id, ErrorGroup.id.in_(ids))
    ).all()
    for g in groups:
        g.status = new_status
    db.commit()
    return {"updated": len(groups)}


# ── Error Stats ───────────────────────────────────────────────────────────────

@router.get("/stats")
def error_stats(hours: int = 24, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    org = user.organization_id
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    total_groups = db.scalar(select(func.count(ErrorGroup.id)).where(ErrorGroup.organization_id == org)) or 0
    unresolved = db.scalar(
        select(func.count(ErrorGroup.id)).where(ErrorGroup.organization_id == org, ErrorGroup.status == "unresolved")
    ) or 0
    recent_events = db.scalar(
        select(func.count(ErrorEvent.id)).where(
            ErrorEvent.organization_id == org, ErrorEvent.timestamp >= since
        )
    ) or 0

    by_service = {
        row[0]: row[1]
        for row in db.execute(
            select(ErrorGroup.service_name, func.count(ErrorGroup.id))
            .where(ErrorGroup.organization_id == org, ErrorGroup.status == "unresolved")
            .group_by(ErrorGroup.service_name)
        )
    }

    top_groups = db.scalars(
        select(ErrorGroup)
        .where(ErrorGroup.organization_id == org, ErrorGroup.status == "unresolved")
        .order_by(desc(ErrorGroup.times_seen))
        .limit(5)
    ).all()

    return {
        "total_groups": total_groups,
        "unresolved": unresolved,
        "recent_events": recent_events,
        "by_service": by_service,
        "top_groups": [_group_out(g) for g in top_groups],
    }
