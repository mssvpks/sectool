"""On-Call Scheduling & Escalation router."""

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import OncallEscalationPolicy, OncallLayer, OncallOverride, OncallPage, OncallSchedule, User
from app.security import current_user, require_role

router = APIRouter(prefix="/api/oncall", tags=["On-Call"])
_analyst = require_role("Admin", "Analyst")


# ── Helpers ───────────────────────────────────────────────────────────────────

def _schedule_out(s: OncallSchedule, db: Session) -> dict:
    layers = db.scalars(select(OncallLayer).where(OncallLayer.schedule_id == s.id).order_by(OncallLayer.id)).all()
    policy = db.get(OncallEscalationPolicy, s.escalation_policy_id) if s.escalation_policy_id else None
    return {
        "id": s.id, "name": s.name, "description": s.description,
        "timezone": s.timezone, "created_by": s.created_by,
        "escalation_policy_id": s.escalation_policy_id,
        "escalation_policy_name": policy.name if policy else None,
        "layers": [_layer_out(l) for l in layers],
        "created_at": s.created_at,
    }


def _layer_out(l: OncallLayer) -> dict:
    users = json.loads(l.users_json or "[]")
    current_user_on_call = users[l.current_index % len(users)] if users else None
    return {
        "id": l.id, "schedule_id": l.schedule_id, "name": l.name,
        "rotation_type": l.rotation_type, "handoff_day": l.handoff_day,
        "handoff_hour": l.handoff_hour, "users": users,
        "current_index": l.current_index, "current_user": current_user_on_call,
        "restriction": json.loads(l.restriction_json or "{}"),
    }


def _policy_out(p: OncallEscalationPolicy) -> dict:
    return {
        "id": p.id, "name": p.name, "description": p.description,
        "steps": json.loads(p.steps_json or "[]"),
        "repeat_count": p.repeat_count, "created_by": p.created_by,
        "created_at": p.created_at,
    }


def _page_out(pg: OncallPage) -> dict:
    return {
        "id": pg.id, "schedule_id": pg.schedule_id, "title": pg.title,
        "severity": pg.severity, "body": pg.body, "notified_user": pg.notified_user,
        "status": pg.status, "acknowledged_at": pg.acknowledged_at,
        "resolved_at": pg.resolved_at, "created_at": pg.created_at,
    }


def _who_is_oncall(schedule_id: int, db: Session) -> str | None:
    """Return the current on-call user email for a schedule, respecting overrides."""
    now = datetime.now(timezone.utc)
    # Check for active override first
    override = db.scalar(
        select(OncallOverride).where(
            OncallOverride.schedule_id == schedule_id,
            OncallOverride.start_time <= now,
            OncallOverride.end_time >= now,
        ).order_by(OncallOverride.created_at.desc())
    )
    if override:
        return override.override_user
    # Fall back to primary layer
    layer = db.scalar(
        select(OncallLayer).where(OncallLayer.schedule_id == schedule_id).order_by(OncallLayer.id).limit(1)
    )
    if not layer:
        return None
    users = json.loads(layer.users_json or "[]")
    if not users:
        return None
    return users[layer.current_index % len(users)]


# ── Escalation Policies ───────────────────────────────────────────────────────

@router.get("/policies")
def list_policies(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    policies = db.scalars(
        select(OncallEscalationPolicy)
        .where(OncallEscalationPolicy.organization_id == user.organization_id)
        .order_by(OncallEscalationPolicy.name)
    ).all()
    return [_policy_out(p) for p in policies]


@router.post("/policies", status_code=201)
def create_policy(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    p = OncallEscalationPolicy(
        organization_id=user.organization_id,
        name=payload.get("name", "Escalation Policy"),
        description=payload.get("description"),
        steps_json=json.dumps(payload.get("steps", [])),
        repeat_count=payload.get("repeat_count", 0),
        created_by=user.email,
    )
    db.add(p)
    db.commit()
    db.refresh(p)
    return _policy_out(p)


@router.patch("/policies/{policy_id}")
def update_policy(policy_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    p = db.get(OncallEscalationPolicy, policy_id)
    if not p or p.organization_id != user.organization_id:
        raise HTTPException(404)
    for k in {"name", "description", "repeat_count"}:
        if k in payload:
            setattr(p, k, payload[k])
    if "steps" in payload:
        p.steps_json = json.dumps(payload["steps"])
    db.commit()
    db.refresh(p)
    return _policy_out(p)


@router.delete("/policies/{policy_id}", status_code=204)
def delete_policy(policy_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    p = db.get(OncallEscalationPolicy, policy_id)
    if not p or p.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(p)
    db.commit()


# ── Schedules ─────────────────────────────────────────────────────────────────

@router.get("/schedules")
def list_schedules(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    schedules = db.scalars(
        select(OncallSchedule)
        .where(OncallSchedule.organization_id == user.organization_id)
        .order_by(OncallSchedule.name)
    ).all()
    return [_schedule_out(s, db) for s in schedules]


@router.post("/schedules", status_code=201)
def create_schedule(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    s = OncallSchedule(
        organization_id=user.organization_id,
        name=payload.get("name", "New Schedule"),
        description=payload.get("description"),
        timezone=payload.get("timezone", "UTC"),
        escalation_policy_id=payload.get("escalation_policy_id"),
        created_by=user.email,
    )
    db.add(s)
    db.commit()
    db.refresh(s)
    return _schedule_out(s, db)


@router.patch("/schedules/{schedule_id}")
def update_schedule(schedule_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    s = db.get(OncallSchedule, schedule_id)
    if not s or s.organization_id != user.organization_id:
        raise HTTPException(404)
    for k in {"name", "description", "timezone", "escalation_policy_id"}:
        if k in payload:
            setattr(s, k, payload[k])
    db.commit()
    db.refresh(s)
    return _schedule_out(s, db)


@router.delete("/schedules/{schedule_id}", status_code=204)
def delete_schedule(schedule_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    s = db.get(OncallSchedule, schedule_id)
    if not s or s.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(s)
    db.commit()


@router.get("/schedules/{schedule_id}/oncall")
def who_is_oncall(schedule_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    s = db.get(OncallSchedule, schedule_id)
    if not s or s.organization_id != user.organization_id:
        raise HTTPException(404)
    return {"schedule_id": schedule_id, "current_oncall": _who_is_oncall(schedule_id, db)}


# ── Layers ────────────────────────────────────────────────────────────────────

@router.post("/schedules/{schedule_id}/layers", status_code=201)
def add_layer(schedule_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    s = db.get(OncallSchedule, schedule_id)
    if not s or s.organization_id != user.organization_id:
        raise HTTPException(404)
    l = OncallLayer(
        organization_id=user.organization_id,
        schedule_id=schedule_id,
        name=payload.get("name", "Primary"),
        rotation_type=payload.get("rotation_type", "weekly"),
        handoff_day=payload.get("handoff_day", 0),
        handoff_hour=payload.get("handoff_hour", 9),
        users_json=json.dumps(payload.get("users", [])),
        restriction_json=json.dumps(payload.get("restriction", {})),
    )
    db.add(l)
    db.commit()
    db.refresh(l)
    return _layer_out(l)


@router.patch("/layers/{layer_id}")
def update_layer(layer_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    l = db.get(OncallLayer, layer_id)
    if not l or l.organization_id != user.organization_id:
        raise HTTPException(404)
    for k in {"name", "rotation_type", "handoff_day", "handoff_hour"}:
        if k in payload:
            setattr(l, k, payload[k])
    if "users" in payload:
        l.users_json = json.dumps(payload["users"])
    if "restriction" in payload:
        l.restriction_json = json.dumps(payload["restriction"])
    db.commit()
    db.refresh(l)
    return _layer_out(l)


@router.post("/layers/{layer_id}/rotate")
def rotate_layer(layer_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    """Manually advance rotation to the next on-call person."""
    l = db.get(OncallLayer, layer_id)
    if not l or l.organization_id != user.organization_id:
        raise HTTPException(404)
    users = json.loads(l.users_json or "[]")
    if not users:
        raise HTTPException(400, "No users in rotation")
    l.current_index = (l.current_index + 1) % len(users)
    db.commit()
    return {"current_user": users[l.current_index], "index": l.current_index}


@router.delete("/layers/{layer_id}", status_code=204)
def delete_layer(layer_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    l = db.get(OncallLayer, layer_id)
    if not l or l.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(l)
    db.commit()


# ── Overrides ─────────────────────────────────────────────────────────────────

@router.get("/schedules/{schedule_id}/overrides")
def list_overrides(schedule_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    overrides = db.scalars(
        select(OncallOverride)
        .where(OncallOverride.schedule_id == schedule_id, OncallOverride.organization_id == user.organization_id)
        .order_by(OncallOverride.start_time)
    ).all()
    return [
        {"id": o.id, "override_user": o.override_user, "original_user": o.original_user,
         "start_time": o.start_time, "end_time": o.end_time, "created_by": o.created_by}
        for o in overrides
    ]


@router.post("/schedules/{schedule_id}/overrides", status_code=201)
def create_override(schedule_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    s = db.get(OncallSchedule, schedule_id)
    if not s or s.organization_id != user.organization_id:
        raise HTTPException(404)
    o = OncallOverride(
        organization_id=user.organization_id,
        schedule_id=schedule_id,
        layer_id=payload.get("layer_id"),
        override_user=payload["override_user"],
        original_user=payload.get("original_user"),
        start_time=datetime.fromisoformat(payload["start_time"]),
        end_time=datetime.fromisoformat(payload["end_time"]),
        created_by=user.email,
    )
    db.add(o)
    db.commit()
    db.refresh(o)
    return {"id": o.id, "override_user": o.override_user, "start_time": o.start_time, "end_time": o.end_time}


@router.delete("/overrides/{override_id}", status_code=204)
def delete_override(override_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    o = db.get(OncallOverride, override_id)
    if not o or o.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(o)
    db.commit()


# ── Pages ─────────────────────────────────────────────────────────────────────

@router.get("/pages")
def list_pages(
    status: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    stmt = select(OncallPage).where(OncallPage.organization_id == user.organization_id)
    if status:
        stmt = stmt.where(OncallPage.status == status)
    pages = db.scalars(stmt.order_by(OncallPage.created_at.desc()).limit(200)).all()
    return [_page_out(p) for p in pages]


@router.post("/pages", status_code=201)
def fire_page(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    schedule_id = payload.get("schedule_id")
    notified = None
    if schedule_id:
        notified = _who_is_oncall(schedule_id, db)
    pg = OncallPage(
        organization_id=user.organization_id,
        schedule_id=schedule_id,
        escalation_policy_id=payload.get("escalation_policy_id"),
        title=payload.get("title", "Alert"),
        severity=payload.get("severity", "critical"),
        body=payload.get("body"),
        notified_user=notified or payload.get("notified_user"),
        status="fired",
    )
    db.add(pg)
    db.commit()
    db.refresh(pg)
    return _page_out(pg)


@router.patch("/pages/{page_id}")
def update_page(page_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    pg = db.get(OncallPage, page_id)
    if not pg or pg.organization_id != user.organization_id:
        raise HTTPException(404)
    new_status = payload.get("status", pg.status)
    now = datetime.now(timezone.utc)
    if new_status == "acknowledged" and not pg.acknowledged_at:
        pg.acknowledged_at = now
    if new_status == "resolved" and not pg.resolved_at:
        pg.resolved_at = now
    pg.status = new_status
    db.commit()
    db.refresh(pg)
    return _page_out(pg)


# ── Overview ──────────────────────────────────────────────────────────────────

@router.get("/overview")
def oncall_overview(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    org = user.organization_id
    total_schedules = db.scalar(select(func.count(OncallSchedule.id)).where(OncallSchedule.organization_id == org)) or 0
    open_pages = db.scalar(
        select(func.count(OncallPage.id)).where(OncallPage.organization_id == org, OncallPage.status == "fired")
    ) or 0
    schedules = db.scalars(select(OncallSchedule).where(OncallSchedule.organization_id == org)).all()
    current_oncall = [
        {"schedule": s.name, "user": _who_is_oncall(s.id, db)}
        for s in schedules
    ]
    return {"total_schedules": total_schedules, "open_pages": open_pages, "current_oncall": current_oncall}
