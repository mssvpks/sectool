"""Phase 2 — Vulnerability Management routes under /api/vuln."""
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import desc, func, select
from sqlalchemy.sql.expression import literal
from sqlalchemy.orm import Session

from app import nvd_service
from app.database import get_db
from app.models import Asset, Finding, VulnComment, VulnException
from app.nvd_service import compute_due_date, compute_risk_score, sla_status
from app.security import current_user, require_role
from app.models import User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/vuln", tags=["Vulnerability Management"])


# ── helpers ───────────────────────────────────────────────────────────────────

def _finding_out(f: Finding, asset: Asset | None, cve_detail: dict | None = None) -> dict:
    due = f.due_date
    return {
        "id": f.id,
        "asset_id": f.asset_id,
        "asset_hostname": asset.hostname if asset else None,
        "asset_criticality": asset.criticality if asset else None,
        "asset_environment": asset.environment if asset else None,
        "cve": f.cve,
        "package_name": f.package_name,
        "severity": f.severity,
        "cvss": f.cvss,
        "status": f.status,
        "description": f.description,
        "detected_at": f.detected_at,
        "assigned_to": f.assigned_to,
        "due_date": due,
        "risk_score": f.risk_score,
        "remediation_notes": f.remediation_notes,
        "remediated_at": f.remediated_at,
        "verified_at": f.verified_at,
        "sla_status": sla_status(due),
        "cve_detail": cve_detail,
    }


def _enrich(f: Finding, db: Session) -> dict:
    asset = db.get(Asset, f.asset_id)
    cve_detail = nvd_service.get_cve(f.cve, db)
    return _finding_out(f, asset, cve_detail)


# ── findings list ─────────────────────────────────────────────────────────────

@router.get("/findings")
def list_findings(
    severity: str | None = None,
    status: str | None = None,
    assigned_to: str | None = None,
    sla: str | None = None,
    limit: int = 100,
    skip: int = 0,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    stmt = (
        select(Finding, Asset)
        .join(Asset, Finding.asset_id == Asset.id)
        .where(Asset.organization_id == user.organization_id)
    )
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if status:
        stmt = stmt.where(Finding.status == status)
    if assigned_to:
        stmt = stmt.where(Finding.assigned_to == assigned_to)

    stmt = stmt.order_by(desc(func.coalesce(Finding.risk_score, -1)), desc(Finding.cvss)).offset(skip).limit(limit)
    rows = db.execute(stmt).all()

    results = [_finding_out(f, a) for f, a in rows]

    if sla:
        results = [r for r in results if r["sla_status"] == sla]
    return results


# ── single finding ────────────────────────────────────────────────────────────

@router.get("/findings/{finding_id}")
def get_finding(finding_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    asset = db.get(Asset, f.asset_id)
    if not asset or asset.organization_id != user.organization_id:
        raise HTTPException(403, "Access denied")
    return _enrich(f, db)


# ── update lifecycle ──────────────────────────────────────────────────────────

@router.patch("/findings/{finding_id}")
def update_finding(
    finding_id: int,
    payload: dict,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    asset = db.get(Asset, f.asset_id)
    if not asset or asset.organization_id != user.organization_id:
        raise HTTPException(403, "Access denied")

    allowed = {"status", "assigned_to", "due_date", "remediation_notes"}
    for field in allowed & payload.keys():
        val = payload[field]
        if field == "due_date" and isinstance(val, str):
            val = datetime.fromisoformat(val)
        setattr(f, field, val)

    now = datetime.now(timezone.utc)
    new_status = payload.get("status", f.status)
    if new_status == "Remediated" and f.remediated_at is None:
        f.remediated_at = now
    if new_status == "Verified" and f.verified_at is None:
        f.verified_at = now

    db.commit()
    db.refresh(f)
    return _finding_out(f, asset)


# ── comments ──────────────────────────────────────────────────────────────────

@router.get("/findings/{finding_id}/comments")
def list_comments(finding_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    rows = db.scalars(
        select(VulnComment).where(VulnComment.finding_id == finding_id).order_by(VulnComment.created_at)
    ).all()
    return [{"id": c.id, "author_email": c.author_email, "body": c.body, "created_at": c.created_at} for c in rows]


@router.post("/findings/{finding_id}/comments", status_code=201)
def add_comment(
    finding_id: int,
    payload: dict,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    body = payload.get("body", "").strip()
    if not body:
        raise HTTPException(400, "body is required")
    c = VulnComment(finding_id=finding_id, author_email=user.email, body=body)
    db.add(c)
    db.commit()
    db.refresh(c)
    return {"id": c.id, "author_email": c.author_email, "body": c.body, "created_at": c.created_at}


# ── CVE lookup ────────────────────────────────────────────────────────────────

@router.get("/cve/{cve_id}")
def cve_detail(cve_id: str, db: Session = Depends(get_db), _u: User = Depends(current_user)):
    detail = nvd_service.get_cve(cve_id.upper(), db)
    if not detail:
        raise HTTPException(404, f"CVE {cve_id} not found in NVD")
    return detail


# ── dashboard stats ───────────────────────────────────────────────────────────

@router.get("/stats")
def vuln_stats(db: Session = Depends(get_db), user: User = Depends(current_user)):
    base = select(Finding).join(Asset).where(Asset.organization_id == user.organization_id)

    by_severity = {
        row[0]: row[1]
        for row in db.execute(
            select(Finding.severity, func.count(Finding.id))
            .join(Asset).where(Asset.organization_id == user.organization_id)
            .group_by(Finding.severity)
        )
    }
    by_status = {
        row[0]: row[1]
        for row in db.execute(
            select(Finding.status, func.count(Finding.id))
            .join(Asset).where(Asset.organization_id == user.organization_id)
            .group_by(Finding.status)
        )
    }

    now = datetime.now(timezone.utc)
    all_findings = db.scalars(base).all()
    overdue = sum(1 for f in all_findings if f.due_date and sla_status(f.due_date) == "overdue")
    at_risk  = sum(1 for f in all_findings if f.due_date and sla_status(f.due_date) == "at-risk")
    unassigned = sum(1 for f in all_findings if not f.assigned_to and f.status == "Open")

    top_risk = db.execute(
        select(Finding, Asset)
        .join(Asset, Finding.asset_id == Asset.id)
        .where(Asset.organization_id == user.organization_id)
        .where(Finding.status == "Open")
        .order_by(desc(func.coalesce(Finding.risk_score, -1)), desc(Finding.cvss))
        .limit(5)
    ).all()

    return {
        "by_severity": by_severity,
        "by_status": by_status,
        "sla": {"overdue": overdue, "at_risk": at_risk, "unassigned": unassigned},
        "top_risk": [
            {
                "id": f.id, "cve": f.cve, "package_name": f.package_name,
                "severity": f.severity, "cvss": f.cvss, "risk_score": f.risk_score,
                "asset_hostname": a.hostname, "status": f.status,
            }
            for f, a in top_risk
        ],
    }


# ── enrich existing findings with risk scores ─────────────────────────────────

@router.post("/enrich")
def enrich_findings(
    db: Session = Depends(get_db),
    user: User = Depends(require_role("Admin", "Analyst")),
):
    """Recompute risk scores and SLA due dates for all open findings."""
    findings = db.scalars(
        select(Finding).join(Asset).where(Asset.organization_id == user.organization_id)
    ).all()
    updated = 0
    for f in findings:
        asset = db.get(Asset, f.asset_id)
        if not asset:
            continue
        f.risk_score = compute_risk_score(f.cvss, asset.criticality, asset.environment)
        if f.due_date is None:
            f.due_date = compute_due_date(f.severity, f.detected_at)
        updated += 1
    db.commit()
    return {"updated": updated}


# ── CVE feed sync ─────────────────────────────────────────────────────────────

@router.post("/cve/sync", status_code=202)
async def sync_cve_feeds(
    background_tasks: BackgroundTasks,
    days_back: int = 7,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("Admin")),
):
    """Trigger a background NVD 2.0 CVE feed sync.

    Accepts an optional `days_back` query param (default 7) that controls how
    far back in publication date to pull.  Returns 202 immediately; the sync
    runs in the background.  Poll GET /api/vuln/cve/sync/status for progress.
    """
    from app.nvd_service import sync_nvd_feed

    if nvd_service.get_sync_status()["in_progress"]:
        raise HTTPException(409, "A CVE sync is already in progress")

    background_tasks.add_task(
        sync_nvd_feed,
        db=db,
        days_back=days_back,
        organization_id=user.organization_id,
    )
    return {
        "status": "accepted",
        "message": f"CVE feed sync started for the last {days_back} day(s). Poll /api/vuln/cve/sync/status for updates.",
    }


@router.get("/cve/sync/status")
def cve_sync_status(_u: User = Depends(current_user)):
    """Return the last CVE feed sync timestamp and counts (in-memory, resets on restart)."""
    return nvd_service.get_sync_status()


# ── Vulnerability exceptions / waivers ───────────────────────────────────────

def _exc_out(e: VulnException) -> dict:
    return {
        "id": e.id,
        "finding_id": e.finding_id,
        "reason": e.reason,
        "exception_type": e.exception_type,
        "requested_by": e.requested_by,
        "approved_by": e.approved_by,
        "approved_at": e.approved_at,
        "expires_at": e.expires_at,
        "status": e.status,
        "created_at": e.created_at,
    }


@router.get("/findings/{finding_id}/exceptions")
def list_exceptions(finding_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404)
    excs = db.scalars(select(VulnException).where(VulnException.finding_id == finding_id)).all()
    return [_exc_out(e) for e in excs]


@router.post("/findings/{finding_id}/exceptions", status_code=201)
def create_exception(finding_id: int, payload: dict, db: Session = Depends(get_db),
                     user: User = Depends(require_role("Admin", "Analyst"))):
    finding = db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(404)
    raw_expires = payload.get("expires_at")
    expires_at = datetime.fromisoformat(raw_expires) if isinstance(raw_expires, str) else raw_expires
    exc = VulnException(
        finding_id=finding_id,
        reason=payload.get("reason", ""),
        exception_type=payload.get("exception_type", "risk_accepted"),
        requested_by=user.email,
        expires_at=expires_at,
        status="pending",
    )
    db.add(exc)
    db.commit()
    db.refresh(exc)
    return _exc_out(exc)


@router.patch("/exceptions/{exc_id}")
def update_exception(exc_id: int, payload: dict, db: Session = Depends(get_db),
                     user: User = Depends(require_role("Admin"))):
    exc = db.get(VulnException, exc_id)
    if not exc:
        raise HTTPException(404)
    new_status = payload.get("status")
    if new_status in ("approved", "rejected"):
        exc.approved_by = user.email
        exc.approved_at = datetime.now(timezone.utc)
        exc.status = new_status
        if new_status == "approved":
            finding = db.get(Finding, exc.finding_id)
            if finding:
                finding.status = "Exception"
    db.commit()
    db.refresh(exc)
    return _exc_out(exc)
