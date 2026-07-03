"""Credentialed scanner router — SSH and web app scanning."""
import json
import logging
import threading
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db, SessionLocal
from app.models import Asset, Finding, ScanResult, ScanTarget, SoftwarePackage
from app.nvd_service import compute_due_date, compute_risk_score
from app.security import current_user, require_role
from app.models import User

router = APIRouter(prefix="/api/scan", tags=["Scanner"])
logger = logging.getLogger(__name__)
_analyst = require_role("Admin", "Analyst")


# ── Scan Targets ──────────────────────────────────────────────────────────────

@router.get("/targets")
def list_targets(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    targets = db.scalars(
        select(ScanTarget).where(ScanTarget.organization_id == user.organization_id)
    ).all()
    return [_target_out(t) for t in targets]


@router.post("/targets", status_code=201)
def create_target(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from app.crypto_utils import encrypt
    cred = payload.get("credential")
    t = ScanTarget(
        organization_id=user.organization_id,
        name=payload["name"],
        target_type=payload.get("target_type", "ssh"),
        host=payload["host"],
        port=int(payload.get("port", 22 if payload.get("target_type", "ssh") == "ssh" else 443)),
        username=payload.get("username"),
        credential_type=payload.get("credential_type", "password"),
        credential_encrypted=encrypt(cred) if cred else None,
        created_by=user.email,
    )
    db.add(t)
    db.commit()
    db.refresh(t)
    return _target_out(t)


@router.delete("/targets/{target_id}", status_code=204)
def delete_target(target_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    t = db.get(ScanTarget, target_id)
    if not t or t.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(t)
    db.commit()


# ── Scan Results ──────────────────────────────────────────────────────────────

@router.get("/results")
def list_results(target_id: int | None = None, limit: int = 50, skip: int = 0,
                 db: Session = Depends(get_db), user: User = Depends(_analyst)):
    q = select(ScanResult)
    if target_id:
        q = q.where(ScanResult.target_id == target_id)
    else:
        # Filter to org's targets
        target_ids = db.scalars(
            select(ScanTarget.id).where(ScanTarget.organization_id == user.organization_id)
        ).all()
        q = q.where(ScanResult.target_id.in_(target_ids))
    results = db.scalars(q.order_by(ScanResult.started_at.desc()).offset(skip).limit(limit)).all()
    return [_result_out(r) for r in results]


@router.get("/results/{result_id}")
def get_result(result_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    r = db.get(ScanResult, result_id)
    if not r:
        raise HTTPException(404)
    target = db.get(ScanTarget, r.target_id)
    if not target or target.organization_id != user.organization_id:
        raise HTTPException(403)
    out = _result_out(r)
    if r.raw_json:
        out["data"] = json.loads(r.raw_json)
    return out


# ── Trigger Scans ─────────────────────────────────────────────────────────────

@router.post("/targets/{target_id}/run", status_code=202)
def run_scan(target_id: int, background_tasks: BackgroundTasks,
             db: Session = Depends(get_db), user: User = Depends(_analyst)):
    target = db.get(ScanTarget, target_id)
    if not target or target.organization_id != user.organization_id:
        raise HTTPException(404)

    scan_result = ScanResult(
        target_id=target_id,
        scan_type=target.target_type,
        status="running",
        triggered_by=user.email,
    )
    db.add(scan_result)
    db.commit()
    db.refresh(scan_result)

    background_tasks.add_task(_run_scan_bg, scan_result.id, target_id, user.organization_id, user.email)
    return {"scan_result_id": scan_result.id, "status": "running"}


def _run_scan_bg(result_id: int, target_id: int, org_id: int, triggered_by: str):
    db = SessionLocal()
    try:
        result = db.get(ScanResult, result_id)
        target = db.get(ScanTarget, target_id)
        if not result or not target:
            return

        if target.target_type == "ssh":
            _run_ssh_scan(result, target, org_id, db)
        elif target.target_type == "webapp":
            _run_webapp_scan(result, target, db)

        target.last_scan_at = datetime.now(timezone.utc)
        target.last_scan_status = result.status
        db.commit()
    except Exception as exc:
        logger.warning("Background scan failed: %s", exc)
        try:
            result = db.get(ScanResult, result_id)
            if result:
                result.status = "failed"
                result.error_message = str(exc)
                result.finished_at = datetime.now(timezone.utc)
                db.commit()
        except Exception:
            pass
    finally:
        db.close()


def _run_ssh_scan(result: ScanResult, target: ScanTarget, org_id: int, db):
    from app.ssh_scanner import scan_via_ssh
    from app.crypto_utils import decrypt

    password = None
    key_data = None
    if target.credential_encrypted:
        raw = decrypt(target.credential_encrypted)
        if target.credential_type == "key":
            key_data = raw
        else:
            password = raw

    data = scan_via_ssh(
        host=target.host,
        port=target.port,
        username=target.username or "root",
        password=password,
        key_data=key_data,
    )

    findings = data.get("findings", [])
    high = sum(1 for f in findings if f.get("severity") in ("Critical", "High"))
    medium = sum(1 for f in findings if f.get("severity") == "Medium")

    result.raw_json = json.dumps(data, default=str)
    result.findings_count = len(findings)
    result.high_count = high
    result.medium_count = medium
    result.status = "completed" if not data.get("errors") else "partial"
    result.finished_at = datetime.now(timezone.utc)

    # Persist package CVE findings to vuln Finding table
    now = datetime.now(timezone.utc)
    for finding in findings:
        if finding.get("type") == "package_cve":
            # Find or create the asset
            asset = db.scalar(
                select(Asset).where(Asset.organization_id == org_id, Asset.hostname == target.host)
            )
            if not asset:
                continue
            from app.models import Finding as FindingModel
            existing = db.scalar(
                select(FindingModel).where(
                    FindingModel.asset_id == asset.id,
                    FindingModel.cve == finding["cve"],
                )
            )
            if not existing:
                db.add(FindingModel(
                    asset_id=asset.id,
                    cve=finding["cve"],
                    package_name=finding.get("package", ""),
                    severity=finding["severity"],
                    cvss=finding.get("cvss", 0),
                    status="Open",
                    description=finding.get("description", ""),
                    detected_at=now,
                    risk_score=compute_risk_score(finding.get("cvss", 0), asset.criticality, asset.environment),
                    due_date=compute_due_date(finding["severity"], now),
                ))


def _run_webapp_scan(result: ScanResult, target: ScanTarget, db):
    from app.webapp_scanner import scan_webapp

    url = f"{'https' if target.port == 443 else 'http'}://{target.host}"
    if target.port not in (80, 443):
        url += f":{target.port}"

    data = scan_webapp(url)
    findings = data.get("findings", [])
    high = sum(1 for f in findings if f.get("severity") in ("Critical", "High"))
    medium = sum(1 for f in findings if f.get("severity") == "Medium")

    result.raw_json = json.dumps(data, default=str)
    result.findings_count = len(findings)
    result.high_count = high
    result.medium_count = medium
    result.status = "completed"
    result.finished_at = datetime.now(timezone.utc)


# ── Behavior Rules and Events ─────────────────────────────────────────────────

@router.get("/behavior/rules")
def list_behavior_rules(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from app.models import BehaviorRule
    from app.behavior_engine import BUILTIN_RULES
    rules = db.scalars(select(BehaviorRule).where(BehaviorRule.organization_id == user.organization_id)).all()
    custom = [{"id": r.id, "name": r.name, "description": r.description, "rule_type": r.rule_type,
               "severity": r.severity, "mitre_technique": r.mitre_technique, "enabled": r.enabled,
               "builtin": False, "conditions": json.loads(r.conditions_json or "[]")} for r in rules]
    builtin = [{"id": None, "name": r["name"], "description": r.get("description"), "rule_type": r["rule_type"],
                "severity": r["severity"], "mitre_technique": r.get("mitre_technique"),
                "enabled": True, "builtin": True, "conditions": r.get("conditions", [])} for r in BUILTIN_RULES]
    return builtin + custom


@router.post("/behavior/rules", status_code=201)
def create_behavior_rule(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from app.models import BehaviorRule
    r = BehaviorRule(
        organization_id=user.organization_id,
        name=payload["name"],
        description=payload.get("description"),
        rule_type=payload.get("rule_type", "process"),
        conditions_json=json.dumps(payload.get("conditions", [])),
        severity=payload.get("severity", "High"),
        mitre_technique=payload.get("mitre_technique"),
        created_by=user.email,
    )
    db.add(r)
    db.commit()
    db.refresh(r)
    return {"id": r.id, "name": r.name}


@router.get("/behavior/events")
def list_behavior_events(asset_id: int | None = None, reviewed: bool | None = None,
                         limit: int = 100, skip: int = 0, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from app.models import BehaviorEvent
    q = select(BehaviorEvent).where(BehaviorEvent.organization_id == user.organization_id)
    if asset_id:
        q = q.where(BehaviorEvent.asset_id == asset_id)
    if reviewed is not None:
        q = q.where(BehaviorEvent.reviewed.is_(reviewed))
    events = db.scalars(q.order_by(BehaviorEvent.created_at.desc()).offset(skip).limit(limit)).all()
    return [_event_out(e) for e in events]


@router.patch("/behavior/events/{event_id}/review")
def review_behavior_event(event_id: int, payload: dict,
                          db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from app.models import BehaviorEvent
    ev = db.get(BehaviorEvent, event_id)
    if not ev or ev.organization_id != user.organization_id:
        raise HTTPException(404)
    ev.reviewed = True
    ev.reviewed_by = user.email
    db.commit()
    return _event_out(ev)


# ── Correlated Alerts ─────────────────────────────────────────────────────────

@router.get("/correlations")
def list_correlations(status: str | None = None, limit: int = 50,
                      db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from app.models import CorrelatedAlert
    q = select(CorrelatedAlert).where(CorrelatedAlert.organization_id == user.organization_id)
    if status:
        q = q.where(CorrelatedAlert.status == status)
    items = db.scalars(q.order_by(CorrelatedAlert.created_at.desc()).limit(limit)).all()
    return [_corr_out(c) for c in items]


@router.patch("/correlations/{corr_id}")
def update_correlation(corr_id: int, payload: dict,
                       db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from app.models import CorrelatedAlert
    c = db.get(CorrelatedAlert, corr_id)
    if not c or c.organization_id != user.organization_id:
        raise HTTPException(404)
    if "status" in payload:
        c.status = payload["status"]
        if payload["status"] == "Resolved":
            c.resolved_at = datetime.now(timezone.utc)
    db.commit()
    return _corr_out(c)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _target_out(t: ScanTarget) -> dict:
    return {
        "id": t.id, "name": t.name, "target_type": t.target_type,
        "host": t.host, "port": t.port, "username": t.username,
        "credential_type": t.credential_type,
        "last_scan_at": t.last_scan_at.isoformat() if t.last_scan_at else None,
        "last_scan_status": t.last_scan_status, "enabled": t.enabled,
        "created_by": t.created_by,
        "created_at": t.created_at.isoformat() if t.created_at else None,
    }


def _result_out(r: ScanResult) -> dict:
    return {
        "id": r.id, "target_id": r.target_id, "scan_type": r.scan_type,
        "status": r.status, "findings_count": r.findings_count,
        "high_count": r.high_count, "medium_count": r.medium_count,
        "error_message": r.error_message, "triggered_by": r.triggered_by,
        "started_at": r.started_at.isoformat() if r.started_at else None,
        "finished_at": r.finished_at.isoformat() if r.finished_at else None,
    }


def _event_out(e) -> dict:
    return {
        "id": e.id, "asset_id": e.asset_id, "rule_name": e.rule_name,
        "event_type": e.event_type, "severity": e.severity,
        "mitre_technique": e.mitre_technique, "reviewed": e.reviewed,
        "reviewed_by": e.reviewed_by,
        "details": json.loads(e.details_json) if e.details_json else {},
        "created_at": e.created_at.isoformat() if e.created_at else None,
    }


def _corr_out(c) -> dict:
    return {
        "id": c.id, "title": c.title, "description": c.description,
        "severity": c.severity, "status": c.status, "tactic": c.tactic,
        "alert_ids": json.loads(c.alert_ids_json or "[]"),
        "behavior_event_ids": json.loads(c.behavior_event_ids_json or "[]"),
        "asset_ids": json.loads(c.asset_ids_json or "[]"),
        "incident_id": c.incident_id,
        "created_at": c.created_at.isoformat() if c.created_at else None,
        "resolved_at": c.resolved_at.isoformat() if c.resolved_at else None,
    }
