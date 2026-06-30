"""CIS Benchmark Auditor routes — mounted under /api/cis."""
import asyncio
import logging
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.responses import HTMLResponse, StreamingResponse
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app import cis_auditor, cis_scheduler
from app.cis_email import send_audit_report_email
from app.cis_report import render_html, render_pdf
from app.crypto_utils import encrypt
from app.database import SessionLocal, get_db
from app.models import CisAudit, CisHost, User
from app.security import current_user, decode_access_token, require_role

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/cis", tags=["CIS Benchmark"])


# ── helpers ──────────────────────────────────────────────────────────────────

def _host_out(host: CisHost, db: Session) -> dict:
    last = db.query(CisAudit).filter(CisAudit.host_id == host.id).order_by(desc(CisAudit.started_at)).first()
    jump_name = None
    if host.jump_host_id:
        jh = db.query(CisHost).filter(CisHost.id == host.jump_host_id).first()
        jump_name = jh.name if jh else None
    return {
        "id": host.id,
        "name": host.name,
        "hostname": host.hostname,
        "port": host.port,
        "username": host.username,
        "os_type": host.os_type,
        "description": host.description,
        "notify_email": host.notify_email,
        "schedule_cron": host.schedule_cron,
        "schedule_enabled": host.schedule_enabled,
        "jump_host_id": host.jump_host_id,
        "jump_host_name": jump_name,
        "created_at": host.created_at,
        "updated_at": host.updated_at,
        "last_audit_status": last.status if last else None,
        "last_audit_at": last.started_at if last else None,
        "last_score": last.score_pct if last and last.status == "success" else None,
    }


def _audit_out(audit: CisAudit, host: CisHost | None, include_raw: bool = False) -> dict:
    data = {
        "id": audit.id,
        "host_id": audit.host_id,
        "host_name": host.name if host else None,
        "started_at": audit.started_at,
        "finished_at": audit.finished_at,
        "status": audit.status,
        "total": audit.total,
        "passed": audit.passed,
        "failed": audit.failed,
        "warned": audit.warned,
        "score_pct": audit.score_pct,
        "triggered_by": audit.triggered_by,
        "error_message": audit.error_message,
    }
    if include_raw:
        data["raw_json"] = audit.raw_json
        data["log_output"] = audit.log_output
    return data


def _token_user(token: str, db: Session) -> User:
    if not token:
        raise HTTPException(401, "Missing token")
    data = decode_access_token(token)
    from sqlalchemy import select
    user = db.scalar(select(User).where(User.id == int(data["sub"]), User.is_active.is_(True)))
    if not user:
        raise HTTPException(401, "User not found")
    return user


# ── Hosts ──────────────────────────────────────────────────────────────────

@router.get("/hosts")
def list_hosts(db: Session = Depends(get_db), _u: User = Depends(current_user)):
    return [_host_out(h, db) for h in db.query(CisHost).order_by(CisHost.name).all()]


@router.post("/hosts", status_code=201)
def create_host(payload: dict, db: Session = Depends(get_db), _u: User = Depends(require_role("Admin"))):
    if payload.get("jump_host_id"):
        if not db.query(CisHost).filter(CisHost.id == payload["jump_host_id"]).first():
            raise HTTPException(400, f"Jump host #{payload['jump_host_id']} does not exist")
    host = CisHost(
        name=payload["name"],
        hostname=payload["hostname"],
        port=payload.get("port", 22),
        username=payload["username"],
        password_encrypted=encrypt(payload["password"]),
        os_type=payload.get("os_type", "amazon_linux_2"),
        description=payload.get("description"),
        notify_email=payload.get("notify_email"),
        schedule_cron=payload.get("schedule_cron"),
        schedule_enabled=payload.get("schedule_enabled", False),
        jump_host_id=payload.get("jump_host_id"),
    )
    db.add(host)
    db.commit()
    db.refresh(host)
    if host.schedule_enabled and host.schedule_cron:
        cis_scheduler.schedule_host(host)
    return _host_out(host, db)


@router.get("/hosts/{host_id}")
def get_host(host_id: int, db: Session = Depends(get_db), _u: User = Depends(current_user)):
    host = db.query(CisHost).filter(CisHost.id == host_id).first()
    if not host:
        raise HTTPException(404, "Host not found")
    return _host_out(host, db)


@router.patch("/hosts/{host_id}")
def update_host(host_id: int, payload: dict, db: Session = Depends(get_db), _u: User = Depends(require_role("Admin"))):
    host = db.query(CisHost).filter(CisHost.id == host_id).first()
    if not host:
        raise HTTPException(404, "Host not found")

    if "jump_host_id" in payload and payload["jump_host_id"] is not None:
        if payload["jump_host_id"] == host_id:
            raise HTTPException(400, "A host cannot be its own jump host")
        if not db.query(CisHost).filter(CisHost.id == payload["jump_host_id"]).first():
            raise HTTPException(400, f"Jump host #{payload['jump_host_id']} does not exist")

    if "password" in payload and payload["password"]:
        host.password_encrypted = encrypt(payload.pop("password"))
    elif "password" in payload:
        del payload["password"]

    for k, v in payload.items():
        if hasattr(host, k):
            setattr(host, k, v)
    host.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(host)

    cis_scheduler.unschedule_host(host.id)
    if host.schedule_enabled and host.schedule_cron:
        cis_scheduler.schedule_host(host)

    return _host_out(host, db)


@router.delete("/hosts/{host_id}", status_code=204)
def delete_host(host_id: int, db: Session = Depends(get_db), _u: User = Depends(require_role("Admin"))):
    host = db.query(CisHost).filter(CisHost.id == host_id).first()
    if not host:
        raise HTTPException(404, "Host not found")
    dependents = db.query(CisHost).filter(CisHost.jump_host_id == host_id).all()
    if dependents:
        names = ", ".join(h.name for h in dependents)
        raise HTTPException(400, f"Used as jump host by: {names}. Reassign first.")
    cis_scheduler.unschedule_host(host_id)
    db.delete(host)
    db.commit()
    return Response(status_code=204)


# ── Audits ────────────────────────────────────────────────────────────────────

@router.post("/hosts/{host_id}/audit", status_code=202)
def trigger_audit(host_id: int, db: Session = Depends(get_db), _u: User = Depends(require_role("Admin"))):
    host = db.query(CisHost).filter(CisHost.id == host_id).first()
    if not host:
        raise HTTPException(404, "Host not found")
    audit_id = cis_auditor.start_audit_async(host_id, triggered_by=f"manual:{_u.email}")
    return {"audit_id": audit_id, "status": "running"}


@router.get("/audits")
def list_audits(
    host_id: int | None = None,
    limit: int = 100,
    db: Session = Depends(get_db),
    _u: User = Depends(current_user),
):
    q = db.query(CisAudit, CisHost).join(CisHost, CisAudit.host_id == CisHost.id)
    if host_id:
        q = q.filter(CisAudit.host_id == host_id)
    q = q.order_by(desc(CisAudit.started_at)).limit(limit)
    return [_audit_out(a, h) for a, h in q.all()]


@router.get("/audits/{audit_id}")
def get_audit(audit_id: int, db: Session = Depends(get_db), _u: User = Depends(current_user)):
    audit = db.query(CisAudit).filter(CisAudit.id == audit_id).first()
    if not audit:
        raise HTTPException(404, "Audit not found")
    host = db.query(CisHost).filter(CisHost.id == audit.host_id).first()
    return _audit_out(audit, host, include_raw=True)


@router.delete("/audits/{audit_id}", status_code=204)
def delete_audit(audit_id: int, db: Session = Depends(get_db), _u: User = Depends(require_role("Admin"))):
    audit = db.query(CisAudit).filter(CisAudit.id == audit_id).first()
    if not audit:
        raise HTTPException(404, "Audit not found")
    db.delete(audit)
    db.commit()
    return Response(status_code=204)


# ── Live log stream (SSE) ─────────────────────────────────────────────────────

@router.get("/audits/{audit_id}/logs/stream")
async def stream_logs(audit_id: int, token: str = ""):
    db = SessionLocal()
    try:
        _token_user(token, db)
    finally:
        db.close()

    queue = cis_auditor.get_log_stream(audit_id)

    async def event_gen():
        while True:
            try:
                line = queue.get_nowait()
                if line is None:
                    yield "event: end\ndata: done\n\n"
                    break
                safe = line.replace("\r", "").replace("\n", " ")
                yield f"data: {safe}\n\n"
            except Exception:
                await asyncio.sleep(0.3)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


# ── Reports ───────────────────────────────────────────────────────────────────

@router.get("/audits/{audit_id}/report/html", response_class=HTMLResponse)
def report_html(audit_id: int, token: str = "", db: Session = Depends(get_db)):
    _token_user(token, db)
    try:
        html = render_html(audit_id, db)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    return HTMLResponse(content=html)


@router.get("/audits/{audit_id}/report/pdf")
def report_pdf(audit_id: int, token: str = "", db: Session = Depends(get_db)):
    _token_user(token, db)
    try:
        pdf = render_pdf(audit_id, db)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    audit = db.query(CisAudit).filter(CisAudit.id == audit_id).first()
    host = db.query(CisHost).filter(CisHost.id == audit.host_id).first()
    filename = f"cis_audit_{host.name.replace(' ', '_')}_{audit_id}.pdf"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/audits/{audit_id}/email")
def email_report(
    audit_id: int,
    payload: dict,
    db: Session = Depends(get_db),
    _u: User = Depends(current_user),
):
    to = payload.get("to_address", "")
    if not to:
        raise HTTPException(400, "to_address is required")
    try:
        send_audit_report_email(audit_id, to, db)
    except Exception as exc:
        raise HTTPException(500, f"Email send failed: {exc}")
    return {"status": "sent", "to": to}


# ── Scheduler info ────────────────────────────────────────────────────────────

@router.get("/scheduler/jobs")
def scheduler_jobs(_u: User = Depends(require_role("Admin"))):
    return cis_scheduler.list_jobs()
