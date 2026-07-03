"""Phase 3 — EDR & Threat Detection routes under /api/edr."""
import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    Asset, AgentCommand, FimEvent, NetworkFlow, ProcessSnapshot,
    ResponseAction, ThreatHit, ThreatIOC,
)
from app.security import current_user, require_role
from app.models import User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/edr", tags=["EDR"])

_analyst = require_role("Admin", "Analyst")


# ── Processes ─────────────────────────────────────────────────────────────────

@router.get("/assets/{asset_id}/processes")
def get_processes(
    asset_id: int,
    limit: int = 200,
    search: str = "",
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    asset = _check_asset(asset_id, user, db)
    stmt = (
        select(ProcessSnapshot)
        .where(ProcessSnapshot.asset_id == asset_id)
        .order_by(desc(ProcessSnapshot.captured_at), desc(ProcessSnapshot.cpu_percent))
        .limit(limit)
    )
    rows = db.scalars(stmt).all()
    result = [_proc_out(p) for p in rows]
    if search:
        s = search.lower()
        result = [r for r in result if s in r["name"].lower() or s in (r["cmd_line"] or "").lower()]
    return result


def _proc_out(p: ProcessSnapshot) -> dict:
    return {
        "id": p.id, "pid": p.pid, "name": p.name, "exe_path": p.exe_path,
        "cmd_line": p.cmd_line, "parent_pid": p.parent_pid, "parent_name": p.parent_name,
        "username": p.username, "cpu_percent": p.cpu_percent, "memory_mb": p.memory_mb,
        "captured_at": p.captured_at,
    }


# ── Network flows ─────────────────────────────────────────────────────────────

@router.get("/assets/{asset_id}/network")
def get_network(
    asset_id: int,
    limit: int = 200,
    state: str = "",
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    _check_asset(asset_id, user, db)
    stmt = (
        select(NetworkFlow)
        .where(NetworkFlow.asset_id == asset_id)
        .order_by(desc(NetworkFlow.captured_at))
        .limit(limit)
    )
    rows = db.scalars(stmt).all()
    result = [_flow_out(f) for f in rows]
    if state:
        result = [r for r in result if r["state"] == state]
    return result


def _flow_out(f: NetworkFlow) -> dict:
    return {
        "id": f.id, "local_addr": f.local_addr, "local_port": f.local_port,
        "remote_addr": f.remote_addr, "remote_port": f.remote_port,
        "protocol": f.protocol, "state": f.state,
        "pid": f.pid, "process_name": f.process_name, "captured_at": f.captured_at,
    }


# ── FIM events ────────────────────────────────────────────────────────────────

@router.get("/fim")
def list_fim(
    asset_id: int | None = None,
    event_type: str = "",
    limit: int = 100,
    skip: int = 0,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    org_assets = select(Asset.id).where(Asset.organization_id == user.organization_id)
    stmt = (
        select(FimEvent, Asset)
        .join(Asset, FimEvent.asset_id == Asset.id)
        .where(FimEvent.asset_id.in_(org_assets))
        .order_by(desc(FimEvent.captured_at))
        .offset(skip).limit(limit)
    )
    if asset_id:
        stmt = stmt.where(FimEvent.asset_id == asset_id)
    rows = db.execute(stmt).all()
    result = [
        {
            "id": e.id, "asset_id": e.asset_id, "asset_hostname": a.hostname,
            "path": e.path, "event_type": e.event_type, "file_hash": e.file_hash,
            "old_hash": e.old_hash, "captured_at": e.captured_at,
        }
        for e, a in rows
    ]
    if event_type:
        result = [r for r in result if r["event_type"] == event_type]
    return result


# ── IOCs ──────────────────────────────────────────────────────────────────────

@router.get("/iocs")
def list_iocs(
    ioc_type: str = "",
    active_only: bool = True,
    db: Session = Depends(get_db),
    _u: User = Depends(current_user),
):
    stmt = select(ThreatIOC).order_by(desc(ThreatIOC.created_at))
    if active_only:
        stmt = stmt.where(ThreatIOC.active.is_(True))
    if ioc_type:
        stmt = stmt.where(ThreatIOC.ioc_type == ioc_type)
    return [_ioc_out(i) for i in db.scalars(stmt).all()]


@router.post("/iocs", status_code=201)
def create_ioc(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    for required in ("ioc_type", "value"):
        if not payload.get(required):
            raise HTTPException(400, f"{required} is required")
    valid_types = {"ip", "domain", "hash", "process", "cmdline"}
    if payload["ioc_type"] not in valid_types:
        raise HTTPException(400, f"ioc_type must be one of {valid_types}")
    ioc = ThreatIOC(
        ioc_type=payload["ioc_type"],
        value=payload["value"],
        description=payload.get("description"),
        severity=payload.get("severity", "High"),
        source=payload.get("source", "Manual"),
        active=payload.get("active", True),
        created_by=user.email,
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return _ioc_out(ioc)


@router.patch("/iocs/{ioc_id}")
def update_ioc(ioc_id: int, payload: dict, db: Session = Depends(get_db), _u: User = Depends(_analyst)):
    ioc = db.get(ThreatIOC, ioc_id)
    if not ioc:
        raise HTTPException(404, "IOC not found")
    for f in ("description", "severity", "source", "active"):
        if f in payload:
            setattr(ioc, f, payload[f])
    db.commit()
    db.refresh(ioc)
    return _ioc_out(ioc)


@router.delete("/iocs/{ioc_id}", status_code=204)
def delete_ioc(ioc_id: int, db: Session = Depends(get_db), _u: User = Depends(require_role("Admin"))):
    ioc = db.get(ThreatIOC, ioc_id)
    if not ioc:
        raise HTTPException(404, "IOC not found")
    db.delete(ioc)
    db.commit()


def _ioc_out(i: ThreatIOC) -> dict:
    return {
        "id": i.id, "ioc_type": i.ioc_type, "value": i.value,
        "description": i.description, "severity": i.severity,
        "source": i.source, "active": i.active,
        "created_by": i.created_by, "created_at": i.created_at,
    }


# ── Threat hits ───────────────────────────────────────────────────────────────

@router.get("/threats")
def list_threats(
    reviewed: bool | None = None,
    limit: int = 100,
    skip: int = 0,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    org_assets = select(Asset.id).where(Asset.organization_id == user.organization_id)
    stmt = (
        select(ThreatHit, ThreatIOC, Asset)
        .join(ThreatIOC, ThreatHit.ioc_id == ThreatIOC.id)
        .join(Asset, ThreatHit.asset_id == Asset.id)
        .where(ThreatHit.asset_id.in_(org_assets))
        .order_by(desc(ThreatHit.matched_at))
        .offset(skip).limit(limit)
    )
    if reviewed is not None:
        stmt = stmt.where(ThreatHit.reviewed.is_(reviewed))
    rows = db.execute(stmt).all()
    return [
        {
            "id": h.id, "matched_value": h.matched_value, "matched_at": h.matched_at,
            "reviewed": h.reviewed, "reviewed_by": h.reviewed_by,
            "ioc": _ioc_out(ioc), "asset_hostname": a.hostname, "asset_id": a.id,
            "context": json.loads(h.context_json) if h.context_json else {},
        }
        for h, ioc, a in rows
    ]


@router.patch("/threats/{hit_id}/review")
def review_threat(hit_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    hit = db.get(ThreatHit, hit_id)
    if not hit:
        raise HTTPException(404, "Threat hit not found")
    hit.reviewed = True
    hit.reviewed_by = user.email
    db.commit()
    return {"id": hit.id, "reviewed": True, "reviewed_by": user.email}


# ── Threat hunting ────────────────────────────────────────────────────────────

@router.post("/hunt")
def hunt(payload: dict, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """
    Simple cross-data keyword search.
    payload: { "query": "powershell", "sources": ["processes","network","fim"] }
    """
    query = payload.get("query", "").strip().lower()
    sources = payload.get("sources", ["processes", "network", "fim"])
    if not query:
        raise HTTPException(400, "query is required")

    org_assets = db.scalars(select(Asset.id).where(Asset.organization_id == user.organization_id)).all()
    results: dict = {}

    if "processes" in sources:
        rows = db.scalars(
            select(ProcessSnapshot)
            .where(ProcessSnapshot.asset_id.in_(org_assets))
            .order_by(desc(ProcessSnapshot.captured_at))
            .limit(500)
        ).all()
        results["processes"] = [
            _proc_out(p) for p in rows
            if query in p.name.lower()
            or query in (p.cmd_line or "").lower()
            or query in (p.exe_path or "").lower()
            or query in (p.username or "").lower()
        ]

    if "network" in sources:
        rows = db.scalars(
            select(NetworkFlow)
            .where(NetworkFlow.asset_id.in_(org_assets))
            .order_by(desc(NetworkFlow.captured_at))
            .limit(500)
        ).all()
        results["network"] = [
            _flow_out(f) for f in rows
            if query in (f.remote_addr or "").lower()
            or query in (f.process_name or "").lower()
        ]

    if "fim" in sources:
        rows = db.scalars(
            select(FimEvent)
            .where(FimEvent.asset_id.in_(org_assets))
            .order_by(desc(FimEvent.captured_at))
            .limit(500)
        ).all()
        results["fim"] = [
            {"id": e.id, "path": e.path, "event_type": e.event_type, "file_hash": e.file_hash, "captured_at": e.captured_at}
            for e in rows
            if query in e.path.lower() or query in (e.file_hash or "").lower()
        ]

    total = sum(len(v) for v in results.values())
    return {"query": query, "total": total, "results": results}


# ── Response actions ──────────────────────────────────────────────────────────

@router.get("/response")
def list_responses(
    asset_id: int | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    org_assets = select(Asset.id).where(Asset.organization_id == user.organization_id)
    stmt = (
        select(ResponseAction, Asset)
        .join(Asset, ResponseAction.asset_id == Asset.id)
        .where(ResponseAction.asset_id.in_(org_assets))
        .order_by(desc(ResponseAction.initiated_at))
        .limit(100)
    )
    if asset_id:
        stmt = stmt.where(ResponseAction.asset_id == asset_id)
    rows = db.execute(stmt).all()
    return [_action_out(a, asset) for a, asset in rows]


@router.post("/response/{asset_id}", status_code=201)
def create_response(
    asset_id: int,
    payload: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("Admin")),
):
    asset = _check_asset(asset_id, user, db)
    action_type = payload.get("action_type", "")
    valid = {"isolate", "kill_process", "block_ip", "collect_forensics"}
    if action_type not in valid:
        raise HTTPException(400, f"action_type must be one of {valid}")

    action = ResponseAction(
        asset_id=asset_id,
        action_type=action_type,
        target=payload.get("target"),
        parameters_json=json.dumps(payload.get("parameters", {})),
        status="pending",
        initiated_by=user.email,
    )
    db.add(action)
    db.flush()

    # Create agent-side command so the agent picks it up on next poll
    cmd = AgentCommand(
        organization_id=user.organization_id,
        asset_id=asset_id,
        command_type=action_type,
        parameters_json=json.dumps({
            "target": payload.get("target"),
            **(payload.get("parameters") or {}),
        }),
        response_action_id=action.id,
    )
    db.add(cmd)
    db.commit()
    db.refresh(action)
    return _action_out(action, asset)


@router.patch("/response/{action_id}")
def update_response(
    action_id: int,
    payload: dict,
    db: Session = Depends(get_db),
    _u: User = Depends(require_role("Admin")),
):
    action = db.get(ResponseAction, action_id)
    if not action:
        raise HTTPException(404, "Response action not found")
    for f in ("status", "result"):
        if f in payload:
            setattr(action, f, payload[f])
    if payload.get("status") in ("completed", "failed"):
        action.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(action)
    asset = db.get(Asset, action.asset_id)
    return _action_out(action, asset)


def _action_out(a: ResponseAction, asset: Asset | None) -> dict:
    return {
        "id": a.id, "asset_id": a.asset_id,
        "asset_hostname": asset.hostname if asset else None,
        "action_type": a.action_type, "target": a.target,
        "parameters": json.loads(a.parameters_json) if a.parameters_json else {},
        "status": a.status, "initiated_by": a.initiated_by,
        "initiated_at": a.initiated_at, "completed_at": a.completed_at, "result": a.result,
    }


# ── Agent Command Channel ─────────────────────────────────────────────────────
# Agents poll this endpoint; the backend pushes isolation/kill/block commands.

@router.post("/response/{asset_id}", status_code=201, include_in_schema=False)
def _create_response_dup(*args, **kwargs):
    # Handled by the original route above; this avoids duplicate registration.
    pass  # pragma: no cover


@router.get("/agent/commands")
def get_agent_commands(
    asset_id: int | None = None,
    hostname: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    """
    Polled by the SecTool agent. Pass ?asset_id=<id> or ?hostname=<name> so the
    backend routes commands to the correct asset. Falls back to the most-recently-seen
    asset in the org when neither is provided (single-asset orgs only).
    """
    if asset_id:
        asset = db.scalar(select(Asset).where(Asset.id == asset_id, Asset.organization_id == user.organization_id))
    elif hostname:
        asset = db.scalar(select(Asset).where(Asset.hostname == hostname, Asset.organization_id == user.organization_id))
    else:
        asset = db.scalar(
            select(Asset).where(Asset.organization_id == user.organization_id).order_by(Asset.last_seen.desc()).limit(1)
        )
    if not asset:
        return []

    cmds = db.scalars(
        select(AgentCommand).where(
            AgentCommand.asset_id == asset.id,
            AgentCommand.status == "pending",
        ).order_by(AgentCommand.created_at)
    ).all()

    # Mark as acknowledged
    for cmd in cmds:
        cmd.status = "acknowledged"
        cmd.acknowledged_at = datetime.now(timezone.utc)
    if cmds:
        db.commit()

    return [_cmd_out(c) for c in cmds]


@router.get("/agent/commands/{asset_id}")
def get_asset_commands(asset_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    """Admin view: all commands for a given asset."""
    asset = _check_asset(asset_id, user, db)
    cmds = db.scalars(
        select(AgentCommand).where(AgentCommand.asset_id == asset_id)
        .order_by(AgentCommand.created_at.desc()).limit(50)
    ).all()
    return [_cmd_out(c) for c in cmds]


@router.patch("/agent/commands/{cmd_id}")
def update_agent_command(cmd_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Agent reports execution result."""
    cmd = db.get(AgentCommand, cmd_id)
    if not cmd:
        raise HTTPException(404)
    cmd.status = payload.get("status", "executed")
    cmd.executed_at = datetime.now(timezone.utc)
    if "result" in payload:
        cmd.result_json = json.dumps(payload["result"])
    # Mirror status back to response action
    if cmd.response_action_id:
        action = db.get(ResponseAction, cmd.response_action_id)
        if action:
            action.status = "completed" if cmd.status == "executed" else "failed"
            action.completed_at = datetime.now(timezone.utc)
            action.result = json.dumps(payload.get("result", {}))
    db.commit()
    return _cmd_out(cmd)


def _cmd_out(c: AgentCommand) -> dict:
    return {
        "id": c.id, "asset_id": c.asset_id, "command_type": c.command_type,
        "parameters": json.loads(c.parameters_json or "{}"),
        "status": c.status,
        "created_at": c.created_at.isoformat(),
        "acknowledged_at": c.acknowledged_at.isoformat() if c.acknowledged_at else None,
        "executed_at": c.executed_at.isoformat() if c.executed_at else None,
    }


# ── Threat Graph ──────────────────────────────────────────────────────────────

@router.get("/threat-graph")
def get_threat_graph(hours: int = 24, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from app.threat_graph import build_threat_graph
    return build_threat_graph(user.organization_id, db, hours=hours)


# ── Asset Tagging ─────────────────────────────────────────────────────────────

@router.get("/assets/{asset_id}/tags")
def get_asset_tags(asset_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from app.models import AssetTag
    _check_asset(asset_id, user, db)
    tags = db.scalars(select(AssetTag).where(AssetTag.asset_id == asset_id)).all()
    return [_tag_out(t) for t in tags]


@router.post("/assets/{asset_id}/tags", status_code=201)
def add_asset_tag(asset_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from app.models import AssetTag
    _check_asset(asset_id, user, db)
    tag = AssetTag(
        asset_id=asset_id,
        tag_name=payload["tag_name"],
        tag_value=payload.get("tag_value"),
        color=payload.get("color", "#6366f1"),
        created_by=user.email,
    )
    db.add(tag)
    db.commit()
    db.refresh(tag)
    return _tag_out(tag)


@router.delete("/assets/{asset_id}/tags/{tag_id}", status_code=204)
def delete_asset_tag(asset_id: int, tag_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from app.models import AssetTag
    _check_asset(asset_id, user, db)
    tag = db.get(AssetTag, tag_id)
    if not tag or tag.asset_id != asset_id:
        raise HTTPException(404)
    db.delete(tag)
    db.commit()


@router.get("/tags")
def list_all_tags(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    """Return all unique tag names used across the org's assets."""
    from app.models import AssetTag
    org_asset_ids = db.scalars(
        select(Asset.id).where(Asset.organization_id == user.organization_id)
    ).all()
    tags = db.scalars(
        select(AssetTag).where(AssetTag.asset_id.in_(org_asset_ids))
    ).all()
    # Deduplicate by name
    seen: dict[str, dict] = {}
    for t in tags:
        if t.tag_name not in seen:
            seen[t.tag_name] = {"name": t.tag_name, "color": t.color, "count": 0}
        seen[t.tag_name]["count"] += 1
    return list(seen.values())


def _tag_out(t) -> dict:
    return {
        "id": t.id, "asset_id": t.asset_id, "tag_name": t.tag_name,
        "tag_value": t.tag_value, "color": t.color,
        "created_by": t.created_by, "created_at": t.created_at.isoformat(),
    }


# ── Stats ─────────────────────────────────────────────────────────────────────

@router.get("/stats")
def edr_stats(db: Session = Depends(get_db), user: User = Depends(current_user)):
    org_assets = select(Asset.id).where(Asset.organization_id == user.organization_id)
    active_iocs = db.query(ThreatIOC).filter(ThreatIOC.active.is_(True)).count()
    open_threats = db.query(ThreatHit).filter(
        ThreatHit.asset_id.in_(org_assets), ThreatHit.reviewed.is_(False)
    ).count()
    fim_24h = db.query(FimEvent).filter(FimEvent.asset_id.in_(org_assets)).count()
    pending_actions = db.query(ResponseAction).filter(
        ResponseAction.asset_id.in_(org_assets), ResponseAction.status == "pending"
    ).count()
    return {
        "active_iocs": active_iocs,
        "open_threats": open_threats,
        "fim_events": fim_24h,
        "pending_actions": pending_actions,
    }


# ── helper ────────────────────────────────────────────────────────────────────

def _check_asset(asset_id: int, user: User, db: Session) -> Asset:
    asset = db.get(Asset, asset_id)
    if not asset or asset.organization_id != user.organization_id:
        raise HTTPException(404, "Asset not found")
    return asset
