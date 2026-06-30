"""Enterprise features: MITRE ATT&CK, Security Posture, Patch Management, Asset Discovery, Playbooks, Incident Timeline."""

import json
import socket
from datetime import datetime, timedelta, timezone
from ipaddress import ip_network

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.security import current_user, require_role
from app.database import get_db
from app.models import (
    Alert,
    Asset,
    DiscoveredHost,
    Finding,
    Incident,
    IncidentTimeline,
    MitreTactic,
    MitreTechnique,
    PatchRecord,
    Playbook,
    PlaybookRun,
    ProcessSnapshot,
    ThreatHit,
    ThreatIOC,
    User,
)

router = APIRouter(prefix="/api/enterprise", tags=["Enterprise"])
_analyst = require_role("Admin", "Analyst")

# ── MITRE ATT&CK Seed Data ────────────────────────────────────────────────────

TACTICS = [
    ("TA0001", "Initial Access", "The adversary is trying to get into your network."),
    ("TA0002", "Execution", "The adversary is trying to run malicious code."),
    ("TA0003", "Persistence", "The adversary is trying to maintain their foothold."),
    ("TA0004", "Privilege Escalation", "The adversary is trying to gain higher-level permissions."),
    ("TA0005", "Defense Evasion", "The adversary is trying to avoid being detected."),
    ("TA0006", "Credential Access", "The adversary is trying to steal account names and passwords."),
    ("TA0007", "Discovery", "The adversary is trying to figure out your environment."),
    ("TA0008", "Lateral Movement", "The adversary is trying to move through your environment."),
    ("TA0009", "Collection", "The adversary is trying to gather data of interest to their goal."),
    ("TA0010", "Exfiltration", "The adversary is trying to steal data."),
    ("TA0011", "Command and Control", "The adversary is trying to communicate with compromised systems."),
    ("TA0040", "Impact", "The adversary is trying to manipulate, interrupt, or destroy systems and data."),
    ("TA0042", "Resource Development", "The adversary is trying to establish resources they can use."),
    ("TA0043", "Reconnaissance", "The adversary is trying to gather information they can use to plan future operations."),
]

TECHNIQUES = [
    ("T1059", "Command and Scripting Interpreter", ["TA0002"], False),
    ("T1059.001", "PowerShell", ["TA0002"], True),
    ("T1059.003", "Windows Command Shell", ["TA0002"], True),
    ("T1059.007", "JavaScript", ["TA0002"], True),
    ("T1055", "Process Injection", ["TA0004", "TA0005"], False),
    ("T1055.001", "Dynamic-link Library Injection", ["TA0004", "TA0005"], True),
    ("T1055.012", "Process Hollowing", ["TA0004", "TA0005"], True),
    ("T1078", "Valid Accounts", ["TA0001", "TA0003", "TA0004", "TA0005"], False),
    ("T1078.001", "Default Accounts", ["TA0001", "TA0003", "TA0004"], True),
    ("T1078.002", "Domain Accounts", ["TA0001", "TA0003", "TA0004"], True),
    ("T1110", "Brute Force", ["TA0006"], False),
    ("T1110.001", "Password Guessing", ["TA0006"], True),
    ("T1110.003", "Password Spraying", ["TA0006"], True),
    ("T1566", "Phishing", ["TA0001"], False),
    ("T1566.001", "Spearphishing Attachment", ["TA0001"], True),
    ("T1566.002", "Spearphishing Link", ["TA0001"], True),
    ("T1021", "Remote Services", ["TA0008"], False),
    ("T1021.001", "Remote Desktop Protocol", ["TA0008"], True),
    ("T1021.006", "Windows Remote Management", ["TA0008"], True),
    ("T1003", "OS Credential Dumping", ["TA0006"], False),
    ("T1003.001", "LSASS Memory", ["TA0006"], True),
    ("T1027", "Obfuscated Files or Information", ["TA0005"], False),
    ("T1027.002", "Software Packing", ["TA0005"], True),
    ("T1083", "File and Directory Discovery", ["TA0007"], False),
    ("T1057", "Process Discovery", ["TA0007"], False),
    ("T1082", "System Information Discovery", ["TA0007"], False),
    ("T1012", "Query Registry", ["TA0007"], False),
    ("T1041", "Exfiltration Over C2 Channel", ["TA0010"], False),
    ("T1048", "Exfiltration Over Alternative Protocol", ["TA0010"], False),
    ("T1071", "Application Layer Protocol", ["TA0011"], False),
    ("T1071.001", "Web Protocols", ["TA0011"], True),
    ("T1071.004", "DNS", ["TA0011"], True),
    ("T1486", "Data Encrypted for Impact", ["TA0040"], False),
    ("T1490", "Inhibit System Recovery", ["TA0040"], False),
    ("T1562", "Impair Defenses", ["TA0005"], False),
    ("T1562.001", "Disable or Modify Tools", ["TA0005"], True),
    ("T1547", "Boot or Logon Autostart Execution", ["TA0003", "TA0004"], False),
    ("T1547.001", "Registry Run Keys / Startup Folder", ["TA0003", "TA0004"], True),
    ("T1053", "Scheduled Task/Job", ["TA0002", "TA0003", "TA0004"], False),
    ("T1053.005", "Scheduled Task", ["TA0002", "TA0003", "TA0004"], True),
    ("T1204", "User Execution", ["TA0002"], False),
    ("T1204.001", "Malicious Link", ["TA0002"], True),
    ("T1204.002", "Malicious File", ["TA0002"], True),
]


def _ensure_mitre(db: Session) -> None:
    if db.scalar(select(func.count(MitreTactic.id))) > 0:
        return
    for tactic_id, name, desc in TACTICS:
        db.add(MitreTactic(tactic_id=tactic_id, name=name, description=desc,
                           url=f"https://attack.mitre.org/tactics/{tactic_id}/"))
    db.flush()
    for tech_id, name, tactic_ids, is_sub in TECHNIQUES:
        db.add(MitreTechnique(
            technique_id=tech_id, name=name, tactic_ids_json=json.dumps(tactic_ids),
            is_subtechnique=is_sub,
            url=f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/"
        ))
    db.commit()


# ── Pydantic ──────────────────────────────────────────────────────────────────

class PatchUpdate(BaseModel):
    cve: str | None = None
    package_name: str
    installed_version: str
    patched_version: str | None = None
    status: str = "Pending"
    priority: str = "Medium"
    scheduled_at: datetime | None = None
    notes: str | None = None


class TimelineEvent(BaseModel):
    event_type: str
    description: str
    occurred_at: datetime | None = None


class PlaybookCreate(BaseModel):
    name: str
    description: str | None = None
    trigger_type: str = "manual"
    steps: list[dict] = Field(default_factory=list)


class DiscoveryScan(BaseModel):
    cidr: str
    ports: list[int] = Field(default=[22, 80, 443, 3389, 8080, 8443, 445, 135], max_length=30)
    timeout_ms: int = Field(500, ge=100, le=5000)


# ── MITRE ATT&CK ─────────────────────────────────────────────────────────────

@router.get("/mitre/tactics")
def list_tactics(db: Session = Depends(get_db), user: User = Depends(_analyst)) -> list[dict]:
    _ensure_mitre(db)
    tactics = db.scalars(select(MitreTactic).order_by(MitreTactic.tactic_id)).all()
    return [{"id": t.id, "tactic_id": t.tactic_id, "name": t.name,
             "description": t.description, "url": t.url} for t in tactics]


@router.get("/mitre/techniques")
def list_techniques(
    tactic_id: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> list[dict]:
    _ensure_mitre(db)
    techniques = db.scalars(select(MitreTechnique).order_by(MitreTechnique.technique_id)).all()
    result = []
    for t in techniques:
        tactics = json.loads(t.tactic_ids_json) if t.tactic_ids_json else []
        if tactic_id and tactic_id not in tactics:
            continue
        result.append({
            "id": t.id, "technique_id": t.technique_id, "name": t.name,
            "tactic_ids": tactics, "is_subtechnique": t.is_subtechnique, "url": t.url,
        })
    return result


@router.get("/mitre/coverage")
def mitre_coverage(db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    """Show which MITRE techniques have been observed as threat hits in this org."""
    _ensure_mitre(db)
    hits = db.scalars(select(ThreatHit).where(ThreatHit.organization_id == user.organization_id)).all()
    technique_hits: dict[str, int] = {}
    for hit in hits:
        if hit.technique_id:
            technique_hits[hit.technique_id] = technique_hits.get(hit.technique_id, 0) + 1

    all_techniques = db.scalars(select(MitreTechnique)).all()
    coverage = []
    for t in all_techniques:
        tactics = json.loads(t.tactic_ids_json) if t.tactic_ids_json else []
        coverage.append({
            "technique_id": t.technique_id, "name": t.name, "tactic_ids": tactics,
            "is_subtechnique": t.is_subtechnique, "hit_count": technique_hits.get(t.technique_id, 0),
        })

    tactic_counts: dict[str, int] = {}
    for t_id, count in technique_hits.items():
        tech = db.scalar(select(MitreTechnique).where(MitreTechnique.technique_id == t_id))
        if tech:
            for tac in (json.loads(tech.tactic_ids_json) if tech.tactic_ids_json else []):
                tactic_counts[tac] = tactic_counts.get(tac, 0) + count

    return {
        "techniques_observed": len([c for c in coverage if c["hit_count"] > 0]),
        "total_techniques": len(coverage),
        "tactic_hit_counts": tactic_counts,
        "technique_coverage": coverage,
    }


# ── Security Posture Score ────────────────────────────────────────────────────

@router.get("/posture")
def security_posture(db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    """Composite 0-100 security posture score across all modules."""
    org = user.organization_id

    # Vuln component (25 pts): fewer critical/high findings → higher score
    total_assets = db.scalar(select(func.count(Asset.id)).where(Asset.organization_id == org)) or 1
    critical_findings = db.scalar(
        select(func.count(Finding.id)).join(Asset, Finding.asset_id == Asset.id)
        .where(Asset.organization_id == org, Finding.severity == "Critical", Finding.status == "Open")
    ) or 0
    high_findings = db.scalar(
        select(func.count(Finding.id)).join(Asset, Finding.asset_id == Asset.id)
        .where(Asset.organization_id == org, Finding.severity == "High", Finding.status == "Open")
    ) or 0
    vuln_penalty = min(25, (critical_findings * 5 + high_findings * 2) / max(total_assets, 1) * 10)
    vuln_score = max(0, 25 - vuln_penalty)

    # Alert/threat component (25 pts): open critical alerts lower score
    open_critical_alerts = db.scalar(select(func.count(Alert.id)).where(
        Alert.status.in_(["Open", "open"]), Alert.severity == "Critical"
    )) or 0
    open_high_alerts = db.scalar(select(func.count(Alert.id)).where(
        Alert.status.in_(["Open", "open"]), Alert.severity == "High"
    )) or 0
    threat_penalty = min(25, (open_critical_alerts * 5 + open_high_alerts * 2))
    threat_score = max(0, 25 - threat_penalty)

    # GRC component (25 pts): framework compliance average
    from app.models import GrcControl, GrcFramework, GrcRisk
    frameworks = db.scalars(select(GrcFramework)).all()
    if frameworks:
        pcts = []
        for fw in frameworks:
            total_ctrl = db.scalar(select(func.count(GrcControl.id)).where(
                GrcControl.framework_id == fw.id, GrcControl.organization_id == 0
            )) or 0
            if total_ctrl == 0:
                continue
            impl = db.scalar(select(func.count(GrcControl.id)).where(
                GrcControl.framework_id == fw.id,
                GrcControl.organization_id == org,
                GrcControl.status == "Implemented",
            )) or 0
            pcts.append(impl / total_ctrl)
        grc_score = round(sum(pcts) / len(pcts) * 25) if pcts else 0
    else:
        grc_score = 0

    open_risks = db.scalar(select(func.count(GrcRisk.id)).where(
        GrcRisk.organization_id == org, GrcRisk.status == "Open", GrcRisk.risk_score >= 15
    )) or 0
    grc_score = max(0, grc_score - min(10, open_risks))

    # Observability/coverage component (25 pts): agent coverage
    assets_with_agent = db.scalar(select(func.count(Asset.id)).where(
        Asset.organization_id == org, Asset.agent_status == "Online"
    )) or 0
    coverage_pct = assets_with_agent / total_assets if total_assets > 0 else 0
    obs_score = round(coverage_pct * 25)

    total_score = round(vuln_score + threat_score + grc_score + obs_score)

    grade = "A" if total_score >= 90 else "B" if total_score >= 75 else "C" if total_score >= 60 else "D" if total_score >= 40 else "F"

    return {
        "total_score": total_score,
        "grade": grade,
        "components": {
            "vulnerability_management": round(vuln_score),
            "threat_detection": round(threat_score),
            "grc_compliance": round(grc_score),
            "observability_coverage": round(obs_score),
        },
        "details": {
            "total_assets": total_assets,
            "critical_findings_open": critical_findings,
            "high_findings_open": high_findings,
            "critical_alerts_open": open_critical_alerts,
            "high_alerts_open": open_high_alerts,
            "agent_coverage_pct": round(coverage_pct * 100, 1),
        },
        "trend": "stable",
    }


# ── Patch Management ──────────────────────────────────────────────────────────

@router.get("/patches")
def list_patches(
    asset_id: int | None = None,
    status: str | None = None,
    priority: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> list[dict]:
    q = select(PatchRecord).where(PatchRecord.organization_id == user.organization_id)
    if asset_id:
        q = q.where(PatchRecord.asset_id == asset_id)
    if status:
        q = q.where(PatchRecord.status == status)
    if priority:
        q = q.where(PatchRecord.priority == priority)
    q = q.order_by(PatchRecord.created_at.desc())
    patches = db.scalars(q).all()
    return [_patch_out(p) for p in patches]


@router.post("/patches", status_code=201)
def create_patch(payload: PatchUpdate, asset_id: int = Query(...), db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    asset = db.get(Asset, asset_id)
    if not asset or asset.organization_id != user.organization_id:
        raise HTTPException(404, "Asset not found")
    patch = PatchRecord(organization_id=user.organization_id, asset_id=asset_id, **payload.model_dump())
    db.add(patch)
    db.commit()
    db.refresh(patch)
    return _patch_out(patch)


@router.patch("/patches/{patch_id}")
def update_patch(patch_id: int, status: str = Query(...), applied_by: str | None = Query(None), db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    patch = db.get(PatchRecord, patch_id)
    if not patch or patch.organization_id != user.organization_id:
        raise HTTPException(404)
    patch.status = status
    if status == "Applied":
        patch.applied_at = datetime.now(timezone.utc)
        patch.applied_by = applied_by or user.email
    db.commit()
    db.refresh(patch)
    return _patch_out(patch)


@router.get("/patches/summary")
def patch_summary(db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    patches = db.scalars(select(PatchRecord).where(PatchRecord.organization_id == user.organization_id)).all()
    by_status: dict[str, int] = {}
    by_priority: dict[str, int] = {}
    for p in patches:
        by_status[p.status] = by_status.get(p.status, 0) + 1
        by_priority[p.priority] = by_priority.get(p.priority, 0) + 1
    return {"by_status": by_status, "by_priority": by_priority, "total": len(patches)}


def _patch_out(p: PatchRecord) -> dict:
    return {
        "id": p.id, "asset_id": p.asset_id, "cve": p.cve,
        "package_name": p.package_name, "installed_version": p.installed_version,
        "patched_version": p.patched_version, "status": p.status, "priority": p.priority,
        "scheduled_at": p.scheduled_at.isoformat() if p.scheduled_at else None,
        "applied_at": p.applied_at.isoformat() if p.applied_at else None,
        "applied_by": p.applied_by, "notes": p.notes,
        "created_at": p.created_at.isoformat(),
    }


# ── Asset Discovery ───────────────────────────────────────────────────────────

@router.post("/discovery/scan")
def trigger_scan(
    payload: DiscoveryScan,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("Admin")),
) -> dict:
    try:
        net = ip_network(payload.cidr, strict=False)
    except ValueError:
        raise HTTPException(400, "Invalid CIDR")
    host_count = net.num_addresses
    if host_count > 256:
        raise HTTPException(400, "CIDR too large — max /24")
    import uuid
    scan_id = str(uuid.uuid4())[:8]
    background_tasks.add_task(_run_scan, payload.cidr, payload.ports, payload.timeout_ms, user.organization_id, scan_id)
    return {"scan_id": scan_id, "cidr": payload.cidr, "hosts": host_count, "status": "started"}


@router.get("/discovery/hosts")
def list_discovered(
    enrolled_only: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> list[dict]:
    q = select(DiscoveredHost).where(DiscoveredHost.organization_id == user.organization_id)
    if enrolled_only:
        q = q.where(DiscoveredHost.is_enrolled == True)
    q = q.order_by(DiscoveredHost.last_seen.desc())
    return [_host_out(h) for h in db.scalars(q).all()]


@router.get("/discovery/unenrolled")
def unenrolled_hosts(db: Session = Depends(get_db), user: User = Depends(_analyst)) -> list[dict]:
    """Return discovered hosts not yet enrolled as assets."""
    enrolled_ips = {a.ip_address for a in db.scalars(select(Asset).where(Asset.organization_id == user.organization_id)).all() if a.ip_address}
    hosts = db.scalars(select(DiscoveredHost).where(
        DiscoveredHost.organization_id == user.organization_id,
        DiscoveredHost.is_enrolled == False,
    )).all()
    result = []
    for h in hosts:
        if h.ip_address not in enrolled_ips:
            result.append(_host_out(h))
        else:
            h.is_enrolled = True
    return result


def _run_scan(cidr: str, ports: list[int], timeout_ms: int, org_id: int, scan_id: str) -> None:
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        net = ip_network(cidr, strict=False)
        timeout_s = timeout_ms / 1000.0
        for host in net.hosts():
            ip = str(host)
            open_ports: list[int] = []
            for port in ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(timeout_s)
                    result = sock.connect_ex((ip, port))
                    sock.close()
                    if result == 0:
                        open_ports.append(port)
                except Exception:
                    pass
            if not open_ports:
                continue
            try:
                hostname = socket.getfqdn(ip)
                if hostname == ip:
                    hostname = None
            except Exception:
                hostname = None
            existing = db.scalar(select(DiscoveredHost).where(
                DiscoveredHost.organization_id == org_id,
                DiscoveredHost.ip_address == ip,
            ))
            now = datetime.now(timezone.utc)
            if existing:
                existing.open_ports = json.dumps(open_ports)
                existing.last_seen = now
                existing.scan_id = scan_id
                if hostname:
                    existing.hostname = hostname
            else:
                db.add(DiscoveredHost(
                    organization_id=org_id, ip_address=ip, hostname=hostname,
                    open_ports=json.dumps(open_ports), scan_id=scan_id,
                    first_seen=now, last_seen=now,
                ))
        db.commit()
    finally:
        db.close()


def _host_out(h: DiscoveredHost) -> dict:
    return {
        "id": h.id, "ip_address": h.ip_address, "hostname": h.hostname,
        "open_ports": json.loads(h.open_ports) if h.open_ports else [],
        "os_guess": h.os_guess, "is_enrolled": h.is_enrolled,
        "first_seen": h.first_seen.isoformat(), "last_seen": h.last_seen.isoformat(),
        "scan_id": h.scan_id,
    }


# ── Incident Timeline ─────────────────────────────────────────────────────────

@router.get("/incidents/{incident_id}/timeline")
def incident_timeline(incident_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> list[dict]:
    incident = db.get(Incident, incident_id)
    if not incident or incident.organization_id != user.organization_id:
        raise HTTPException(404)
    events = db.scalars(select(IncidentTimeline).where(
        IncidentTimeline.incident_id == incident_id
    ).order_by(IncidentTimeline.created_at)).all()
    return [{"id": e.id, "event_type": e.event_type, "body": e.body,
             "author_email": e.author_email, "created_at": e.created_at.isoformat()} for e in events]


@router.post("/incidents/{incident_id}/timeline", status_code=201)
def add_timeline_event(
    incident_id: int,
    payload: TimelineEvent,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> dict:
    incident = db.get(Incident, incident_id)
    if not incident or incident.organization_id != user.organization_id:
        raise HTTPException(404)
    event = IncidentTimeline(
        incident_id=incident_id,
        event_type=payload.event_type,
        body=payload.description or "",
        author_email=user.email,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return {"id": event.id, "event_type": event.event_type, "body": event.body,
            "author_email": event.author_email, "created_at": event.created_at.isoformat()}


# ── Playbooks ─────────────────────────────────────────────────────────────────

@router.get("/playbooks")
def list_playbooks(db: Session = Depends(get_db), user: User = Depends(_analyst)) -> list[dict]:
    playbooks = db.scalars(select(Playbook).where(
        Playbook.organization_id == user.organization_id
    ).order_by(Playbook.name)).all()
    return [_playbook_out(p) for p in playbooks]


@router.post("/playbooks", status_code=201)
def create_playbook(payload: PlaybookCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    playbook = Playbook(
        organization_id=user.organization_id,
        created_by=user.email,
        name=payload.name,
        description=payload.description,
        trigger_type=payload.trigger_type,
        steps_json=json.dumps(payload.steps),
    )
    db.add(playbook)
    db.commit()
    db.refresh(playbook)
    return _playbook_out(playbook)


@router.get("/playbooks/{playbook_id}")
def get_playbook(playbook_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    playbook = db.get(Playbook, playbook_id)
    if not playbook or playbook.organization_id != user.organization_id:
        raise HTTPException(404)
    return _playbook_out(playbook)


@router.patch("/playbooks/{playbook_id}")
def update_playbook(playbook_id: int, payload: PlaybookCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    playbook = db.get(Playbook, playbook_id)
    if not playbook or playbook.organization_id != user.organization_id:
        raise HTTPException(404)
    playbook.name = payload.name
    if payload.description is not None:
        playbook.description = payload.description
    playbook.trigger_type = payload.trigger_type
    playbook.steps_json = json.dumps(payload.steps)
    db.commit()
    db.refresh(playbook)
    return _playbook_out(playbook)


@router.delete("/playbooks/{playbook_id}", status_code=204)
def delete_playbook(playbook_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    playbook = db.get(Playbook, playbook_id)
    if not playbook or playbook.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(playbook)
    db.commit()


def _playbook_out(p: Playbook) -> dict:
    return {
        "id": p.id, "name": p.name, "description": p.description,
        "trigger_type": p.trigger_type, "enabled": p.enabled,
        "steps": json.loads(p.steps_json) if p.steps_json else [],
        "created_by": p.created_by, "created_at": p.created_at.isoformat(),
    }


# ── Playbook execution ────────────────────────────────────────────────────────

def _execute_step(step: dict, context: dict, db, user: User) -> dict:
    """Execute a single playbook step. Returns {status, output}."""
    action = step.get("action", "").lower()
    params = step.get("params", {})
    org_id = user.organization_id

    try:
        if action == "send_alert" or action == "create_alert":
            title = params.get("title", step.get("title", "Playbook Alert"))
            severity = params.get("severity", "High")
            from app.models import Alert as AlertModel
            db.add(AlertModel(
                organization_id=org_id,
                title=title,
                severity=severity,
                source="Playbook",
                source_ref=str(context.get("trigger_ref", "")),
                status="Open",
                details=params.get("details", f"Created by playbook step: {step.get('title', '')}"),
                asset_hostname=context.get("asset_hostname", ""),
            ))
            db.flush()
            return {"status": "completed", "output": f"Alert '{title}' ({severity}) created"}

        elif action == "create_incident":
            title = params.get("title", f"Incident from playbook: {context.get('playbook_name', '')}")
            inc = Incident(
                organization_id=org_id,
                title=title,
                severity=params.get("severity", "High"),
                status="Open",
                owner=user.email,
                summary=params.get("summary", step.get("description", "")),
            )
            db.add(inc)
            db.flush()
            return {"status": "completed", "output": f"Incident #{inc.id} '{title}' created"}

        elif action == "isolate_host":
            hostname = params.get("hostname") or context.get("asset_hostname", "")
            asset = db.scalar(select(Asset).where(Asset.hostname == hostname, Asset.organization_id == org_id)) if hostname else None
            if asset:
                asset.agent_status = "Isolated"
                db.flush()
                return {"status": "completed", "output": f"Asset '{hostname}' marked as Isolated"}
            return {"status": "skipped", "output": f"Asset '{hostname}' not found"}

        elif action == "block_ip":
            ip = params.get("ip") or context.get("remote_ip", "")
            if ip:
                from app.models import ThreatIOC
                ioc = ThreatIOC(
                    ioc_type="ip",
                    value=ip,
                    severity="High",
                    source="Playbook",
                    description=f"Blocked by playbook: {context.get('playbook_name', '')}",
                    active=True,
                    created_by=user.email,
                )
                db.add(ioc)
                db.flush()
                return {"status": "completed", "output": f"IP {ip} added to blocklist (IOC created)"}
            return {"status": "skipped", "output": "No IP specified"}

        elif action == "notify":
            title = params.get("title", step.get("title", "Playbook Notification"))
            severity = params.get("severity", "High")
            details = params.get("details", step.get("description", ""))
            asset = context.get("asset_hostname", "")
            from app.notification_service import notify_alert
            notify_alert(title, severity, details, asset, org_id)
            return {"status": "completed", "output": f"Notification sent: {title}"}

        elif action == "add_ioc":
            ioc_type = params.get("type", "hash")
            value = params.get("value", "")
            if value:
                from app.models import ThreatIOC
                db.add(ThreatIOC(
                    organization_id=org_id, ioc_type=ioc_type, value=value,
                    severity=params.get("severity", "Medium"),
                    source="Playbook", description=params.get("description", ""),
                    active=True, created_by=user.email,
                ))
                db.flush()
                return {"status": "completed", "output": f"IOC {ioc_type}:{value} added"}
            return {"status": "skipped", "output": "No IOC value provided"}

        else:
            # Unknown action — log as manual step
            return {"status": "completed", "output": f"Manual step: {step.get('description', step.get('title', action))}"}

    except Exception as exc:
        return {"status": "failed", "output": f"Error: {exc}"}


@router.post("/playbooks/{playbook_id}/run", status_code=201)
def run_playbook(
    playbook_id: int,
    payload: dict | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> dict:
    playbook = db.get(Playbook, playbook_id)
    if not playbook or playbook.organization_id != user.organization_id:
        raise HTTPException(404)

    steps = json.loads(playbook.steps_json) if playbook.steps_json else []
    context = {
        "playbook_name": playbook.name,
        "trigger_ref": (payload or {}).get("trigger_ref", ""),
        "asset_hostname": (payload or {}).get("asset_hostname", ""),
        "remote_ip": (payload or {}).get("remote_ip", ""),
    }

    step_results = []
    overall_status = "completed"
    for i, step in enumerate(steps):
        result = _execute_step(step, context, db, user)
        step_results.append({
            "step": i + 1,
            "title": step.get("title", f"Step {i + 1}"),
            "status": result["status"],
            "output": result["output"],
        })
        if result["status"] == "failed":
            overall_status = "partial"

    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        overall_status = "failed"
        logger.warning("Playbook run commit failed: %s", exc)

    run = PlaybookRun(
        playbook_id=playbook_id,
        trigger_type=(payload or {}).get("trigger_type", "manual"),
        trigger_ref=(payload or {}).get("trigger_ref"),
        status=overall_status,
        steps_result_json=json.dumps(step_results),
        started_by=user.email,
        completed_at=datetime.now(timezone.utc),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return _run_out(run)


@router.get("/playbooks/{playbook_id}/runs")
def list_playbook_runs(playbook_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> list[dict]:
    playbook = db.get(Playbook, playbook_id)
    if not playbook or playbook.organization_id != user.organization_id:
        raise HTTPException(404)
    runs = db.scalars(
        select(PlaybookRun).where(PlaybookRun.playbook_id == playbook_id)
        .order_by(PlaybookRun.started_at.desc()).limit(50)
    ).all()
    return [_run_out(r) for r in runs]


def _run_out(r: PlaybookRun) -> dict:
    return {
        "id": r.id,
        "playbook_id": r.playbook_id,
        "trigger_type": r.trigger_type,
        "trigger_ref": r.trigger_ref,
        "status": r.status,
        "steps_result": json.loads(r.steps_result_json) if r.steps_result_json else [],
        "started_by": r.started_by,
        "started_at": r.started_at.isoformat(),
        "completed_at": r.completed_at.isoformat() if r.completed_at else None,
    }


# ── Process tree ──────────────────────────────────────────────────────────────

@router.get("/assets/{asset_id}/process-tree")
def process_tree(asset_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)) -> list[dict]:
    """Return process snapshot as a tree (parent → children)."""
    asset = db.get(Asset, asset_id)
    if not asset or asset.organization_id != user.organization_id:
        raise HTTPException(404)
    procs = db.scalars(
        select(ProcessSnapshot).where(ProcessSnapshot.asset_id == asset_id)
        .order_by(ProcessSnapshot.pid)
    ).all()

    by_pid: dict[int, dict] = {}
    roots: list[dict] = []

    for p in procs:
        node = {
            "pid": p.pid, "name": p.name, "exe_path": p.exe_path,
            "cmd_line": p.cmd_line, "username": p.username,
            "cpu_percent": p.cpu_percent, "memory_mb": p.memory_mb,
            "parent_pid": p.parent_pid, "children": [],
        }
        by_pid[p.pid] = node

    for p in procs:
        node = by_pid[p.pid]
        ppid = p.parent_pid
        if ppid and ppid in by_pid and ppid != p.pid:
            by_pid[ppid]["children"].append(node)
        else:
            roots.append(node)

    return roots
