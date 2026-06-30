"""Match incoming agent telemetry against active IOCs and raise alerts."""
import json
import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models import Alert, Asset, FimEvent, NetworkFlow, ProcessSnapshot, ThreatHit, ThreatIOC

logger = logging.getLogger(__name__)


def _hit(db: Session, ioc: ThreatIOC, asset: Asset, matched_value: str, context: dict) -> None:
    hit = ThreatHit(
        organization_id=asset.organization_id,
        ioc_id=ioc.id,
        asset_id=asset.id,
        matched_value=matched_value,
        context_json=json.dumps(context),
        technique_id=ioc.technique_id,
        matched_at=datetime.now(timezone.utc),
    )
    db.add(hit)
    db.add(Alert(
        organization_id=asset.organization_id,
        title=f"IOC Match [{ioc.ioc_type.upper()}]: {ioc.value[:80]}",
        severity=ioc.severity,
        source="EDR",
        status="open",
        details=f"Asset {asset.hostname} matched {ioc.ioc_type} IOC: {matched_value[:200]}. {ioc.description or ''}",
        asset_hostname=asset.hostname,
        created_at=datetime.now(timezone.utc),
    ))


def match_all(db: Session, asset: Asset, processes: list[ProcessSnapshot], flows: list[NetworkFlow], fim: list[FimEvent]) -> int:
    iocs: list[ThreatIOC] = db.query(ThreatIOC).filter(ThreatIOC.active.is_(True)).all()
    if not iocs:
        return 0

    ioc_map: dict[str, list[ThreatIOC]] = {}
    for ioc in iocs:
        ioc_map.setdefault(ioc.ioc_type, []).append(ioc)

    hits = 0

    # IP matches
    for ioc in ioc_map.get("ip", []):
        for flow in flows:
            if flow.remote_addr and ioc.value.lower() == flow.remote_addr.lower():
                _hit(db, ioc, asset, flow.remote_addr, {"remote_port": flow.remote_port, "process": flow.process_name, "pid": flow.pid})
                hits += 1

    # Domain matches (substring in remote_addr or cmd_line)
    for ioc in ioc_map.get("domain", []):
        needle = ioc.value.lower()
        for flow in flows:
            if flow.remote_addr and needle in flow.remote_addr.lower():
                _hit(db, ioc, asset, flow.remote_addr, {"remote_port": flow.remote_port, "process": flow.process_name})
                hits += 1
                break

    # File hash matches
    for ioc in ioc_map.get("hash", []):
        for event in fim:
            if event.file_hash and ioc.value.lower() == event.file_hash.lower():
                _hit(db, ioc, asset, event.file_hash, {"path": event.path, "event_type": event.event_type})
                hits += 1

    # Process name matches
    for ioc in ioc_map.get("process", []):
        needle = ioc.value.lower()
        for proc in processes:
            if needle in proc.name.lower():
                _hit(db, ioc, asset, proc.name, {"pid": proc.pid, "exe": proc.exe_path, "user": proc.username})
                hits += 1

    # Command-line matches
    for ioc in ioc_map.get("cmdline", []):
        needle = ioc.value.lower()
        for proc in processes:
            if proc.cmd_line and needle in proc.cmd_line.lower():
                _hit(db, ioc, asset, proc.cmd_line[:200], {"pid": proc.pid, "name": proc.name})
                hits += 1

    return hits
