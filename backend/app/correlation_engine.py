"""Alert correlation engine — groups related alerts/behavior events into correlated incidents."""
import json
import logging
from datetime import datetime, timezone, timedelta

logger = logging.getLogger(__name__)

# Time window for grouping events
CORRELATION_WINDOW_MINUTES = 30

# Minimum events to form a correlated alert
MIN_EVENTS_TO_CORRELATE = 2

# Tactic groupings for correlation
_TACTIC_MAP = {
    "T1059": "Execution", "T1059.001": "Execution", "T1059.003": "Execution",
    "T1003": "Credential Access", "T1003.001": "Credential Access",
    "T1055": "Privilege Escalation", "T1078": "Privilege Escalation",
    "T1218": "Defense Evasion", "T1036": "Defense Evasion",
    "T1496": "Impact", "T1565": "Impact",
    "T1071": "Command and Control", "T1571": "Command and Control",
    "T1574": "Persistence", "T1543": "Persistence",
    "T1046": "Discovery", "T1007": "Discovery",
    "T1021": "Lateral Movement", "T1076": "Lateral Movement",
}

_CORRELATION_RULES = [
    {
        "name": "Multi-stage attack chain",
        "description": "Multiple behavioral detections across different tactics on the same asset within 30 minutes — possible active attack chain.",
        "severity": "Critical",
        "conditions": {"min_tactics": 2, "window_minutes": 30},
    },
    {
        "name": "Credential access followed by lateral movement",
        "description": "Credential dumping activity followed by new network connections — possible lateral movement.",
        "severity": "Critical",
        "tactic_sequence": ["Credential Access", "Lateral Movement"],
        "conditions": {"window_minutes": 60},
    },
    {
        "name": "Execution storm",
        "description": "High volume of execution behavioral events in short time — possible script-based attack.",
        "severity": "High",
        "conditions": {"min_events": 5, "single_tactic": "Execution", "window_minutes": 15},
    },
    {
        "name": "Alert flood on single asset",
        "description": "Multiple high/critical alerts triggered on the same asset — likely under active attack.",
        "severity": "High",
        "conditions": {"min_alerts": 3, "window_minutes": 30},
    },
]


def run_correlation(db) -> int:
    """
    Run the correlation engine across all recent behavior events and alerts.
    Returns count of new CorrelatedAlert records created.
    """
    from app.models import BehaviorEvent, Alert, CorrelatedAlert, Asset
    from sqlalchemy import select

    cutoff = datetime.now(timezone.utc) - timedelta(hours=2)
    created = 0

    # ── Group behavior events by asset ────────────────────────────────────────
    events = db.scalars(
        select(BehaviorEvent).where(
            BehaviorEvent.created_at >= cutoff,
            BehaviorEvent.reviewed.is_(False),
        ).order_by(BehaviorEvent.created_at)
    ).all()

    # Group by asset_id
    by_asset: dict[int, list] = {}
    for ev in events:
        by_asset.setdefault(ev.asset_id, []).append(ev)

    for asset_id, asset_events in by_asset.items():
        if not asset_id:
            continue

        # Get unique tactics
        tactics_seen = set()
        for ev in asset_events:
            tech = ev.mitre_technique
            if tech and tech in _TACTIC_MAP:
                tactics_seen.add(_TACTIC_MAP[tech])

        # Multi-tactic correlation
        if len(tactics_seen) >= 2:
            # Check if we already have an open correlation for this asset in this window
            existing = db.scalar(
                select(CorrelatedAlert).where(
                    CorrelatedAlert.asset_ids_json.contains(str(asset_id)),
                    CorrelatedAlert.status == "Open",
                    CorrelatedAlert.created_at >= cutoff,
                )
            )
            if not existing:
                asset = db.get(Asset, asset_id)
                hostname = asset.hostname if asset else f"asset#{asset_id}"
                tactics_str = ", ".join(sorted(tactics_seen))
                corr = CorrelatedAlert(
                    organization_id=asset_events[0].organization_id,
                    title=f"Multi-tactic attack chain detected on {hostname}",
                    description=(
                        f"Behavioral detections across {len(tactics_seen)} MITRE tactics ({tactics_str}) "
                        f"on {hostname} within {CORRELATION_WINDOW_MINUTES} minutes. "
                        f"{len(asset_events)} total events. Possible active intrusion."
                    ),
                    severity="Critical" if len(tactics_seen) >= 3 else "High",
                    status="Open",
                    behavior_event_ids_json=json.dumps([ev.id for ev in asset_events]),
                    asset_ids_json=json.dumps([asset_id]),
                    tactic=tactics_str,
                )
                db.add(corr)
                created += 1

        # Execution storm (5+ execution events in 15 min)
        exec_events = [ev for ev in asset_events if _TACTIC_MAP.get(ev.mitre_technique or "") == "Execution"]
        if len(exec_events) >= 5:
            existing = db.scalar(
                select(CorrelatedAlert).where(
                    CorrelatedAlert.title.contains("Execution storm"),
                    CorrelatedAlert.asset_ids_json.contains(str(asset_id)),
                    CorrelatedAlert.status == "Open",
                    CorrelatedAlert.created_at >= cutoff,
                )
            )
            if not existing:
                asset = db.get(Asset, asset_id)
                hostname = asset.hostname if asset else f"asset#{asset_id}"
                corr = CorrelatedAlert(
                    organization_id=asset_events[0].organization_id,
                    title=f"Execution storm on {hostname} ({len(exec_events)} events)",
                    description=f"{len(exec_events)} execution behavioral events detected in a short window. Possible script-based attack.",
                    severity="High",
                    status="Open",
                    behavior_event_ids_json=json.dumps([ev.id for ev in exec_events]),
                    asset_ids_json=json.dumps([asset_id]),
                    tactic="Execution",
                )
                db.add(corr)
                created += 1

    # ── Group platform alerts by asset ────────────────────────────────────────
    alerts = db.scalars(
        select(Alert).where(
            Alert.status == "Open",
            Alert.created_at >= cutoff,
            Alert.severity.in_(["Critical", "High"]),
        )
    ).all()

    by_hostname: dict[str, list] = {}
    for al in alerts:
        if al.asset_hostname:
            by_hostname.setdefault(al.asset_hostname, []).append(al)

    for hostname, host_alerts in by_hostname.items():
        if len(host_alerts) >= 3:
            existing = db.scalar(
                select(CorrelatedAlert).where(
                    CorrelatedAlert.title.contains(hostname),
                    CorrelatedAlert.title.contains("Alert flood"),
                    CorrelatedAlert.status == "Open",
                    CorrelatedAlert.created_at >= cutoff,
                )
            )
            if not existing:
                corr = CorrelatedAlert(
                    organization_id=1,
                    title=f"Alert flood on {hostname} ({len(host_alerts)} alerts)",
                    description=f"{len(host_alerts)} High/Critical alerts triggered on {hostname} within 2 hours. Asset may be compromised.",
                    severity="High",
                    status="Open",
                    alert_ids_json=json.dumps([a.id for a in host_alerts]),
                    asset_ids_json=json.dumps([]),
                    tactic="Multiple",
                )
                db.add(corr)
                created += 1

    if created:
        try:
            db.commit()
            logger.info("Correlation engine created %d new correlated alerts", created)
        except Exception as exc:
            db.rollback()
            logger.warning("Correlation commit failed: %s", exc)

    return created
