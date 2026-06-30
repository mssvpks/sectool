"""Threat graph builder — assets, alerts, behavior events, MITRE techniques."""
import json
import logging
from datetime import datetime, timezone, timedelta

logger = logging.getLogger(__name__)

_TACTIC_MAP = {
    "T1059": "Execution", "T1059.001": "Execution", "T1003": "Credential Access",
    "T1218": "Defense Evasion", "T1036": "Defense Evasion",
    "T1496": "Impact", "T1565": "Impact", "T1071": "C2", "T1571": "C2",
    "T1574": "Persistence", "T1543": "Persistence",
}


def build_threat_graph(org_id: int, db, hours: int = 24) -> dict:
    """
    Build a graph of assets → alerts/behavior_events → MITRE techniques.
    Returns {nodes: [...], edges: [...]} suitable for SVG rendering.
    """
    from app.models import Asset, Alert, BehaviorEvent, CorrelatedAlert
    from sqlalchemy import select

    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def _add_node(nid: str, ntype: str, label: str, severity: str = "low", extra: dict | None = None):
        if nid not in nodes:
            nodes[nid] = {"id": nid, "type": ntype, "label": label, "severity": severity, **(extra or {})}

    # ── Assets ────────────────────────────────────────────────────────────────
    assets = db.scalars(select(Asset).where(Asset.organization_id == org_id)).all()
    asset_map = {a.id: a for a in assets}

    for a in assets:
        _add_node(f"asset-{a.id}", "asset", a.hostname, "low",
                  {"ip": a.ip_address, "environment": a.environment, "criticality": a.criticality})

    # ── Alerts ────────────────────────────────────────────────────────────────
    alerts = db.scalars(
        select(Alert).where(
            Alert.organization_id == org_id,
            Alert.created_at >= cutoff,
            Alert.status == "Open",
        )
    ).all()

    for al in alerts:
        nid = f"alert-{al.id}"
        _add_node(nid, "alert", al.title[:50], al.severity.lower(),
                  {"source": al.source, "created_at": al.created_at.isoformat()})
        # Find asset by hostname
        matching = [a for a in assets if a.hostname == al.asset_hostname]
        if matching:
            edges.append({"source": f"asset-{matching[0].id}", "target": nid, "label": "triggered"})

    # ── Behavior events → MITRE techniques ───────────────────────────────────
    events = db.scalars(
        select(BehaviorEvent).where(
            BehaviorEvent.organization_id == org_id,
            BehaviorEvent.created_at >= cutoff,
        )
    ).all()

    for ev in events:
        ev_nid = f"bevent-{ev.id}"
        _add_node(ev_nid, "behavior", ev.rule_name[:50], ev.severity.lower(),
                  {"mitre": ev.mitre_technique, "event_type": ev.event_type})

        if ev.asset_id and ev.asset_id in asset_map:
            edges.append({"source": f"asset-{ev.asset_id}", "target": ev_nid, "label": "detected"})

        if ev.mitre_technique:
            tactic = _TACTIC_MAP.get(ev.mitre_technique, "Other")
            tech_nid = f"tech-{ev.mitre_technique}"
            _add_node(tech_nid, "technique", f"{ev.mitre_technique} ({tactic})",
                      "high" if tactic in ("Credential Access", "C2") else "medium",
                      {"technique": ev.mitre_technique, "tactic": tactic})
            edges.append({"source": ev_nid, "target": tech_nid, "label": "maps to"})

    # ── Correlated alerts ─────────────────────────────────────────────────────
    corrs = db.scalars(
        select(CorrelatedAlert).where(
            CorrelatedAlert.organization_id == org_id,
            CorrelatedAlert.created_at >= cutoff,
            CorrelatedAlert.status == "Open",
        )
    ).all()

    for c in corrs:
        cnid = f"corr-{c.id}"
        _add_node(cnid, "correlation", c.title[:50], c.severity.lower(),
                  {"tactic": c.tactic, "created_at": c.created_at.isoformat()})

        for asset_id in json.loads(c.asset_ids_json or "[]"):
            if asset_id in asset_map:
                edges.append({"source": f"asset-{asset_id}", "target": cnid, "label": "correlated"})

        for ev_id in json.loads(c.behavior_event_ids_json or "[]"):
            edges.append({"source": f"bevent-{ev_id}", "target": cnid, "label": "part of"})

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "hours": hours,
        "asset_count": len(assets),
        "alert_count": len(alerts),
        "event_count": len(events),
        "correlation_count": len(corrs),
    }
