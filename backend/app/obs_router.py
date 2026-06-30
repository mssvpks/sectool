"""Phase 4 — Observability: logs, metrics, dashboards, alert rules."""
import json
import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Header, Request
from sqlalchemy import desc, distinct, func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    Alert, Asset, Dashboard, DashboardWidget, Deployment, Finding,
    LogEntry, MetricPoint, MetricSeries, ObsAlertRule, RumEvent, RumSession, User,
)
from app.security import current_user, require_role

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/obs", tags=["Observability"])

_analyst = require_role("Admin", "Analyst")

# ── Helpers ───────────────────────────────────────────────────────────────────

def _metric_op(operator: str, value: float, threshold: float) -> bool:
    if operator == ">":  return value > threshold
    if operator == "<":  return value < threshold
    if operator == "<=": return value <= threshold
    if operator == "==": return value == threshold
    return value >= threshold


def _check_alert_rules(db: Session, series: MetricSeries, value: float) -> None:
    rules = db.scalars(
        select(ObsAlertRule).where(
            ObsAlertRule.series_id == series.id,
            ObsAlertRule.enabled.is_(True),
        )
    ).all()
    for rule in rules:
        if _metric_op(rule.operator, value, rule.threshold):
            db.add(Alert(
                title=f"Metric Alert: {rule.name}",
                severity=rule.severity,
                source="Observability",
                status="Open",
                details=f"Metric '{series.name}' value {value} {rule.operator} threshold {rule.threshold}.",
                asset_hostname="platform",
                created_at=datetime.now(timezone.utc),
            ))


def _resolve_widget(widget: DashboardWidget, db: Session, org_id: int) -> dict | list:
    cfg = json.loads(widget.config_json) if widget.config_json else {}

    if widget.widget_type == "metric_chart":
        series_id = cfg.get("series_id")
        hours = cfg.get("hours", 24)
        since = datetime.now(timezone.utc) - timedelta(hours=hours)
        pts = db.scalars(
            select(MetricPoint)
            .where(MetricPoint.series_id == series_id, MetricPoint.timestamp >= since)
            .order_by(MetricPoint.timestamp).limit(500)
        ).all()
        return [{"timestamp": p.timestamp.isoformat(), "value": p.value} for p in pts]

    if widget.widget_type == "stat":
        source = cfg.get("source", "alerts_open")
        org_assets = select(Asset.id).where(Asset.organization_id == org_id)
        if source == "alerts_open":
            v = db.query(Alert).filter(Alert.status == "Open").count()
        elif source == "assets_total":
            v = db.query(Asset).filter(Asset.organization_id == org_id).count()
        elif source == "findings_critical":
            v = db.query(Finding).join(Asset).filter(
                Asset.organization_id == org_id, Finding.severity == "Critical", Finding.status == "Open"
            ).count()
        elif source == "metric_latest":
            pt = db.scalar(
                select(MetricPoint)
                .where(MetricPoint.series_id == cfg.get("series_id"))
                .order_by(desc(MetricPoint.timestamp))
            )
            return {"value": pt.value if pt else None}
        elif source == "log_errors_1h":
            since = datetime.now(timezone.utc) - timedelta(hours=1)
            v = db.query(LogEntry).filter(
                LogEntry.organization_id == org_id,
                LogEntry.level.in_(["ERROR", "CRITICAL"]),
                LogEntry.timestamp >= since,
            ).count()
        else:
            v = 0
        return {"value": v}

    if widget.widget_type == "log_stream":
        level = cfg.get("level")
        src = cfg.get("source")
        limit = cfg.get("limit", 10)
        stmt = (
            select(LogEntry)
            .where(LogEntry.organization_id == org_id)
            .order_by(desc(LogEntry.timestamp)).limit(limit)
        )
        if level:
            stmt = stmt.where(LogEntry.level == level)
        if src:
            stmt = stmt.where(LogEntry.source == src)
        entries = db.scalars(stmt).all()
        return [{"timestamp": e.timestamp.isoformat(), "level": e.level, "message": e.message, "source": e.source} for e in entries]

    if widget.widget_type == "bar_chart":
        source = cfg.get("source", "findings_by_severity")
        if source == "findings_by_severity":
            rows = db.execute(
                select(Finding.severity, func.count(Finding.id))
                .join(Asset).where(Asset.organization_id == org_id).group_by(Finding.severity)
            ).all()
        elif source == "alerts_by_severity":
            rows = db.execute(select(Alert.severity, func.count(Alert.id)).group_by(Alert.severity)).all()
        elif source == "assets_by_criticality":
            rows = db.execute(
                select(Asset.criticality, func.count(Asset.id))
                .where(Asset.organization_id == org_id).group_by(Asset.criticality)
            ).all()
        else:
            rows = []
        return [{"label": label, "value": cnt} for label, cnt in rows]

    if widget.widget_type == "asset_health":
        total = db.query(Asset).filter(Asset.organization_id == org_id).count()
        online = db.query(Asset).filter(Asset.organization_id == org_id, Asset.agent_status == "Online").count()
        return {"total": total, "online": online, "offline": total - online}

    return {}


# ── Logs ──────────────────────────────────────────────────────────────────────

@router.post("/logs/ingest", status_code=204)
def ingest_logs(payload: list[dict], db: Session = Depends(get_db), user: User = Depends(current_user)):
    now = datetime.now(timezone.utc)
    for item in payload[:500]:
        ts_raw = item.get("timestamp")
        try:
            ts = datetime.fromisoformat(ts_raw) if ts_raw else now
        except (ValueError, TypeError):
            ts = now
        db.add(LogEntry(
            organization_id=user.organization_id,
            asset_id=item.get("asset_id"),
            source=str(item.get("source", "manual"))[:120],
            level=str(item.get("level", "INFO"))[:20].upper(),
            message=str(item.get("message", ""))[:4000],
            structured_json=json.dumps(item.get("structured", {})) if item.get("structured") else None,
            timestamp=ts,
        ))
    db.commit()


@router.get("/logs")
def search_logs(
    q: str = "",
    level: str = "",
    source: str = "",
    asset_id: int | None = None,
    hours: int = 24,
    limit: int = 200,
    offset: int = 0,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    stmt = (
        select(LogEntry)
        .where(LogEntry.organization_id == user.organization_id, LogEntry.timestamp >= since)
        .order_by(desc(LogEntry.timestamp))
        .limit(limit).offset(offset)
    )
    if level:
        stmt = stmt.where(LogEntry.level == level.upper())
    if source:
        stmt = stmt.where(LogEntry.source.ilike(f"%{source}%"))
    if asset_id:
        stmt = stmt.where(LogEntry.asset_id == asset_id)
    entries = db.scalars(stmt).all()
    result = [
        {
            "id": e.id, "source": e.source, "level": e.level, "message": e.message,
            "timestamp": e.timestamp, "asset_id": e.asset_id,
            "structured": json.loads(e.structured_json) if e.structured_json else {},
        }
        for e in entries
    ]
    if q:
        q_lower = q.lower()
        result = [r for r in result if q_lower in r["message"].lower() or q_lower in r["source"].lower()]
    return result


@router.get("/logs/sources")
def log_sources(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.scalars(
        select(distinct(LogEntry.source))
        .where(LogEntry.organization_id == user.organization_id)
        .order_by(LogEntry.source)
    ).all()
    return rows


@router.get("/logs/stats")
def log_stats(hours: int = 24, db: Session = Depends(get_db), user: User = Depends(current_user)):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    rows = db.execute(
        select(LogEntry.level, func.count(LogEntry.id))
        .where(LogEntry.organization_id == user.organization_id, LogEntry.timestamp >= since)
        .group_by(LogEntry.level)
    ).all()
    counts = {level: cnt for level, cnt in rows}
    total = sum(counts.values())
    return {"total": total, "by_level": counts, "hours": hours}


# ── Metrics ───────────────────────────────────────────────────────────────────

@router.get("/metrics")
def list_metrics(db: Session = Depends(get_db), user: User = Depends(current_user)):
    series = db.scalars(
        select(MetricSeries)
        .where(MetricSeries.organization_id == user.organization_id)
        .order_by(MetricSeries.name)
    ).all()
    result = []
    for s in series:
        latest = db.scalar(
            select(MetricPoint.value)
            .where(MetricPoint.series_id == s.id)
            .order_by(desc(MetricPoint.timestamp))
        )
        result.append({
            "id": s.id, "name": s.name, "unit": s.unit,
            "description": s.description,
            "tags": json.loads(s.tags_json) if s.tags_json else {},
            "created_at": s.created_at, "latest": latest,
        })
    return result


@router.post("/metrics", status_code=201)
def create_metric(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    name = payload.get("name", "").strip()
    if not name:
        raise HTTPException(400, "name is required")
    s = MetricSeries(
        organization_id=user.organization_id,
        name=name,
        unit=payload.get("unit"),
        description=payload.get("description"),
        tags_json=json.dumps(payload.get("tags", {})),
    )
    db.add(s); db.commit(); db.refresh(s)
    return {"id": s.id, "name": s.name, "unit": s.unit, "description": s.description, "created_at": s.created_at}


@router.delete("/metrics/{series_id}", status_code=204)
def delete_metric(series_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    s = _get_series(series_id, user, db)
    db.delete(s); db.commit()


@router.get("/metrics/{series_id}/points")
def get_points(
    series_id: int,
    hours: int = 24,
    limit: int = 500,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    s = _get_series(series_id, user, db)
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    pts = db.scalars(
        select(MetricPoint)
        .where(MetricPoint.series_id == s.id, MetricPoint.timestamp >= since)
        .order_by(MetricPoint.timestamp).limit(limit)
    ).all()
    return [{"timestamp": p.timestamp, "value": p.value} for p in pts]


@router.post("/metrics/{series_id}/points", status_code=204)
def push_points(
    series_id: int,
    payload: list[dict],
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    s = _get_series(series_id, user, db)
    now = datetime.now(timezone.utc)
    last_value = None
    for item in payload[:1000]:
        ts_raw = item.get("timestamp")
        try:
            ts = datetime.fromisoformat(ts_raw) if ts_raw else now
        except (ValueError, TypeError):
            ts = now
        value = float(item.get("value", 0))
        db.add(MetricPoint(series_id=s.id, value=value, timestamp=ts))
        last_value = value
    if last_value is not None:
        _check_alert_rules(db, s, last_value)
    db.commit()


# ── Alert rules ───────────────────────────────────────────────────────────────

@router.get("/alert-rules")
def list_alert_rules(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.execute(
        select(ObsAlertRule, MetricSeries)
        .join(MetricSeries, ObsAlertRule.series_id == MetricSeries.id)
        .where(ObsAlertRule.organization_id == user.organization_id)
        .order_by(ObsAlertRule.name)
    ).all()
    return [
        {
            "id": r.id, "name": r.name, "operator": r.operator, "threshold": r.threshold,
            "severity": r.severity, "enabled": r.enabled, "created_by": r.created_by,
            "series_id": r.series_id, "series_name": s.name, "series_unit": s.unit,
        }
        for r, s in rows
    ]


@router.post("/alert-rules", status_code=201)
def create_alert_rule(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    series_id = payload.get("series_id")
    if not series_id:
        raise HTTPException(400, "series_id is required")
    _get_series(series_id, user, db)
    rule = ObsAlertRule(
        organization_id=user.organization_id,
        series_id=series_id,
        name=payload.get("name", f"Rule on series {series_id}"),
        operator=payload.get("operator", ">="),
        threshold=float(payload.get("threshold", 0)),
        severity=payload.get("severity", "High"),
        enabled=payload.get("enabled", True),
        created_by=user.email,
    )
    db.add(rule); db.commit(); db.refresh(rule)
    return {"id": rule.id, "name": rule.name}


@router.patch("/alert-rules/{rule_id}")
def update_alert_rule(rule_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    rule = db.get(ObsAlertRule, rule_id)
    if not rule or rule.organization_id != user.organization_id:
        raise HTTPException(404, "Rule not found")
    for f in ("name", "operator", "threshold", "severity", "enabled"):
        if f in payload:
            setattr(rule, f, payload[f])
    db.commit()
    return {"id": rule.id}


@router.delete("/alert-rules/{rule_id}", status_code=204)
def delete_alert_rule(rule_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    rule = db.get(ObsAlertRule, rule_id)
    if not rule or rule.organization_id != user.organization_id:
        raise HTTPException(404, "Rule not found")
    db.delete(rule); db.commit()


# ── Dashboards ────────────────────────────────────────────────────────────────

@router.get("/dashboards")
def list_dashboards(db: Session = Depends(get_db), user: User = Depends(current_user)):
    dashboards = db.scalars(
        select(Dashboard)
        .where(Dashboard.organization_id == user.organization_id)
        .order_by(Dashboard.name)
    ).all()
    return [
        {
            "id": d.id, "name": d.name, "description": d.description,
            "created_by": d.created_by, "created_at": d.created_at,
            "widget_count": len(d.widgets),
        }
        for d in dashboards
    ]


@router.post("/dashboards", status_code=201)
def create_dashboard(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    name = payload.get("name", "").strip()
    if not name:
        raise HTTPException(400, "name is required")
    d = Dashboard(
        organization_id=user.organization_id,
        name=name,
        description=payload.get("description"),
        created_by=user.email,
    )
    db.add(d); db.commit(); db.refresh(d)
    return {"id": d.id, "name": d.name, "created_at": d.created_at}


@router.get("/dashboards/{dashboard_id}")
def get_dashboard(dashboard_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    d = _get_dashboard(dashboard_id, user, db)
    widgets_out = []
    for w in d.widgets:
        cfg = json.loads(w.config_json) if w.config_json else {}
        data = _resolve_widget(w, db, user.organization_id)
        widgets_out.append({
            "id": w.id, "widget_type": w.widget_type, "title": w.title,
            "config": cfg, "position": w.position, "width": w.width, "data": data,
        })
    return {
        "id": d.id, "name": d.name, "description": d.description,
        "created_by": d.created_by, "created_at": d.created_at,
        "widgets": widgets_out,
    }


@router.put("/dashboards/{dashboard_id}")
def update_dashboard(dashboard_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    d = _get_dashboard(dashboard_id, user, db)
    for f in ("name", "description"):
        if f in payload:
            setattr(d, f, payload[f])
    db.commit()
    return {"id": d.id, "name": d.name}


@router.delete("/dashboards/{dashboard_id}", status_code=204)
def delete_dashboard(dashboard_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    d = _get_dashboard(dashboard_id, user, db)
    db.delete(d); db.commit()


@router.post("/dashboards/{dashboard_id}/widgets", status_code=201)
def add_widget(dashboard_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    d = _get_dashboard(dashboard_id, user, db)
    valid_types = {"metric_chart", "stat", "log_stream", "bar_chart", "asset_health"}
    wtype = payload.get("widget_type", "stat")
    if wtype not in valid_types:
        raise HTTPException(400, f"widget_type must be one of {valid_types}")
    position = len(d.widgets)
    w = DashboardWidget(
        dashboard_id=d.id,
        widget_type=wtype,
        title=payload.get("title", wtype.replace("_", " ").title()),
        config_json=json.dumps(payload.get("config", {})),
        position=position,
        width=payload.get("width", 2),
    )
    db.add(w); db.commit(); db.refresh(w)
    return {"id": w.id, "widget_type": w.widget_type, "title": w.title, "position": w.position}


@router.patch("/dashboards/{dashboard_id}/widgets/{widget_id}")
def update_widget(dashboard_id: int, widget_id: int, payload: dict,
                  db: Session = Depends(get_db), user: User = Depends(_analyst)):
    w = db.get(DashboardWidget, widget_id)
    if not w or w.dashboard_id != dashboard_id:
        raise HTTPException(404, "Widget not found")
    _get_dashboard(dashboard_id, user, db)  # auth check
    for f in ("title", "width", "position"):
        if f in payload:
            setattr(w, f, payload[f])
    if "config" in payload:
        w.config_json = json.dumps(payload["config"])
    db.commit()
    return {"id": w.id}


@router.delete("/dashboards/{dashboard_id}/widgets/{widget_id}", status_code=204)
def delete_widget(dashboard_id: int, widget_id: int,
                  db: Session = Depends(get_db), user: User = Depends(_analyst)):
    w = db.get(DashboardWidget, widget_id)
    if not w or w.dashboard_id != dashboard_id:
        raise HTTPException(404, "Widget not found")
    _get_dashboard(dashboard_id, user, db)  # auth check
    db.delete(w); db.commit()


# ── helpers ───────────────────────────────────────────────────────────────────

def _get_series(series_id: int, user: User, db: Session) -> MetricSeries:
    s = db.get(MetricSeries, series_id)
    if not s or s.organization_id != user.organization_id:
        raise HTTPException(404, "Metric series not found")
    return s


def _get_dashboard(dashboard_id: int, user: User, db: Session) -> Dashboard:
    d = db.get(Dashboard, dashboard_id)
    if not d or d.organization_id != user.organization_id:
        raise HTTPException(404, "Dashboard not found")
    return d


# ── Deployment Markers ────────────────────────────────────────────────────────

def _deploy_out(d: Deployment) -> dict:
    return {
        "id": d.id, "service_name": d.service_name, "version": d.version,
        "environment": d.environment, "deployed_by": d.deployed_by,
        "commit_sha": d.commit_sha, "description": d.description,
        "deploy_time": d.deploy_time, "created_at": d.created_at,
    }


@router.get("/deployments")
def list_deployments(
    service_name: str | None = None,
    environment: str | None = None,
    hours: int = 168,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    stmt = select(Deployment).where(
        Deployment.organization_id == user.organization_id,
        Deployment.deploy_time >= since,
    )
    if service_name:
        stmt = stmt.where(Deployment.service_name == service_name)
    if environment:
        stmt = stmt.where(Deployment.environment == environment)
    deploys = db.scalars(stmt.order_by(desc(Deployment.deploy_time)).limit(200)).all()
    return [_deploy_out(d) for d in deploys]


@router.post("/deployments", status_code=201)
def create_deployment(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    raw_dt = payload.get("deploy_time")
    deploy_time = datetime.fromisoformat(raw_dt) if isinstance(raw_dt, str) else (raw_dt or datetime.now(timezone.utc))
    d = Deployment(
        organization_id=user.organization_id,
        service_name=payload.get("service_name", "unknown"),
        version=payload.get("version", "0.0.0"),
        environment=payload.get("environment", "production"),
        deployed_by=payload.get("deployed_by", user.email),
        commit_sha=payload.get("commit_sha"),
        description=payload.get("description"),
        deploy_time=deploy_time,
    )
    db.add(d)
    db.commit()
    db.refresh(d)
    return _deploy_out(d)


@router.delete("/deployments/{deployment_id}", status_code=204)
def delete_deployment(deployment_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    d = db.get(Deployment, deployment_id)
    if not d or d.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(d)
    db.commit()


# ── Real User Monitoring (RUM) ────────────────────────────────────────────────

def _session_out(s: RumSession) -> dict:
    return {
        "id": s.id, "session_id": s.session_id, "application_id": s.application_id,
        "page_url": s.page_url, "device_type": s.device_type, "country": s.country,
        "page_views": s.page_views, "actions": s.actions, "errors": s.errors,
        "lcp_ms": s.lcp_ms, "fid_ms": s.fid_ms, "cls_score": s.cls_score,
        "start_time": s.start_time, "end_time": s.end_time, "duration_ms": s.duration_ms,
    }


@router.post("/rum/ingest", status_code=201)
async def rum_ingest(
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Public RUM ingest — browser SDK posts here.
    Resolves org from X-SecTool-App-Id header.
    """
    app_id = request.headers.get("x-sectool-app-id", "default")
    from app.models import Integration
    intg = db.scalar(select(Integration).where(Integration.config_json.contains(app_id)))
    org_id = intg.organization_id if intg else 1

    payload = await request.json()
    events: list[dict] = payload if isinstance(payload, list) else [payload]
    created = 0
    for ev in events:
        session_id = ev.get("session_id", "unknown")
        # Upsert session
        session = db.scalar(select(RumSession).where(RumSession.session_id == session_id))
        if not session:
            session = RumSession(
                organization_id=org_id,
                session_id=session_id,
                application_id=app_id,
                page_url=ev.get("page_url"),
                user_agent=ev.get("user_agent"),
                country=ev.get("country"),
                device_type=ev.get("device_type", "desktop"),
            )
            db.add(session)
            db.flush()
        event_type = ev.get("type", ev.get("event_type", "custom"))
        if event_type == "pageview":
            session.page_views = (session.page_views or 0) + 1
        elif event_type in ("click", "action"):
            session.actions = (session.actions or 0) + 1
        elif event_type == "error":
            session.errors = (session.errors or 0) + 1
        elif event_type == "vitals":
            if "lcp" in ev:
                session.lcp_ms = ev["lcp"]
            if "fid" in ev:
                session.fid_ms = ev["fid"]
            if "cls" in ev:
                session.cls_score = ev["cls"]

        rum_event = RumEvent(
            organization_id=org_id,
            session_id=session_id,
            event_type=event_type,
            page_url=ev.get("page_url"),
            element=ev.get("element"),
            duration_ms=ev.get("duration_ms") or ev.get("duration"),
            error_message=ev.get("error_message") or ev.get("message"),
            resource_url=ev.get("resource_url"),
            resource_type=ev.get("resource_type"),
            custom_name=ev.get("name"),
            attributes_json=json.dumps(ev.get("attributes", {})),
        )
        db.add(rum_event)
        created += 1
    db.commit()
    return {"accepted": created}


@router.get("/rum/sessions")
def list_rum_sessions(
    application_id: str | None = None,
    hours: int = 24,
    limit: int = 200,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    stmt = select(RumSession).where(
        RumSession.organization_id == user.organization_id,
        RumSession.start_time >= since,
    )
    if application_id:
        stmt = stmt.where(RumSession.application_id == application_id)
    sessions = db.scalars(stmt.order_by(desc(RumSession.start_time)).limit(limit)).all()
    return [_session_out(s) for s in sessions]


@router.get("/rum/sessions/{session_id}/events")
def rum_session_events(session_id: str, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    events = db.scalars(
        select(RumEvent).where(
            RumEvent.session_id == session_id,
            RumEvent.organization_id == user.organization_id,
        ).order_by(RumEvent.timestamp)
    ).all()
    return [
        {
            "id": e.id, "event_type": e.event_type, "page_url": e.page_url,
            "element": e.element, "duration_ms": e.duration_ms,
            "error_message": e.error_message, "resource_url": e.resource_url,
            "resource_type": e.resource_type, "custom_name": e.custom_name,
            "timestamp": e.timestamp,
        }
        for e in events
    ]


@router.get("/rum/vitals")
def rum_vitals(
    application_id: str | None = None,
    hours: int = 24,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    """Aggregate Core Web Vitals for the given time window."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    stmt = select(RumSession).where(
        RumSession.organization_id == user.organization_id,
        RumSession.start_time >= since,
    )
    if application_id:
        stmt = stmt.where(RumSession.application_id == application_id)
    sessions = db.scalars(stmt).all()

    lcps = [s.lcp_ms for s in sessions if s.lcp_ms is not None]
    fids = [s.fid_ms for s in sessions if s.fid_ms is not None]
    clss = [s.cls_score for s in sessions if s.cls_score is not None]

    def p75(vals):
        if not vals:
            return None
        s = sorted(vals)
        return round(s[int(len(s) * 0.75)], 2)

    total_errors = sum(s.errors for s in sessions)
    total_sessions = len(sessions)

    return {
        "sessions": total_sessions,
        "total_errors": total_errors,
        "lcp_p75_ms": p75(lcps),
        "fid_p75_ms": p75(fids),
        "cls_p75": p75(clss),
        "lcp_good_pct": round(sum(1 for v in lcps if v < 2500) / len(lcps) * 100, 1) if lcps else None,
        "fid_good_pct": round(sum(1 for v in fids if v < 100) / len(fids) * 100, 1) if fids else None,
        "cls_good_pct": round(sum(1 for v in clss if v < 0.1) / len(clss) * 100, 1) if clss else None,
    }
