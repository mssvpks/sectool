"""APM router — trace/span ingestion, service map, log pipelines."""
import json
import logging
import re
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ApmService, ApmSpan, ApmTrace, LogEntry, LogPipeline, User
from app.security import current_user, require_role

router = APIRouter(prefix="/api/apm", tags=["APM"])
logger = logging.getLogger(__name__)
_analyst = require_role("Admin", "Analyst")


# ── Services ──────────────────────────────────────────────────────────────────

@router.get("/services")
def list_services(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    services = db.scalars(
        select(ApmService).where(ApmService.organization_id == user.organization_id)
    ).all()
    out = []
    for svc in services:
        # Compute stats from recent traces
        cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        trace_count = db.scalar(
            select(func.count(ApmTrace.id)).where(
                ApmTrace.service_id == svc.id,
                ApmTrace.started_at >= cutoff,
            )
        ) or 0
        error_count = db.scalar(
            select(func.count(ApmTrace.id)).where(
                ApmTrace.service_id == svc.id,
                ApmTrace.started_at >= cutoff,
                ApmTrace.error.is_(True),
            )
        ) or 0
        avg_latency = db.scalar(
            select(func.avg(ApmTrace.duration_ms)).where(
                ApmTrace.service_id == svc.id,
                ApmTrace.started_at >= cutoff,
            )
        )
        out.append({
            "id": svc.id, "name": svc.name, "language": svc.language,
            "version": svc.version, "environment": svc.environment,
            "last_seen": svc.last_seen.isoformat() if svc.last_seen else None,
            "traces_1h": trace_count, "errors_1h": error_count,
            "error_rate": round(error_count / trace_count * 100, 1) if trace_count else 0,
            "avg_latency_ms": round(float(avg_latency), 1) if avg_latency else None,
        })
    return out


# ── Trace Ingestion ───────────────────────────────────────────────────────────

@router.post("/ingest", status_code=202)
def ingest_traces(payload: dict, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """
    Accept traces in OpenTelemetry-compatible format:
    {service: {name, language, version, environment}, traces: [{trace_id, root_operation,
     http_method, http_url, http_status, duration_ms, error, error_message, started_at,
     spans: [{span_id, parent_span_id, operation, resource, span_type, duration_ms, error, tags}]}]}
    """
    svc_info = payload.get("service", {})
    svc_name = svc_info.get("name", "unknown")

    svc = db.scalar(
        select(ApmService).where(
            ApmService.organization_id == user.organization_id,
            ApmService.name == svc_name,
        )
    )
    if not svc:
        svc = ApmService(
            organization_id=user.organization_id,
            name=svc_name,
            language=svc_info.get("language"),
            version=svc_info.get("version"),
            environment=svc_info.get("environment", "production"),
        )
        db.add(svc)
        db.flush()

    svc.last_seen = datetime.now(timezone.utc)

    traces_in = payload.get("traces", [])
    for t in traces_in[:100]:  # cap at 100 per request
        started_at = _parse_dt(t.get("started_at"))
        trace = ApmTrace(
            service_id=svc.id,
            trace_id=t.get("trace_id", ""),
            root_operation=t.get("root_operation", "/"),
            http_method=t.get("http_method"),
            http_url=t.get("http_url", "")[:500] if t.get("http_url") else None,
            http_status=t.get("http_status"),
            duration_ms=float(t.get("duration_ms", 0)),
            error=bool(t.get("error")),
            error_message=t.get("error_message"),
            span_count=len(t.get("spans", [])) + 1,
            started_at=started_at,
        )
        db.add(trace)

        for span in t.get("spans", [])[:50]:
            s = ApmSpan(
                trace_id=t.get("trace_id", ""),
                span_id=span.get("span_id", ""),
                parent_span_id=span.get("parent_span_id"),
                service_id=svc.id,
                operation=span.get("operation", ""),
                resource=span.get("resource", "")[:300] if span.get("resource") else None,
                span_type=span.get("span_type", "custom"),
                duration_ms=float(span.get("duration_ms", 0)),
                error=bool(span.get("error")),
                tags_json=json.dumps(span.get("tags", {})),
                started_at=started_at,
            )
            db.add(s)

    db.commit()
    return {"accepted": len(traces_in)}


# ── Trace Query ───────────────────────────────────────────────────────────────

@router.get("/traces")
def list_traces(
    service_id: int | None = None,
    error_only: bool = False,
    min_duration_ms: float | None = None,
    limit: int = 100,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    # Limit to org's services
    org_service_ids = db.scalars(
        select(ApmService.id).where(ApmService.organization_id == user.organization_id)
    ).all()

    q = select(ApmTrace).where(ApmTrace.service_id.in_(org_service_ids))
    if service_id:
        q = q.where(ApmTrace.service_id == service_id)
    if error_only:
        q = q.where(ApmTrace.error.is_(True))
    if min_duration_ms:
        q = q.where(ApmTrace.duration_ms >= min_duration_ms)

    traces = db.scalars(q.order_by(ApmTrace.started_at.desc()).limit(limit)).all()
    return [_trace_out(t) for t in traces]


@router.get("/traces/{trace_id}/spans")
def get_trace_spans(trace_id: str, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    spans = db.scalars(select(ApmSpan).where(ApmSpan.trace_id == trace_id)).all()
    return [_span_out(s) for s in spans]


@router.get("/stats")
def apm_stats(hours: int = 1, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    org_service_ids = db.scalars(
        select(ApmService.id).where(ApmService.organization_id == user.organization_id)
    ).all()
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    total = db.scalar(
        select(func.count(ApmTrace.id)).where(
            ApmTrace.service_id.in_(org_service_ids),
            ApmTrace.started_at >= cutoff,
        )
    ) or 0
    errors = db.scalar(
        select(func.count(ApmTrace.id)).where(
            ApmTrace.service_id.in_(org_service_ids),
            ApmTrace.started_at >= cutoff,
            ApmTrace.error.is_(True),
        )
    ) or 0
    avg_lat = db.scalar(
        select(func.avg(ApmTrace.duration_ms)).where(
            ApmTrace.service_id.in_(org_service_ids),
            ApmTrace.started_at >= cutoff,
        )
    )
    p95_lat = db.scalar(
        select(func.percentile_cont(0.95).within_group(ApmTrace.duration_ms)).where(
            ApmTrace.service_id.in_(org_service_ids),
            ApmTrace.started_at >= cutoff,
        )
    ) if org_service_ids else None

    return {
        "total_traces": total,
        "error_count": errors,
        "error_rate_pct": round(errors / total * 100, 2) if total else 0,
        "avg_latency_ms": round(float(avg_lat), 1) if avg_lat else None,
        "p95_latency_ms": round(float(p95_lat), 1) if p95_lat else None,
        "hours": hours,
    }


# ── Service Map ──────────────────────────────────────────────────────────────

@router.get("/service-map")
def get_service_map(hours: int = 24, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    """
    Build a service dependency graph from span tags.
    Spans tagged with upstream_service indicate a call from upstream_service → this service.
    Returns {nodes: [{id, name, error_rate, avg_latency_ms}], edges: [{source, target, call_count}]}.
    """
    from datetime import timedelta
    from sqlalchemy import func as sqlfunc

    org_svc_ids = db.scalars(
        select(ApmService.id).where(ApmService.organization_id == user.organization_id)
    ).all()
    if not org_svc_ids:
        return {"nodes": [], "edges": []}

    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    # Build service name map
    services = db.scalars(select(ApmService).where(ApmService.id.in_(org_svc_ids))).all()
    svc_map = {s.id: s for s in services}

    # Nodes: per-service stats
    nodes = []
    for svc in services:
        traces_q = select(ApmTrace).where(ApmTrace.service_id == svc.id, ApmTrace.started_at >= cutoff)
        total = db.scalar(select(sqlfunc.count()).select_from(traces_q.subquery())) or 0
        errors = db.scalar(
            select(sqlfunc.count()).select_from(
                traces_q.where(ApmTrace.error.is_(True)).subquery()
            )
        ) or 0
        avg_lat = db.scalar(
            select(sqlfunc.avg(ApmTrace.duration_ms)).where(
                ApmTrace.service_id == svc.id, ApmTrace.started_at >= cutoff
            )
        )
        nodes.append({
            "id": str(svc.id), "name": svc.name, "language": svc.language,
            "environment": svc.environment,
            "total_traces": total, "error_rate": round(errors / total * 100, 1) if total else 0,
            "avg_latency_ms": round(float(avg_lat), 1) if avg_lat else None,
        })

    # Edges: infer from span tags {upstream_service: "svc_name"}
    spans = db.scalars(
        select(ApmSpan).where(
            ApmSpan.service_id.in_(org_svc_ids),
            ApmSpan.started_at >= cutoff,
        ).limit(5000)
    ).all()

    edge_counts: dict[tuple[str, str], int] = {}
    svc_name_to_id = {s.name: str(s.id) for s in services}

    for span in spans:
        tags = json.loads(span.tags_json or "{}")
        upstream = tags.get("upstream_service") or tags.get("peer.service") or tags.get("db.system")
        if upstream and upstream in svc_name_to_id:
            key = (svc_name_to_id[upstream], str(span.service_id))
            edge_counts[key] = edge_counts.get(key, 0) + 1

    edges = [{"source": s, "target": t, "call_count": c} for (s, t), c in edge_counts.items()]

    return {"nodes": nodes, "edges": edges, "hours": hours}


# ── Log Pipelines ─────────────────────────────────────────────────────────────

@router.get("/pipelines")
def list_pipelines(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    pipes = db.scalars(
        select(LogPipeline).where(LogPipeline.organization_id == user.organization_id)
    ).all()
    return [_pipe_out(p) for p in pipes]


@router.post("/pipelines", status_code=201)
def create_pipeline(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    p = LogPipeline(
        organization_id=user.organization_id,
        name=payload["name"],
        description=payload.get("description"),
        source_filter=payload.get("source_filter"),
        enabled=payload.get("enabled", True),
        rules_json=json.dumps(payload.get("rules", [])),
        created_by=user.email,
    )
    db.add(p)
    db.commit()
    db.refresh(p)
    return _pipe_out(p)


@router.patch("/pipelines/{pipe_id}")
def update_pipeline(pipe_id: int, payload: dict,
                    db: Session = Depends(get_db), user: User = Depends(_analyst)):
    p = db.get(LogPipeline, pipe_id)
    if not p or p.organization_id != user.organization_id:
        raise HTTPException(404)
    for field in ("name", "description", "source_filter", "enabled"):
        if field in payload:
            setattr(p, field, payload[field])
    if "rules" in payload:
        p.rules_json = json.dumps(payload["rules"])
    db.commit()
    return _pipe_out(p)


@router.delete("/pipelines/{pipe_id}", status_code=204)
def delete_pipeline(pipe_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    p = db.get(LogPipeline, pipe_id)
    if not p or p.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(p)
    db.commit()


@router.post("/pipelines/{pipe_id}/test")
def test_pipeline(pipe_id: int, payload: dict,
                  db: Session = Depends(get_db), user: User = Depends(_analyst)):
    """Test a pipeline against a sample log message."""
    p = db.get(LogPipeline, pipe_id)
    if not p or p.organization_id != user.organization_id:
        raise HTTPException(404)
    sample = payload.get("message", "")
    rules = json.loads(p.rules_json or "[]")
    result = _apply_pipeline_rules(sample, rules)
    return {"input": sample, "output": result}


def _apply_pipeline_rules(message: str, rules: list) -> dict:
    """Apply pipeline rules to a log message, return extracted fields."""
    fields: dict = {"message": message}
    for rule in rules:
        rtype = rule.get("type", "regex")
        pattern = rule.get("pattern", "")
        target = rule.get("target_field", "extracted")

        try:
            if rtype == "regex":
                m = re.search(pattern, message)
                if m:
                    fields[target] = m.group(1) if m.lastindex else m.group(0)
            elif rtype == "json":
                parsed = json.loads(message)
                fields.update(parsed)
            elif rtype == "kv":
                # key=value pairs
                for kv in re.findall(r'(\w+)=([^\s,]+)', message):
                    fields[kv[0]] = kv[1]
            elif rtype == "grok":
                # Simplified grok: replace %{WORD:name} with named capture groups
                grok_pat = re.sub(r'%\{(\w+):(\w+)\}', r'(?P<\2>\\S+)', pattern)
                grok_pat = re.sub(r'%\{(\w+)\}', r'(?:\\S+)', grok_pat)
                m = re.search(grok_pat, message)
                if m:
                    fields.update(m.groupdict())
        except Exception:
            pass

    return fields


# ── Helpers ───────────────────────────────────────────────────────────────────

def _parse_dt(v) -> datetime:
    if isinstance(v, datetime):
        return v
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v / 1000, tz=timezone.utc)
    if isinstance(v, str):
        try:
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        except Exception:
            pass
    return datetime.now(timezone.utc)


def _trace_out(t: ApmTrace) -> dict:
    return {
        "id": t.id, "service_id": t.service_id, "trace_id": t.trace_id,
        "root_operation": t.root_operation, "http_method": t.http_method,
        "http_url": t.http_url, "http_status": t.http_status,
        "duration_ms": t.duration_ms, "error": t.error,
        "error_message": t.error_message, "span_count": t.span_count,
        "started_at": t.started_at.isoformat() if t.started_at else None,
    }


def _span_out(s: ApmSpan) -> dict:
    return {
        "id": s.id, "trace_id": s.trace_id, "span_id": s.span_id,
        "parent_span_id": s.parent_span_id, "service_id": s.service_id,
        "operation": s.operation, "resource": s.resource,
        "span_type": s.span_type, "duration_ms": s.duration_ms,
        "error": s.error, "tags": json.loads(s.tags_json or "{}"),
        "started_at": s.started_at.isoformat() if s.started_at else None,
    }


def _pipe_out(p: LogPipeline) -> dict:
    return {
        "id": p.id, "name": p.name, "description": p.description,
        "source_filter": p.source_filter, "enabled": p.enabled,
        "rules": json.loads(p.rules_json or "[]"),
        "created_by": p.created_by,
        "created_at": p.created_at.isoformat() if p.created_at else None,
    }
