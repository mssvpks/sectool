"""Database Monitoring router — pg_stat_statements style query analysis."""

import hashlib
import json
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import DbMonitorConfig, DbQuerySample, User
from app.security import current_user, require_role

router = APIRouter(prefix="/api/dbmon", tags=["Database Monitoring"])
_analyst = require_role("Admin", "Analyst")

SLOW_QUERY_THRESHOLD_MS = 100.0


def _config_out(c: DbMonitorConfig) -> dict:
    return {
        "id": c.id, "name": c.name, "db_type": c.db_type, "host": c.host,
        "port": c.port, "database_name": c.database_name, "username": c.username,
        "enabled": c.enabled, "collection_interval_seconds": c.collection_interval_seconds,
        "created_by": c.created_by, "created_at": c.created_at,
    }


def _normalize_query(query: str) -> str:
    """Replace literals with $N placeholders (simple heuristic normalization)."""
    import re
    # Replace string literals
    q = re.sub(r"'[^']*'", "?", query)
    # Replace numbers
    q = re.sub(r"\b\d+\b", "?", q)
    # Collapse whitespace
    q = re.sub(r"\s+", " ", q).strip()
    return q


# ── Config CRUD ───────────────────────────────────────────────────────────────

@router.get("/configs")
def list_configs(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    configs = db.scalars(
        select(DbMonitorConfig)
        .where(DbMonitorConfig.organization_id == user.organization_id)
        .order_by(DbMonitorConfig.name)
    ).all()
    return [_config_out(c) for c in configs]


@router.post("/configs", status_code=201)
def create_config(payload: dict, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    c = DbMonitorConfig(
        organization_id=user.organization_id,
        name=payload.get("name", "Database"),
        db_type=payload.get("db_type", "postgresql"),
        host=payload.get("host", "localhost"),
        port=payload.get("port", 5432),
        database_name=payload.get("database_name"),
        username=payload.get("username"),
        enabled=payload.get("enabled", True),
        collection_interval_seconds=payload.get("collection_interval_seconds", 60),
        created_by=user.email,
    )
    db.add(c)
    db.commit()
    db.refresh(c)
    return _config_out(c)


@router.patch("/configs/{config_id}")
def update_config(config_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    c = db.get(DbMonitorConfig, config_id)
    if not c or c.organization_id != user.organization_id:
        raise HTTPException(404)
    for k in {"name", "db_type", "host", "port", "database_name", "username", "enabled", "collection_interval_seconds"}:
        if k in payload:
            setattr(c, k, payload[k])
    db.commit()
    db.refresh(c)
    return _config_out(c)


@router.delete("/configs/{config_id}", status_code=204)
def delete_config(config_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    c = db.get(DbMonitorConfig, config_id)
    if not c or c.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(c)
    db.commit()


# ── Query Samples Ingest (called by DB agents) ────────────────────────────────

@router.post("/configs/{config_id}/samples", status_code=201)
def ingest_samples(
    config_id: int,
    payload: list[dict],
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    """Bulk ingest query stat samples from a database agent."""
    c = db.get(DbMonitorConfig, config_id)
    if not c or c.organization_id != user.organization_id:
        raise HTTPException(404)
    created = 0
    for sample in payload:
        raw_query = sample.get("query", "")
        normalized = _normalize_query(raw_query)
        q_hash = hashlib.sha256(normalized.encode()).hexdigest()
        mean_ms = float(sample.get("mean_time_ms", 0))
        qs = DbQuerySample(
            organization_id=user.organization_id,
            config_id=config_id,
            query_hash=q_hash,
            query_normalized=normalized,
            calls=int(sample.get("calls", 1)),
            total_time_ms=float(sample.get("total_time_ms", mean_ms)),
            mean_time_ms=mean_ms,
            max_time_ms=float(sample.get("max_time_ms", mean_ms)),
            rows_returned=int(sample.get("rows_returned", 0)),
            cache_hit_ratio=sample.get("cache_hit_ratio"),
            is_slow=mean_ms >= SLOW_QUERY_THRESHOLD_MS,
        )
        db.add(qs)
        created += 1
    db.commit()
    return {"ingested": created}


# ── Query Analysis ────────────────────────────────────────────────────────────

@router.get("/queries")
def list_queries(
    config_id: int | None = None,
    slow_only: bool = False,
    hours: int = 24,
    limit: int = 100,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    stmt = select(DbQuerySample).where(
        DbQuerySample.organization_id == user.organization_id,
        DbQuerySample.collected_at >= since,
    )
    if config_id:
        stmt = stmt.where(DbQuerySample.config_id == config_id)
    if slow_only:
        stmt = stmt.where(DbQuerySample.is_slow.is_(True))
    samples = db.scalars(stmt.order_by(desc(DbQuerySample.mean_time_ms)).limit(limit)).all()
    return [
        {
            "id": s.id, "config_id": s.config_id, "query_normalized": s.query_normalized,
            "calls": s.calls, "total_time_ms": s.total_time_ms, "mean_time_ms": s.mean_time_ms,
            "max_time_ms": s.max_time_ms, "rows_returned": s.rows_returned,
            "cache_hit_ratio": s.cache_hit_ratio, "is_slow": s.is_slow,
            "collected_at": s.collected_at,
        }
        for s in samples
    ]


@router.get("/stats")
def db_stats(
    config_id: int | None = None,
    hours: int = 24,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    base = select(DbQuerySample).where(
        DbQuerySample.organization_id == user.organization_id,
        DbQuerySample.collected_at >= since,
    )
    if config_id:
        base = base.where(DbQuerySample.config_id == config_id)

    samples = db.scalars(base).all()
    total_calls = sum(s.calls for s in samples)
    total_time_ms = sum(s.total_time_ms for s in samples)
    slow_count = sum(1 for s in samples if s.is_slow)
    avg_mean = sum(s.mean_time_ms for s in samples) / len(samples) if samples else 0
    p99 = sorted(s.max_time_ms for s in samples)
    p99_val = p99[int(len(p99) * 0.99)] if p99 else 0

    top_slow = sorted(samples, key=lambda s: s.mean_time_ms, reverse=True)[:5]

    return {
        "total_queries": len(samples),
        "total_calls": total_calls,
        "total_time_ms": total_time_ms,
        "slow_queries": slow_count,
        "avg_mean_ms": round(avg_mean, 2),
        "p99_ms": round(p99_val, 2),
        "top_slow": [
            {"query": s.query_normalized[:200], "mean_ms": s.mean_time_ms, "calls": s.calls}
            for s in top_slow
        ],
    }


@router.get("/configs/{config_id}/test")
def test_connection(config_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    """Returns connection test status (simulation — agents do actual connectivity testing)."""
    c = db.get(DbMonitorConfig, config_id)
    if not c or c.organization_id != user.organization_id:
        raise HTTPException(404)
    # In a real deployment the agent would test this; here we return the config state
    return {"config_id": config_id, "host": c.host, "port": c.port, "status": "pending_agent_test",
            "message": "Deploy a SecTool DB agent on the target host to collect query statistics."}
