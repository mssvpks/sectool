"""SLO management, synthetic monitoring, and threat feeds router."""

import json
import socket
import urllib.request
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.security import current_user, require_role
from app.database import get_db
from app.models import (
    Alert,
    MetricSeries,
    ServiceLevelObjective,
    SyntheticCheck,
    SyntheticResult,
    ThreatFeed,
    ThreatIOC,
    User,
)

router = APIRouter(prefix="/api/slo", tags=["SLO"])
_analyst = require_role("Admin", "Analyst")


# ── Pydantic ──────────────────────────────────────────────────────────────────

class SloCreate(BaseModel):
    name: str
    description: str | None = None
    service_name: str
    slo_type: str = "availability"
    target_percent: float = Field(99.9, ge=0.0, le=100.0)
    window_days: int = Field(28, ge=1, le=365)
    series_id: int | None = None


class SyntheticCreate(BaseModel):
    name: str
    check_type: str = "http"
    target_url: str
    interval_minutes: int = Field(5, ge=1, le=60)
    timeout_seconds: int = Field(10, ge=1, le=60)
    expected_status: int = 200
    keyword_match: str | None = None
    enabled: bool = True


class FeedCreate(BaseModel):
    name: str
    source_type: str = "manual"
    source_url: str | None = None
    description: str | None = None


class IocBulk(BaseModel):
    indicators: list[str]
    ioc_type: str
    severity: str = "High"
    description: str | None = None


# ── SLO ───────────────────────────────────────────────────────────────────────

@router.get("/slos")
def list_slos(db: Session = Depends(get_db), user: User = Depends(_analyst)) -> list[dict]:
    slos = db.scalars(select(ServiceLevelObjective).where(
        ServiceLevelObjective.organization_id == user.organization_id
    ).order_by(ServiceLevelObjective.name)).all()
    return [_slo_out(s) for s in slos]


@router.post("/slos", status_code=201)
def create_slo(payload: SloCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    slo = ServiceLevelObjective(
        organization_id=user.organization_id,
        created_by=user.email,
        **payload.model_dump(),
    )
    db.add(slo)
    db.commit()
    db.refresh(slo)
    return _slo_out(slo)


@router.get("/slos/{slo_id}")
def get_slo(slo_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    slo = db.get(ServiceLevelObjective, slo_id)
    if not slo or slo.organization_id != user.organization_id:
        raise HTTPException(404)
    return _slo_out(slo)


@router.delete("/slos/{slo_id}", status_code=204)
def delete_slo(slo_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    slo = db.get(ServiceLevelObjective, slo_id)
    if not slo or slo.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(slo)
    db.commit()


@router.post("/slos/{slo_id}/refresh")
def refresh_slo(slo_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    """Recompute SLO status from linked metric series."""
    slo = db.get(ServiceLevelObjective, slo_id)
    if not slo or slo.organization_id != user.organization_id:
        raise HTTPException(404)
    _compute_slo(slo, db)
    db.commit()
    db.refresh(slo)
    return _slo_out(slo)


def _compute_slo(slo: ServiceLevelObjective, db: Session) -> None:
    if not slo.series_id:
        return
    from app.models import MetricPoint
    cutoff = datetime.now(timezone.utc) - timedelta(days=slo.window_days)
    points = db.scalars(select(MetricPoint).where(
        MetricPoint.series_id == slo.series_id,
        MetricPoint.timestamp >= cutoff,
    ).order_by(MetricPoint.timestamp)).all()
    if not points:
        return
    values = [p.value for p in points]
    avg = sum(values) / len(values)
    slo.current_value = round(avg, 4)

    if slo.slo_type == "availability":
        ok_pct = sum(1 for v in values if v >= 1.0) / len(values) * 100
        slo.current_value = round(ok_pct, 4)
        target_ok_minutes = len(values) * slo.target_percent / 100
        actual_ok = sum(1 for v in values if v >= 1.0)
        slo.error_budget_remaining = round(actual_ok - target_ok_minutes, 1)
        if ok_pct < slo.target_percent - 1:
            slo.status = "breached"
        elif ok_pct < slo.target_percent:
            slo.status = "warning"
        else:
            slo.status = "healthy"


def _slo_out(s: ServiceLevelObjective) -> dict:
    return {
        "id": s.id, "name": s.name, "description": s.description,
        "service_name": s.service_name, "slo_type": s.slo_type,
        "target_percent": s.target_percent, "window_days": s.window_days,
        "series_id": s.series_id, "status": s.status,
        "current_value": s.current_value,
        "error_budget_remaining": s.error_budget_remaining,
        "created_by": s.created_by, "created_at": s.created_at.isoformat(),
    }


# ── Synthetic Monitoring ──────────────────────────────────────────────────────

@router.get("/synthetics")
def list_synthetics(db: Session = Depends(get_db), user: User = Depends(_analyst)) -> list[dict]:
    checks = db.scalars(select(SyntheticCheck).where(
        SyntheticCheck.organization_id == user.organization_id
    ).order_by(SyntheticCheck.name)).all()
    return [_check_out(c) for c in checks]


@router.post("/synthetics", status_code=201)
def create_synthetic(payload: SyntheticCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    check = SyntheticCheck(
        organization_id=user.organization_id,
        created_by=user.email,
        **payload.model_dump(),
    )
    db.add(check)
    db.commit()
    db.refresh(check)
    return _check_out(check)


@router.patch("/synthetics/{check_id}")
def update_synthetic(check_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    check = db.get(SyntheticCheck, check_id)
    if not check or check.organization_id != user.organization_id:
        raise HTTPException(404)
    allowed = {"name", "target_url", "interval_minutes", "timeout_seconds", "expected_status", "keyword_match", "enabled"}
    for k, v in payload.items():
        if k in allowed:
            setattr(check, k, v)
    db.commit()
    db.refresh(check)
    return _check_out(check)


@router.delete("/synthetics/{check_id}", status_code=204)
def delete_synthetic(check_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    check = db.get(SyntheticCheck, check_id)
    if not check or check.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(check)
    db.commit()


@router.post("/synthetics/{check_id}/run")
def run_synthetic(
    check_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> dict:
    check = db.get(SyntheticCheck, check_id)
    if not check or check.organization_id != user.organization_id:
        raise HTTPException(404)
    background_tasks.add_task(_run_check, check_id)
    return {"status": "queued", "check_id": check_id}


@router.get("/synthetics/{check_id}/results")
def check_results(
    check_id: int,
    limit: int = Query(50, ge=1, le=500),
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> list[dict]:
    check = db.get(SyntheticCheck, check_id)
    if not check or check.organization_id != user.organization_id:
        raise HTTPException(404)
    results = db.scalars(select(SyntheticResult).where(
        SyntheticResult.check_id == check_id
    ).order_by(SyntheticResult.checked_at.desc()).limit(limit)).all()
    return [{"id": r.id, "status": r.status, "latency_ms": r.latency_ms,
             "http_status": r.http_status, "error_message": r.error_message,
             "checked_at": r.checked_at.isoformat()} for r in results]


@router.get("/synthetics/{check_id}/uptime")
def check_uptime(
    check_id: int,
    hours: int = Query(24, ge=1, le=720),
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> dict:
    check = db.get(SyntheticCheck, check_id)
    if not check or check.organization_id != user.organization_id:
        raise HTTPException(404)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    results = db.scalars(select(SyntheticResult).where(
        SyntheticResult.check_id == check_id,
        SyntheticResult.checked_at >= cutoff,
    )).all()
    if not results:
        return {"uptime_pct": None, "total_checks": 0, "up": 0, "down": 0, "avg_latency_ms": None}
    up = sum(1 for r in results if r.status == "up")
    latencies = [r.latency_ms for r in results if r.latency_ms is not None]
    return {
        "uptime_pct": round(up / len(results) * 100, 2),
        "total_checks": len(results),
        "up": up, "down": len(results) - up,
        "avg_latency_ms": round(sum(latencies) / len(latencies)) if latencies else None,
    }


def _run_check(check_id: int) -> None:
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        check = db.get(SyntheticCheck, check_id)
        if not check:
            return
        now = datetime.now(timezone.utc)
        status = "down"
        latency_ms = None
        http_status_code = None
        error_msg = None
        try:
            start = datetime.now(timezone.utc)
            req = urllib.request.Request(check.target_url, headers={"User-Agent": "SecTool-Synthetic/1.0"})
            with urllib.request.urlopen(req, timeout=check.timeout_seconds) as resp:
                body = resp.read(4096).decode("utf-8", errors="ignore")
                http_status_code = resp.status
                elapsed = (datetime.now(timezone.utc) - start).total_seconds() * 1000
                latency_ms = int(elapsed)
                if http_status_code == check.expected_status:
                    if check.keyword_match and check.keyword_match not in body:
                        status = "degraded"
                        error_msg = f"Keyword '{check.keyword_match}' not found"
                    else:
                        status = "up"
                else:
                    status = "down"
                    error_msg = f"Expected {check.expected_status}, got {http_status_code}"
        except Exception as exc:
            error_msg = str(exc)[:480]

        result = SyntheticResult(
            check_id=check_id, status=status, latency_ms=latency_ms,
            http_status=http_status_code, error_message=error_msg, checked_at=now,
        )
        db.add(result)
        check.last_checked_at = now
        check.last_status = status
        check.last_latency_ms = latency_ms
        if status == "up":
            check.consecutive_failures = 0
        else:
            check.consecutive_failures = (check.consecutive_failures or 0) + 1
            if check.consecutive_failures >= 2:
                alert = Alert(
                    organization_id=check.organization_id,
                    title=f"Synthetic check FAILED: {check.name}",
                    description=error_msg or f"Check {check.target_url} is {status}",
                    severity="High", status="open",
                    source="synthetic", source_ref=str(check_id),
                )
                db.add(alert)
        db.commit()
    finally:
        db.close()


def _check_out(c: SyntheticCheck) -> dict:
    return {
        "id": c.id, "name": c.name, "check_type": c.check_type,
        "target_url": c.target_url, "interval_minutes": c.interval_minutes,
        "timeout_seconds": c.timeout_seconds, "expected_status": c.expected_status,
        "keyword_match": c.keyword_match, "enabled": c.enabled,
        "last_checked_at": c.last_checked_at.isoformat() if c.last_checked_at else None,
        "last_status": c.last_status, "last_latency_ms": c.last_latency_ms,
        "consecutive_failures": c.consecutive_failures,
        "created_by": c.created_by,
    }


# ── Threat Intelligence Feeds ─────────────────────────────────────────────────

@router.get("/feeds")
def list_feeds(db: Session = Depends(get_db), user: User = Depends(_analyst)) -> list[dict]:
    feeds = db.scalars(select(ThreatFeed).where(
        ThreatFeed.organization_id == user.organization_id
    ).order_by(ThreatFeed.name)).all()
    return [_feed_out(f) for f in feeds]


@router.post("/feeds", status_code=201)
def create_feed(payload: FeedCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    feed = ThreatFeed(organization_id=user.organization_id, created_by=user.email, **payload.model_dump())
    db.add(feed)
    db.commit()
    db.refresh(feed)
    return _feed_out(feed)


@router.patch("/feeds/{feed_id}")
def update_feed(feed_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    feed = db.get(ThreatFeed, feed_id)
    if not feed or feed.organization_id != user.organization_id:
        raise HTTPException(404)
    allowed = {"name", "source_type", "source_url", "description", "active"}
    for k, v in payload.items():
        if k in allowed:
            setattr(feed, k, v)
    db.commit()
    db.refresh(feed)
    return _feed_out(feed)


@router.delete("/feeds/{feed_id}", status_code=204)
def delete_feed(feed_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    feed = db.get(ThreatFeed, feed_id)
    if not feed or feed.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(feed)
    db.commit()


@router.post("/feeds/{feed_id}/sync")
def sync_feed(
    feed_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> dict:
    """Download IOCs from the feed's source_url and import them."""
    feed = db.get(ThreatFeed, feed_id)
    if not feed or feed.organization_id != user.organization_id:
        raise HTTPException(404)
    if not feed.source_url:
        raise HTTPException(400, "Feed has no source_url configured")
    background_tasks.add_task(_sync_feed_bg, feed_id)
    return {"status": "sync_started", "feed_id": feed_id}


def _detect_ioc_type(value: str) -> str:
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if len(value) in (32, 40, 56, 64, 128) and all(c in "0123456789abcdefABCDEF" for c in value):
        return "hash"
    if value.startswith("http://") or value.startswith("https://"):
        return "domain"
    if "." in value and "/" not in value and " " not in value:
        return "domain"
    return "domain"


def _parse_feed_records(raw: bytes, url: str, feed_name: str) -> list[dict]:
    """Parse feed data into [{ioc_type, value, severity, description}]."""
    import csv
    import io

    # AlienVault OTX JSON export
    if "alienvault" in url.lower() or "otx" in url.lower():
        try:
            data = json.loads(raw)
            results = data.get("results") or data.get("data", [])
            return [
                {
                    "ioc_type": r.get("type", "ip").lower().replace("ipv4", "ip").replace("ipv6", "ip").replace("url", "domain"),
                    "value": str(r.get("indicator", "")),
                    "severity": "High",
                    "description": f"AlienVault OTX feed: {feed_name}",
                }
                for r in results if r.get("indicator")
            ][:5000]
        except Exception:
            pass

    # Abuse.ch URLhaus CSV
    if "urlhaus" in url.lower() or "abuse.ch" in url.lower():
        records = []
        text = raw.decode("utf-8", errors="ignore")
        try:
            reader = csv.reader(io.StringIO(text))
            for row in reader:
                if not row or row[0].startswith("#"):
                    continue
                if len(row) >= 3:
                    val = row[2].strip()
                    if val and val != "url":
                        records.append({
                            "ioc_type": "domain",
                            "value": val,
                            "severity": "High",
                            "description": f"Abuse.ch URLhaus: {row[4].strip() if len(row) > 4 else ''}",
                        })
            return records[:5000]
        except Exception:
            pass

    # Generic JSON with array of strings or {type, value}
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            records = []
            for item in data[:5000]:
                if isinstance(item, str):
                    records.append({"ioc_type": _detect_ioc_type(item), "value": item,
                                    "severity": "High", "description": f"Feed: {feed_name}"})
                elif isinstance(item, dict):
                    val = item.get("indicator") or item.get("value") or item.get("ioc") or ""
                    if val:
                        records.append({"ioc_type": _detect_ioc_type(str(val)), "value": str(val),
                                        "severity": item.get("severity", "High"),
                                        "description": item.get("description", f"Feed: {feed_name}")})
            return records
    except Exception:
        pass

    # Plain text: one entry per line
    text = raw.decode("utf-8", errors="ignore")
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]
    return [
        {"ioc_type": _detect_ioc_type(line), "value": line,
         "severity": "High", "description": f"Feed: {feed_name}"}
        for line in lines[:5000]
    ]


def _sync_feed_bg(feed_id: int) -> None:
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        feed = db.get(ThreatFeed, feed_id)
        if not feed or not feed.source_url:
            return

        headers = {"User-Agent": "SecTool-ThreatFeed/1.0"}
        # AlienVault OTX requires API key header if available
        if "alienvault" in feed.source_url.lower():
            headers["X-OTX-API-KEY"] = "SecTool"   # public endpoint works without key

        req = urllib.request.Request(feed.source_url, headers=headers)
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read(2_097_152)   # 2MB max

        records = _parse_feed_records(raw, feed.source_url, feed.name)
        existing_vals = {ioc.value for ioc in db.query(ThreatIOC).filter(ThreatIOC.source == feed.name).all()}
        added = 0
        for rec in records:
            if rec["value"] in existing_vals or not rec["value"]:
                continue
            db.add(ThreatIOC(
                ioc_type=rec["ioc_type"],
                value=rec["value"][:1024],
                severity=rec["severity"],
                description=(rec.get("description") or "")[:500],
                source=feed.name,
                active=True,
                created_by="feed_sync",
            ))
            existing_vals.add(rec["value"])
            added += 1

        feed.indicator_count = (feed.indicator_count or 0) + added
        feed.last_sync_at = datetime.now(timezone.utc)
        db.commit()
        logger.info("Feed sync %s: imported %d IOCs", feed.name, added)
    except Exception as exc:
        logger.warning("Feed sync failed for feed %s: %s", feed_id, exc)
    finally:
        db.close()


logger = __import__("logging").getLogger(__name__)


@router.post("/feeds/{feed_id}/iocs")
def bulk_add_iocs(
    feed_id: int,
    payload: IocBulk,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> dict:
    """Bulk-import IOCs into the global IOC database from a feed."""
    feed = db.get(ThreatFeed, feed_id)
    if not feed or feed.organization_id != user.organization_id:
        raise HTTPException(404)
    added = 0
    for indicator in payload.indicators[:1000]:
        indicator = indicator.strip()
        if not indicator:
            continue
        ioc = ThreatIOC(
            ioc_type=payload.ioc_type,
            value=indicator,
            severity=payload.severity,
            description=(payload.description or f"From feed: {feed.name}"),
            active=True,
            created_by=user.email,
        )
        db.add(ioc)
        added += 1
    feed.indicator_count = (feed.indicator_count or 0) + added
    feed.last_sync_at = datetime.now(timezone.utc)
    db.commit()
    return {"added": added, "feed_id": feed_id}


def _feed_out(f: ThreatFeed) -> dict:
    return {
        "id": f.id, "name": f.name, "source_type": f.source_type,
        "source_url": f.source_url, "description": f.description,
        "last_sync_at": f.last_sync_at.isoformat() if f.last_sync_at else None,
        "indicator_count": f.indicator_count, "active": f.active,
        "created_by": f.created_by, "created_at": f.created_at.isoformat(),
    }
