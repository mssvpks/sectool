"""NVD CVE API v2 integration with local DB caching, risk scoring, and CISA KEV sync."""
import asyncio
import json
import logging
import os
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import CveCache, Finding

logger = logging.getLogger(__name__)

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_MODIFIED_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate={start}&lastModEndDate={end}&resultsPerPage=100"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_TTL_DAYS = 7

# In-memory sync status tracker (no extra DB table needed)
_sync_status: dict[str, Any] = {
    "last_sync_at": None,
    "last_synced_count": 0,
    "last_updated_findings": 0,
    "in_progress": False,
}

# SLA days by severity
SLA_DAYS = {"Critical": 7, "High": 30, "Medium": 90, "Low": 180}

# Risk multipliers
_CRIT_WEIGHT = {"Critical": 1.0, "High": 0.85, "Medium": 0.65, "Low": 0.40}
_ENV_WEIGHT  = {"Production": 1.0, "Staging": 0.75, "Development": 0.50}


def compute_risk_score(cvss: float, asset_criticality: str, environment: str) -> float:
    cw = _CRIT_WEIGHT.get(asset_criticality, 0.65)
    ew = _ENV_WEIGHT.get(environment, 1.0)
    return round(min(cvss * 10 * cw * ew, 100.0), 1)


def compute_due_date(severity: str, detected_at: datetime) -> datetime:
    days = SLA_DAYS.get(severity, 90)
    return detected_at + timedelta(days=days)


def sla_status(due_date: datetime | None) -> str:
    if not due_date:
        return "none"
    now = datetime.now(timezone.utc)
    due = due_date if due_date.tzinfo else due_date.replace(tzinfo=timezone.utc)
    delta = (due - now).days
    if delta < 0:
        return "overdue"
    if delta <= 7:
        return "at-risk"
    return "on-track"


def _fetch_nvd(cve_id: str) -> dict | None:
    url = f"{NVD_API}?cveId={cve_id}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SecTool/0.3"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return None
        return vulns[0].get("cve", {})
    except Exception as exc:
        logger.warning(f"NVD fetch failed for {cve_id}: {exc}")
        return None


def _parse_nvd(cve_data: dict) -> dict:
    desc = ""
    for d in cve_data.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break

    cvss_v3 = cvss_v2 = None
    vector = None
    severity = None

    metrics = cve_data.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key, [])
        if entries:
            data = entries[0].get("cvssData", {})
            cvss_v3 = data.get("baseScore")
            vector = data.get("vectorString")
            severity = data.get("baseSeverity", "").capitalize()
            break

    for entry in metrics.get("cvssMetricV2", []):
        cvss_v2 = entry.get("cvssData", {}).get("baseScore")
        if not severity:
            severity = entry.get("baseSeverity", "").capitalize()
        break

    published = cve_data.get("published")
    modified  = cve_data.get("lastModified")

    def _dt(s):
        if not s:
            return None
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00"))
        except Exception:
            return None

    return {
        "description": desc,
        "cvss_v3": cvss_v3,
        "cvss_v2": cvss_v2,
        "severity": severity,
        "vector_string": vector,
        "published_at": _dt(published),
        "modified_at":  _dt(modified),
    }


def get_cve(cve_id: str, db: Session) -> dict | None:
    """Return CVE detail from DB cache, refreshing if stale."""
    cached: CveCache | None = db.get(CveCache, cve_id)
    cutoff = datetime.now(timezone.utc) - timedelta(days=CACHE_TTL_DAYS)
    fetched = cached.fetched_at if cached else None
    if fetched and fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)

    if cached and fetched and fetched > cutoff:
        return _cache_to_dict(cached)

    raw = _fetch_nvd(cve_id)
    if raw is None:
        return _cache_to_dict(cached) if cached else None

    parsed = _parse_nvd(raw)
    if cached:
        for k, v in parsed.items():
            setattr(cached, k, v)
        cached.raw_json = json.dumps(raw)
        cached.fetched_at = datetime.now(timezone.utc)
    else:
        cached = CveCache(
            cve_id=cve_id,
            raw_json=json.dumps(raw),
            fetched_at=datetime.now(timezone.utc),
            **parsed,
        )
        db.add(cached)
    try:
        db.commit()
        db.refresh(cached)
    except Exception:
        db.rollback()
    return _cache_to_dict(cached)


def _cache_to_dict(c: CveCache) -> dict:
    return {
        "cve_id": c.cve_id,
        "description": c.description,
        "cvss_v3": c.cvss_v3,
        "cvss_v2": c.cvss_v2,
        "severity": c.severity,
        "vector_string": c.vector_string,
        "published_at": c.published_at,
        "modified_at": c.modified_at,
        "fetched_at": c.fetched_at,
    }


def sync_cisa_kev(db: Session) -> dict:
    """Download CISA Known Exploited Vulnerabilities and update Finding severity / cache."""
    try:
        req = urllib.request.Request(CISA_KEV_URL, headers={"User-Agent": "SecTool/0.3"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
        vulns = data.get("vulnerabilities", [])
    except Exception as exc:
        logger.warning("CISA KEV fetch failed: %s", exc)
        return {"error": str(exc)}

    kev_ids = {v["cveID"] for v in vulns if v.get("cveID")}
    kev_meta = {v["cveID"]: v for v in vulns if v.get("cveID")}

    findings = db.scalars(select(Finding).where(Finding.cve.in_(kev_ids))).all()
    updated = 0
    for f in findings:
        meta = kev_meta.get(f.cve, {})
        if f.severity != "Critical":
            f.severity = "Critical"
            updated += 1
        if not f.description or len(f.description) < 20:
            f.description = meta.get("shortDescription", f.description)

    if updated:
        db.commit()

    logger.info("CISA KEV sync: %d total KEV entries, %d findings upgraded to Critical", len(kev_ids), updated)
    return {"total_kev": len(kev_ids), "findings_updated": updated}


def sync_nvd_recent(db: Session, days_back: int = 3) -> dict:
    """Sync recently modified CVEs from NVD API v2 into the cache."""
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=days_back)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    url = NVD_MODIFIED_API.format(
        start=urllib.parse.quote(start.strftime(fmt)),
        end=urllib.parse.quote(now.strftime(fmt)),
    )
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SecTool/0.3"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read())
        vulns = data.get("vulnerabilities", [])
    except Exception as exc:
        logger.warning("NVD recent sync failed: %s", exc)
        return {"error": str(exc)}

    new_count = updated_count = 0
    for entry in vulns:
        cve_data = entry.get("cve", {})
        cve_id = cve_data.get("id", "")
        if not cve_id:
            continue
        parsed = _parse_nvd(cve_data)
        cached = db.get(CveCache, cve_id)
        if cached:
            for k, v in parsed.items():
                setattr(cached, k, v)
            cached.raw_json = json.dumps(cve_data)
            cached.fetched_at = now
            updated_count += 1
        else:
            db.add(CveCache(cve_id=cve_id, raw_json=json.dumps(cve_data), fetched_at=now, **parsed))
            new_count += 1
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        logger.error("NVD cache commit failed: %s", exc)

    logger.info("NVD recent sync: %d new, %d updated CVEs", new_count, updated_count)
    return {"new": new_count, "updated": updated_count}


def get_sync_status() -> dict:
    """Return the current in-memory CVE feed sync status."""
    return {
        "last_sync_at": _sync_status["last_sync_at"],
        "last_synced_count": _sync_status["last_synced_count"],
        "last_updated_findings": _sync_status["last_updated_findings"],
        "in_progress": _sync_status["in_progress"],
    }


async def sync_nvd_feed(db: Session, days_back: int = 7, organization_id: int | None = None) -> dict:
    """Pull CVEs published in the last `days_back` days from NVD 2.0 API,
    upsert into CveCache, and enrich matching Finding records with CVSS scores.

    Rate limits (without API key): 5 req / 30s → 6 s sleep between pages.
    Rate limits (with NVD_API_KEY): 50 req / 30s → no mandatory sleep needed.
    """
    global _sync_status
    _sync_status["in_progress"] = True

    nvd_api_key = os.environ.get("NVD_API_KEY", "")
    # NVD 2.0 requires ISO 8601 with timezone offset, e.g. 2024-01-01T00:00:00.000+00:00
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=days_back)
    # Format: YYYY-MM-DDTHH:MM:SS.000+00:00
    def _fmt_nvd_date(dt: datetime) -> str:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")

    pub_start = _fmt_nvd_date(start)
    pub_end = _fmt_nvd_date(now)

    results_per_page = 2000
    start_index = 0
    total_results = None
    synced = 0
    fetch_error = None

    headers = {"User-Agent": "SecTool/0.3"}
    if nvd_api_key:
        headers["apiKey"] = nvd_api_key

    fetched_cve_ids: list[str] = []

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            while True:
                params: dict[str, Any] = {
                    "pubStartDate": pub_start,
                    "pubEndDate": pub_end,
                    "resultsPerPage": results_per_page,
                    "startIndex": start_index,
                }
                if nvd_api_key:
                    params["apiKey"] = nvd_api_key

                logger.info(
                    "NVD feed sync: fetching startIndex=%d (days_back=%d)", start_index, days_back
                )
                resp = await client.get(NVD_API, params=params, headers=headers)
                resp.raise_for_status()
                data = resp.json()

                if total_results is None:
                    total_results = data.get("totalResults", 0)
                    logger.info("NVD feed sync: totalResults=%d", total_results)

                vulnerabilities = data.get("vulnerabilities", [])
                fetch_ts = datetime.now(timezone.utc)

                for entry in vulnerabilities:
                    cve_data = entry.get("cve", {})
                    cve_id = cve_data.get("id", "")
                    if not cve_id:
                        continue

                    parsed = _parse_nvd(cve_data)
                    cached: CveCache | None = db.get(CveCache, cve_id)
                    if cached:
                        for k, v in parsed.items():
                            setattr(cached, k, v)
                        cached.raw_json = json.dumps(cve_data)
                        cached.fetched_at = fetch_ts
                    else:
                        cached = CveCache(
                            cve_id=cve_id,
                            raw_json=json.dumps(cve_data),
                            fetched_at=fetch_ts,
                            **parsed,
                        )
                        db.add(cached)

                    fetched_cve_ids.append(cve_id)
                    synced += 1

                # Commit this page's worth of data
                try:
                    db.commit()
                except Exception as commit_exc:
                    db.rollback()
                    logger.error("NVD feed commit failed at page startIndex=%d: %s", start_index, commit_exc)

                start_index += len(vulnerabilities)
                # Check if we've fetched everything
                if start_index >= (total_results or 0) or not vulnerabilities:
                    break

                # Rate-limit sleep between paginated requests
                if nvd_api_key:
                    # 50 req/30s — no mandatory sleep, but be polite
                    pass
                else:
                    # 5 req/30s — 6s between requests
                    logger.debug("NVD rate-limit: sleeping 6s before next page")
                    await asyncio.sleep(6)

    except httpx.HTTPStatusError as exc:
        fetch_error = f"HTTP {exc.response.status_code}: {exc.response.text[:200]}"
        logger.error("NVD feed sync HTTP error: %s", fetch_error)
    except Exception as exc:
        fetch_error = str(exc)
        logger.error("NVD feed sync failed: %s", exc)

    # Enrich findings for the org whose CVE IDs match newly synced entries
    updated_findings = 0
    if fetched_cve_ids:
        try:
            stmt = select(Finding).where(Finding.cve.in_(fetched_cve_ids))
            if organization_id is not None:
                from app.models import Asset
                stmt = stmt.join(Asset, Finding.asset_id == Asset.id).where(
                    Asset.organization_id == organization_id
                )
            findings = db.scalars(stmt).all()

            for f in findings:
                cached = db.get(CveCache, f.cve)
                if cached and cached.cvss_v3 is not None:
                    f.cvss = cached.cvss_v3
                    updated_findings += 1

            if updated_findings:
                db.commit()
        except Exception as enrich_exc:
            db.rollback()
            logger.error("Finding enrichment failed: %s", enrich_exc)

    # Update in-memory status
    _sync_status["last_sync_at"] = datetime.now(timezone.utc).isoformat()
    _sync_status["last_synced_count"] = synced
    _sync_status["last_updated_findings"] = updated_findings
    _sync_status["in_progress"] = False

    result: dict[str, Any] = {"synced": synced, "updated_findings": updated_findings}
    if fetch_error:
        result["error"] = fetch_error
    logger.info("NVD feed sync complete: synced=%d, updated_findings=%d", synced, updated_findings)
    return result

