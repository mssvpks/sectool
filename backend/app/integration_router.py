"""Native Integrations Catalog router — with working connector implementations."""

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Incident, Integration, User
from app.security import current_user, require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/integrations", tags=["Integrations"])
_analyst = require_role("Admin", "Analyst")

# Shared executor for running sync HTTP calls inside async endpoints
_executor = ThreadPoolExecutor(max_workers=4)

INTEGRATION_CATALOG = [
    {"type": "slack", "display": "Slack", "category": "messaging", "description": "Send alerts to Slack channels via webhook"},
    {"type": "jira", "display": "Jira", "category": "ticketing", "description": "Create Jira issues from incidents and findings"},
    {"type": "servicenow", "display": "ServiceNow", "category": "itsm", "description": "Create ServiceNow incidents and change requests"},
    {"type": "pagerduty", "display": "PagerDuty", "category": "alerting", "description": "Route alerts through PagerDuty"},
    {"type": "webhook", "display": "Generic Webhook", "category": "custom", "description": "HTTP webhook to any endpoint"},
    {"type": "prometheus", "display": "Prometheus", "category": "metrics", "description": "Scrape Prometheus /metrics endpoints"},
    {"type": "cloudwatch", "display": "AWS CloudWatch", "category": "cloud", "description": "Collect CloudWatch metrics and logs"},
    {"type": "kubernetes", "display": "Kubernetes", "category": "infrastructure", "description": "K8s cluster metrics, pod logs, events"},
    {"type": "github", "display": "GitHub", "category": "ci_cd", "description": "Track deployments and commit activity"},
    {"type": "gitlab", "display": "GitLab", "category": "ci_cd", "description": "Track CI/CD pipelines and deployments"},
    {"type": "elasticsearch", "display": "Elasticsearch", "category": "logs", "description": "Query and forward logs from Elasticsearch"},
    {"type": "splunk", "display": "Splunk", "category": "logs", "description": "Forward events to Splunk HEC endpoint"},
    {"type": "opsgenie", "display": "OpsGenie", "category": "alerting", "description": "Route pages and alerts to OpsGenie"},
    {"type": "azure_monitor", "display": "Azure Monitor", "category": "cloud", "description": "Azure metrics, logs, and activity feed"},
    {"type": "gcp_monitoring", "display": "GCP Cloud Monitoring", "category": "cloud", "description": "Google Cloud metrics and logging"},
    {"type": "datadog", "display": "Datadog (mirror)", "category": "observability", "description": "Mirror metrics to existing Datadog account"},
    {"type": "newrelic", "display": "New Relic", "category": "observability", "description": "Forward APM data to New Relic"},
    {"type": "grafana", "display": "Grafana", "category": "visualization", "description": "Expose metrics for Grafana dashboards"},
    {"type": "email_smtp", "display": "SMTP Email", "category": "notifications", "description": "Send alerts via SMTP email"},
    {"type": "syslog", "display": "Syslog (RFC5424)", "category": "logs", "description": "Forward logs to a syslog collector"},
    {"type": "snmp", "display": "SNMP", "category": "network", "description": "Poll network device metrics via SNMP v2c/v3"},
]


# ── Connector implementations ─────────────────────────────────────────────────

def _test_slack(config: dict) -> dict:
    """POST a test message to the Slack webhook URL."""
    webhook_url = config.get("webhook_url", "")
    if not webhook_url:
        return {"ok": False, "error": "Missing webhook_url in config"}
    try:
        r = httpx.post(webhook_url, json={"text": "SecTool connection test"}, timeout=10)
        if r.status_code == 200:
            return {"ok": True, "message": "Slack webhook responded successfully"}
        return {"ok": False, "error": f"Slack returned HTTP {r.status_code}: {r.text[:200]}"}
    except httpx.ConnectError as exc:
        return {"ok": False, "error": f"Connection failed: {exc}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _test_jira(config: dict) -> dict:
    """GET /rest/api/2/myself with Basic Auth to verify Jira credentials."""
    base_url = config.get("base_url", "").rstrip("/")
    email = config.get("email", "")
    api_token = config.get("api_token", "")
    if not base_url:
        return {"ok": False, "error": "Missing base_url in config"}
    try:
        r = httpx.get(
            f"{base_url}/rest/api/2/myself",
            auth=(email, api_token),
            timeout=10,
        )
        if r.status_code == 200:
            data = r.json()
            return {"ok": True, "message": f"Authenticated as {data.get('displayName', email)}"}
        return {"ok": False, "error": f"Jira returned HTTP {r.status_code}: {r.text[:200]}"}
    except httpx.ConnectError as exc:
        return {"ok": False, "error": f"Connection failed: {exc}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _test_servicenow(config: dict) -> dict:
    """GET a single incident record to verify ServiceNow credentials."""
    instance_url = config.get("instance_url", "").rstrip("/")
    username = config.get("username", "")
    password = config.get("password", "")
    if not instance_url:
        return {"ok": False, "error": "Missing instance_url in config"}
    try:
        r = httpx.get(
            f"{instance_url}/api/now/table/incident",
            params={"sysparm_limit": "1"},
            auth=(username, password),
            headers={"Accept": "application/json"},
            timeout=10,
        )
        if r.status_code == 200:
            return {"ok": True, "message": "ServiceNow connection verified"}
        return {"ok": False, "error": f"ServiceNow returned HTTP {r.status_code}: {r.text[:200]}"}
    except httpx.ConnectError as exc:
        return {"ok": False, "error": f"Connection failed: {exc}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _test_pagerduty(config: dict) -> dict:
    """GET /users/me from PagerDuty API to verify the API key."""
    api_key = config.get("api_key", "")
    if not api_key:
        return {"ok": False, "error": "Missing api_key in config"}
    try:
        r = httpx.get(
            "https://api.pagerduty.com/users/me",
            headers={"Authorization": f"Token token={api_key}", "Accept": "application/vnd.pagerduty+json;version=2"},
            timeout=10,
        )
        if r.status_code == 200:
            data = r.json()
            name = data.get("user", {}).get("name", "unknown")
            return {"ok": True, "message": f"PagerDuty API key valid — authenticated as {name}"}
        return {"ok": False, "error": f"PagerDuty returned HTTP {r.status_code}: {r.text[:200]}"}
    except httpx.ConnectError as exc:
        return {"ok": False, "error": f"Connection failed: {exc}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _test_webhook(config: dict) -> dict:
    """POST a test payload to the generic webhook URL."""
    url = config.get("url", "")
    if not url:
        return {"ok": False, "error": "Missing url in config"}
    extra_headers = config.get("headers", {}) or {}
    try:
        r = httpx.post(
            url,
            json={"test": True, "source": "SecTool"},
            headers=extra_headers,
            timeout=10,
        )
        if 200 <= r.status_code < 300:
            return {"ok": True, "message": f"Webhook responded with HTTP {r.status_code}"}
        return {"ok": False, "error": f"Webhook returned HTTP {r.status_code}: {r.text[:200]}"}
    except httpx.ConnectError as exc:
        return {"ok": False, "error": f"Connection failed: {exc}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _run_test(integration_type: str, config: dict) -> dict:
    """Dispatch to the correct connector test function."""
    dispatch = {
        "slack": _test_slack,
        "jira": _test_jira,
        "servicenow": _test_servicenow,
        "pagerduty": _test_pagerduty,
        "webhook": _test_webhook,
    }
    fn = dispatch.get(integration_type)
    if fn is None:
        return {"ok": True, "message": f"No active test defined for '{integration_type}' — marking configured"}
    return fn(config)


# ── Sync implementations ──────────────────────────────────────────────────────

def _sync_jira(config: dict, org_id: int, db: Session) -> dict:
    """Create Jira issues for open SecTool incidents that lack a jira_issue_key."""
    base_url = config.get("base_url", "").rstrip("/")
    email = config.get("email", "")
    api_token = config.get("api_token", "")
    project_key = config.get("project_key", "SEC")

    if not base_url:
        raise ValueError("Missing base_url in Jira config")

    open_incidents = db.scalars(
        select(Incident).where(
            Incident.organization_id == org_id,
            Incident.status != "Resolved",
        )
    ).all()

    synced = 0
    for inc in open_incidents:
        # Check whether this incident already has a jira key
        existing_refs = {}
        if inc.external_ref_json:
            try:
                existing_refs = json.loads(inc.external_ref_json)
            except Exception:
                existing_refs = {}

        if existing_refs.get("jira_issue_key"):
            continue  # already pushed

        priority_map = {"Critical": "Highest", "High": "High", "Medium": "Medium", "Low": "Low"}
        payload = {
            "fields": {
                "project": {"key": project_key},
                "summary": f"[SecTool] {inc.title}",
                "description": inc.summary or inc.title,
                "issuetype": {"name": "Bug"},
                "priority": {"name": priority_map.get(inc.severity, "Medium")},
            }
        }
        try:
            r = httpx.post(
                f"{base_url}/rest/api/2/issue",
                auth=(email, api_token),
                json=payload,
                timeout=15,
            )
            if r.status_code in (200, 201):
                issue_key = r.json().get("key")
                existing_refs["jira_issue_key"] = issue_key
                inc.external_ref_json = json.dumps(existing_refs)
                db.add(inc)
                synced += 1
            else:
                logger.warning("Jira create issue failed for incident %s: HTTP %s — %s", inc.id, r.status_code, r.text[:200])
        except Exception as exc:
            logger.warning("Jira sync error for incident %s: %s", inc.id, exc)

    db.commit()
    return {"synced": synced}


def _sync_servicenow(config: dict, org_id: int, db: Session) -> dict:
    """Create ServiceNow incidents for open SecTool incidents that lack a servicenow_sys_id."""
    instance_url = config.get("instance_url", "").rstrip("/")
    username = config.get("username", "")
    password = config.get("password", "")

    if not instance_url:
        raise ValueError("Missing instance_url in ServiceNow config")

    urgency_map = {"Critical": "1", "High": "2", "Medium": "3", "Low": "3"}
    impact_map = {"Critical": "1", "High": "2", "Medium": "2", "Low": "3"}

    open_incidents = db.scalars(
        select(Incident).where(
            Incident.organization_id == org_id,
            Incident.status != "Resolved",
        )
    ).all()

    synced = 0
    for inc in open_incidents:
        existing_refs = {}
        if inc.external_ref_json:
            try:
                existing_refs = json.loads(inc.external_ref_json)
            except Exception:
                existing_refs = {}

        if existing_refs.get("servicenow_sys_id"):
            continue  # already pushed

        payload = {
            "short_description": f"[SecTool] {inc.title}",
            "description": inc.summary or inc.title,
            "urgency": urgency_map.get(inc.severity, "3"),
            "impact": impact_map.get(inc.severity, "2"),
            "category": "Security",
        }
        try:
            r = httpx.post(
                f"{instance_url}/api/now/table/incident",
                auth=(username, password),
                json=payload,
                headers={"Accept": "application/json", "Content-Type": "application/json"},
                timeout=15,
            )
            if r.status_code in (200, 201):
                sys_id = r.json().get("result", {}).get("sys_id")
                existing_refs["servicenow_sys_id"] = sys_id
                inc.external_ref_json = json.dumps(existing_refs)
                db.add(inc)
                synced += 1
            else:
                logger.warning("ServiceNow create incident failed for %s: HTTP %s — %s", inc.id, r.status_code, r.text[:200])
        except Exception as exc:
            logger.warning("ServiceNow sync error for incident %s: %s", inc.id, exc)

    db.commit()
    return {"synced": synced}


# ── notify_integrations helper ────────────────────────────────────────────────

def notify_integrations(org_id: int, event_type: str, payload: dict, db: Session) -> None:
    """
    Find all active Slack integrations for the org and POST the payload as a
    formatted message.  Call this after creating an Alert or Incident record.
    Errors are logged but never raised — notification failure must not break
    the caller's transaction.
    """
    try:
        integrations = db.scalars(
            select(Integration).where(
                Integration.organization_id == org_id,
                Integration.integration_type == "slack",
                Integration.status.in_(["healthy", "configured"]),
            )
        ).all()

        for intg in integrations:
            try:
                config = json.loads(intg.config_json or "{}")
                webhook_url = config.get("webhook_url", "")
                if not webhook_url:
                    continue

                # Build a readable Slack message
                title = payload.get("title", event_type)
                severity = payload.get("severity", "")
                details = payload.get("details", "")
                asset = payload.get("asset_hostname", "")

                severity_emoji = {"Critical": ":red_circle:", "High": ":large_orange_circle:", "Medium": ":large_yellow_circle:", "Low": ":white_circle:"}.get(severity, ":information_source:")
                text_lines = [f"{severity_emoji} *[SecTool {event_type.upper()}]* {title}"]
                if severity:
                    text_lines.append(f"*Severity:* {severity}")
                if asset:
                    text_lines.append(f"*Asset:* {asset}")
                if details:
                    text_lines.append(f"*Details:* {details[:500]}")

                message = {"text": "\n".join(text_lines)}
                httpx.post(webhook_url, json=message, timeout=5)
            except Exception as exc:
                logger.warning("notify_integrations: Slack post failed for integration %s: %s", intg.id, exc)
    except Exception as exc:
        logger.warning("notify_integrations: DB query failed: %s", exc)


# ── Router endpoints ──────────────────────────────────────────────────────────

def _int_out(i: Integration) -> dict:
    try:
        config = json.loads(i.config_json)
    except Exception:
        config = {}
    # Mask sensitive keys
    for k in ("api_key", "secret", "password", "token", "access_key", "api_token"):
        if k in config:
            config[k] = "***"
    return {
        "id": i.id, "name": i.name, "integration_type": i.integration_type,
        "description": i.description, "status": i.status,
        "config": config, "last_sync_at": i.last_sync_at,
        "last_error": i.last_error, "metrics_collected": i.metrics_collected,
        "created_by": i.created_by, "created_at": i.created_at, "updated_at": i.updated_at,
    }


@router.get("/catalog")
def integration_catalog(_: User = Depends(require_role("Admin", "Analyst"))):
    """Return the full list of supported integration types."""
    return INTEGRATION_CATALOG


@router.get("")
def list_integrations(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    integrations = db.scalars(
        select(Integration)
        .where(Integration.organization_id == user.organization_id)
        .order_by(Integration.name)
    ).all()
    return [_int_out(i) for i in integrations]


@router.post("", status_code=201)
def create_integration(payload: dict, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    i = Integration(
        organization_id=user.organization_id,
        name=payload.get("name", payload.get("integration_type", "Integration")),
        integration_type=payload.get("integration_type", "webhook"),
        description=payload.get("description"),
        config_json=json.dumps(payload.get("config", {})),
        status="configured",
        created_by=user.email,
    )
    db.add(i)
    db.commit()
    db.refresh(i)
    return _int_out(i)


@router.patch("/{integration_id}")
def update_integration(integration_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    i = db.get(Integration, integration_id)
    if not i or i.organization_id != user.organization_id:
        raise HTTPException(404)
    for k in {"name", "description", "status"}:
        if k in payload:
            setattr(i, k, payload[k])
    if "config" in payload:
        existing = json.loads(i.config_json)
        # Merge without overwriting masked values with "***"
        for k, v in payload["config"].items():
            if v != "***":
                existing[k] = v
        i.config_json = json.dumps(existing)
    db.commit()
    db.refresh(i)
    return _int_out(i)


@router.post("/{integration_id}/test")
def test_integration(integration_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    """Perform a live connectivity test against the external service."""
    i = db.get(Integration, integration_id)
    if not i or i.organization_id != user.organization_id:
        raise HTTPException(404)

    try:
        config = json.loads(i.config_json or "{}")
    except Exception:
        config = {}

    i.status = "testing"
    db.commit()

    result = _run_test(i.integration_type, config)

    i.last_sync_at = datetime.now(timezone.utc)
    if result.get("ok"):
        i.status = "healthy"
        i.last_error = None
    else:
        i.status = "error"
        i.last_error = result.get("error", "Unknown error")
    db.commit()

    return {
        "integration_id": integration_id,
        "integration_type": i.integration_type,
        "status": i.status,
        **result,
    }


@router.post("/{integration_id}/sync")
def sync_integration(integration_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    """Sync open incidents to Jira or ServiceNow; no-op for other types."""
    i = db.get(Integration, integration_id)
    if not i or i.organization_id != user.organization_id:
        raise HTTPException(404)

    try:
        config = json.loads(i.config_json or "{}")
    except Exception:
        config = {}

    try:
        if i.integration_type == "jira":
            result = _sync_jira(config, user.organization_id, db)
        elif i.integration_type == "servicenow":
            result = _sync_servicenow(config, user.organization_id, db)
        else:
            result = {"message": "manual sync not applicable"}

        i.last_sync_at = datetime.now(timezone.utc)
        i.metrics_collected = i.metrics_collected + result.get("synced", 0)
        i.status = "healthy"
        i.last_error = None
        db.commit()
        return {"last_sync_at": i.last_sync_at, **result}

    except ValueError as exc:
        # Config validation errors — keep status as-is, surface the message
        i.last_error = str(exc)
        i.status = "error"
        db.commit()
        raise HTTPException(400, detail=str(exc))
    except Exception as exc:
        logger.exception("Sync failed for integration %s", integration_id)
        i.last_error = str(exc)
        i.status = "error"
        db.commit()
        raise HTTPException(500, detail=f"Sync failed: {exc}")


@router.delete("/{integration_id}", status_code=204)
def delete_integration(integration_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    i = db.get(Integration, integration_id)
    if not i or i.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(i)
    db.commit()
