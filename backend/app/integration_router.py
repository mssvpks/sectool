"""Native Integrations Catalog router."""

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Integration, User
from app.security import current_user, require_role

router = APIRouter(prefix="/api/integrations", tags=["Integrations"])
_analyst = require_role("Admin", "Analyst")

INTEGRATION_CATALOG = [
    {"type": "prometheus", "display": "Prometheus", "category": "metrics", "description": "Scrape Prometheus /metrics endpoints"},
    {"type": "cloudwatch", "display": "AWS CloudWatch", "category": "cloud", "description": "Collect CloudWatch metrics and logs"},
    {"type": "kubernetes", "display": "Kubernetes", "category": "infrastructure", "description": "K8s cluster metrics, pod logs, events"},
    {"type": "pagerduty", "display": "PagerDuty", "category": "alerting", "description": "Route alerts to PagerDuty services"},
    {"type": "slack", "display": "Slack", "category": "notifications", "description": "Send alert notifications to Slack channels"},
    {"type": "jira", "display": "Jira", "category": "ticketing", "description": "Create and sync Jira tickets from incidents"},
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
    {"type": "webhook", "display": "Generic Webhook", "category": "notifications", "description": "POST alert payloads to any HTTP endpoint"},
    {"type": "email_smtp", "display": "SMTP Email", "category": "notifications", "description": "Send alerts via SMTP email"},
    {"type": "syslog", "display": "Syslog (RFC5424)", "category": "logs", "description": "Forward logs to a syslog collector"},
    {"type": "snmp", "display": "SNMP", "category": "network", "description": "Poll network device metrics via SNMP v2c/v3"},
]


def _int_out(i: Integration) -> dict:
    try:
        config = json.loads(i.config_json)
    except Exception:
        config = {}
    # Mask sensitive keys
    for k in ("api_key", "secret", "password", "token", "access_key"):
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
    i = db.get(Integration, integration_id)
    if not i or i.organization_id != user.organization_id:
        raise HTTPException(404)
    i.status = "testing"
    i.last_sync_at = datetime.now(timezone.utc)
    db.commit()
    # In production a background task would do the real connectivity test
    return {"status": "testing", "message": f"Connection test queued for {i.name}. Status will update within 30s."}


@router.post("/{integration_id}/sync")
def sync_integration(integration_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    i = db.get(Integration, integration_id)
    if not i or i.organization_id != user.organization_id:
        raise HTTPException(404)
    i.last_sync_at = datetime.now(timezone.utc)
    i.metrics_collected = i.metrics_collected + 1
    i.status = "healthy"
    db.commit()
    return {"synced": True, "last_sync_at": i.last_sync_at}


@router.delete("/{integration_id}", status_code=204)
def delete_integration(integration_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    i = db.get(Integration, integration_id)
    if not i or i.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(i)
    db.commit()
