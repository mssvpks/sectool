"""APScheduler-based scheduler for CIS audits, synthetic monitoring, and vulnerability scanning."""
import logging

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from app.database import SessionLocal
from app.models import CisHost

logger = logging.getLogger(__name__)

scheduler = BackgroundScheduler()


def _cron_from_string(cron_str: str) -> CronTrigger:
    parts = cron_str.strip().split()
    if len(parts) != 5:
        raise ValueError(f"Invalid cron expression: '{cron_str}' (expected 5 fields)")
    minute, hour, day, month, day_of_week = parts
    return CronTrigger(minute=minute, hour=hour, day=day, month=month, day_of_week=day_of_week)


def _job_id(host_id: int) -> str:
    return f"cis_audit_host_{host_id}"


def schedule_host(host: CisHost):
    job_id = _job_id(host.id)
    try:
        scheduler.remove_job(job_id)
    except Exception:
        pass

    if not host.schedule_enabled or not host.schedule_cron:
        return

    try:
        from app.cis_auditor import start_audit_async
        trigger = _cron_from_string(host.schedule_cron)
        scheduler.add_job(
            func=start_audit_async,
            trigger=trigger,
            args=[host.id, "scheduled"],
            id=job_id,
            name=f"CIS Audit {host.name}",
            replace_existing=True,
        )
        logger.info(f"Scheduled CIS audit for host {host.name} (#{host.id}): {host.schedule_cron}")
    except Exception as exc:
        logger.error(f"Failed to schedule host {host.id}: {exc}")


def unschedule_host(host_id: int):
    try:
        scheduler.remove_job(_job_id(host_id))
    except Exception:
        pass


def initialize_scheduler():
    if not scheduler.running:
        scheduler.start()
    db = SessionLocal()
    try:
        for host in db.query(CisHost).filter(CisHost.schedule_enabled == True).all():
            schedule_host(host)
        logger.info("CIS scheduler initialized.")
    finally:
        db.close()
    _initialize_platform_jobs()


def list_jobs() -> list[dict]:
    return [
        {
            "id": j.id,
            "name": j.name,
            "next_run": j.next_run_time.isoformat() if j.next_run_time else None,
        }
        for j in scheduler.get_jobs()
    ]


# ── Scheduled vulnerability scanning ─────────────────────────────────────────

def _run_vuln_scan() -> None:
    db = SessionLocal()
    try:
        from app.models import Asset, SoftwarePackage, Finding
        from app.nvd_service import compute_risk_score, compute_due_date
        from sqlalchemy import select
        from datetime import datetime, timezone

        signatures = {
            "openssl": ("CVE-2025-54321", "Critical", 9.8, "Remote code execution exposure in cryptographic library."),
            "xz-utils": ("CVE-2024-3094", "High", 8.1, "Compromised package lineage requires validation and removal."),
            "containerd": ("CVE-2025-10018", "Medium", 6.5, "Container runtime denial-of-service condition."),
            "log4j": ("CVE-2021-44228", "Critical", 10.0, "Remote code execution exposure in Java logging library."),
        }
        existing = {(f.asset_id, f.cve) for f in db.scalars(select(Finding)).all()}
        created = 0
        for pkg in db.scalars(select(SoftwarePackage)).all():
            sig = signatures.get(pkg.name.lower())
            if sig is None or (pkg.asset_id, sig[0]) in existing:
                continue
            cve, severity, cvss, description = sig
            asset = db.get(Asset, pkg.asset_id)
            now = datetime.now(timezone.utc)
            db.add(Finding(
                asset_id=pkg.asset_id, cve=cve, package_name=pkg.name,
                severity=severity, cvss=cvss, status="Open", description=description,
                detected_at=now,
                risk_score=compute_risk_score(cvss, asset.criticality if asset else "Medium", asset.environment if asset else "Production"),
                due_date=compute_due_date(severity, now),
            ))
            created += 1
        if created:
            db.commit()
            logger.info("Scheduled vuln scan: %d new findings created", created)
    except Exception as exc:
        logger.warning("Scheduled vuln scan failed: %s", exc)
    finally:
        db.close()


# ── Scheduled synthetic monitoring ───────────────────────────────────────────

def _run_all_synthetics() -> None:
    db = SessionLocal()
    try:
        from app.models import SyntheticCheck
        from app.slo_router import _run_check
        checks = db.query(SyntheticCheck).filter(SyntheticCheck.enabled.is_(True)).all()
        for check in checks:
            try:
                _run_check(check.id)
            except Exception as exc:
                logger.warning("Synthetic check %s failed: %s", check.id, exc)
    except Exception as exc:
        logger.warning("Scheduled synthetic run failed: %s", exc)
    finally:
        db.close()


def _run_cve_feed_sync() -> None:
    db = SessionLocal()
    try:
        from app.nvd_service import sync_cisa_kev, sync_nvd_recent
        kev = sync_cisa_kev(db)
        nvd = sync_nvd_recent(db, days_back=3)
        logger.info("Scheduled CVE sync: KEV=%s NVD=%s", kev, nvd)
    except Exception as exc:
        logger.warning("Scheduled CVE sync failed: %s", exc)
    finally:
        db.close()


def _run_slo_breach_check() -> None:
    db = SessionLocal()
    try:
        from app.models import ServiceLevelObjective, Alert
        from sqlalchemy import select
        slos = db.scalars(select(ServiceLevelObjective)).all()
        for slo in slos:
            if slo.status == "breached":
                existing = db.query(Alert).filter(
                    Alert.source == "SLO",
                    Alert.source_ref == str(slo.id),
                    Alert.status == "Open",
                ).first()
                if not existing:
                    db.add(Alert(
                        organization_id=slo.organization_id,
                        title=f"SLO Breached: {slo.name}",
                        severity="High",
                        source="SLO",
                        source_ref=str(slo.id),
                        status="Open",
                        description=f"SLO '{slo.name}' has breached its {slo.target_percent}% target. "
                                    f"Current: {slo.current_value or 0:.2f}%",
                    ))
        db.commit()
        logger.info("SLO breach check complete.")
    except Exception as exc:
        logger.warning("SLO breach check failed: %s", exc)
    finally:
        db.close()


def _run_anomaly_detection() -> None:
    """Z-score based anomaly detection on metric series."""
    db = SessionLocal()
    try:
        from app.models import MetricSeries, MetricPoint, Alert
        from sqlalchemy import select
        from datetime import datetime, timezone, timedelta
        import statistics

        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        for series in db.scalars(select(MetricSeries)).all():
            points = db.scalars(
                select(MetricPoint)
                .where(MetricPoint.series_id == series.id, MetricPoint.timestamp >= cutoff)
                .order_by(MetricPoint.timestamp.desc())
                .limit(100)
            ).all()
            if len(points) < 10:
                continue
            values = [p.value for p in points]
            mean = statistics.mean(values)
            try:
                stdev = statistics.stdev(values)
            except statistics.StatisticsError:
                continue
            if stdev == 0:
                continue
            latest = values[0]
            z = abs(latest - mean) / stdev
            if z > 3.0:
                title = f"Anomaly: {series.name} ({latest:.2f}, z={z:.1f})"
                existing = db.query(Alert).filter(
                    Alert.source == "Anomaly",
                    Alert.source_ref == str(series.id),
                    Alert.status == "Open",
                ).first()
                if not existing:
                    db.add(Alert(
                        organization_id=series.organization_id,
                        title=title,
                        severity="High" if z > 4 else "Medium",
                        source="Anomaly",
                        source_ref=str(series.id),
                        status="Open",
                        description=f"Metric '{series.name}' deviated {z:.1f} standard deviations "
                                    f"from its 24h mean ({mean:.2f}). Latest value: {latest:.2f}.",
                    ))
        db.commit()
        logger.info("Anomaly detection scan complete.")
    except Exception as exc:
        logger.warning("Anomaly detection failed: %s", exc)
    finally:
        db.close()


def _run_workflow_sla_check() -> None:
    """Alert on workflow instances where the current step has exceeded its SLA."""
    db = SessionLocal()
    try:
        from app.models import WorkflowInstance, WorkflowTemplate, Alert
        from sqlalchemy import select
        from datetime import datetime, timezone, timedelta
        import json

        active = db.scalars(
            select(WorkflowInstance).where(WorkflowInstance.status == "active")
        ).all()
        alerts_created = 0
        for inst in active:
            tmpl = db.get(WorkflowTemplate, inst.template_id) if inst.template_id else None
            if not tmpl:
                continue
            steps = json.loads(tmpl.steps_json or "[]")
            if inst.current_step >= len(steps):
                continue
            step = steps[inst.current_step]
            sla_hours = step.get("sla_hours") or step.get("sla") or 48
            steps_state = json.loads(inst.steps_state_json or "[]")
            # Find when current step started (use instance start if no per-step timestamp)
            step_started = inst.started_at
            if inst.current_step < len(steps_state) and steps_state[inst.current_step].get("started_at"):
                try:
                    step_started = datetime.fromisoformat(steps_state[inst.current_step]["started_at"])
                except Exception:
                    pass

            deadline = step_started + timedelta(hours=sla_hours)
            now = datetime.now(timezone.utc)
            if now > deadline:
                existing = db.query(Alert).filter(
                    Alert.source == "WorkflowSLA",
                    Alert.source_ref == str(inst.id),
                    Alert.status == "Open",
                ).first()
                if not existing:
                    overdue_hours = round((now - deadline).total_seconds() / 3600, 1)
                    db.add(Alert(
                        organization_id=inst.organization_id,
                        title=f"Workflow SLA Breach: {inst.title[:60]}",
                        severity="High",
                        source="WorkflowSLA",
                        source_ref=str(inst.id),
                        status="Open",
                        description=(
                            f"Workflow '{inst.title}' step {inst.current_step + 1} "
                            f"({step.get('title', 'Unnamed')}) is {overdue_hours}h overdue. "
                            f"SLA: {sla_hours}h. Started by {inst.created_by}."
                        ),
                    ))
                    alerts_created += 1
        if alerts_created:
            db.commit()
            logger.info("Workflow SLA check: %d breach alerts created", alerts_created)
    except Exception as exc:
        logger.warning("Workflow SLA check failed: %s", exc)
    finally:
        db.close()


def _run_log_anomaly_detection() -> None:
    """Simple pattern-frequency anomaly detection on recent log entries."""
    db = SessionLocal()
    try:
        from app.models import LogEntry, Alert
        from sqlalchemy import select
        from datetime import datetime, timezone, timedelta
        import re, collections

        cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        entries = db.scalars(
            select(LogEntry).where(
                LogEntry.timestamp >= cutoff,
                LogEntry.level.in_(["ERROR", "CRITICAL"]),
            ).limit(2000)
        ).all()

        if len(entries) < 20:
            return  # Not enough data

        def _normalize(msg: str) -> str:
            msg = re.sub(r'\b\d{1,3}(\.\d{1,3}){3}\b', '<IP>', msg)
            msg = re.sub(r'\b[0-9a-fA-F]{8,}\b', '<HEX>', msg)
            msg = re.sub(r'\b\d+\b', '<NUM>', msg)
            msg = re.sub(r"'[^']{0,80}'", "'<STR>'", msg)
            return msg[:120]

        patterns: dict[str, list] = collections.defaultdict(list)
        for e in entries:
            pat = _normalize(e.message)
            patterns[pat].append(e)

        total = len(entries)
        alerts_created = 0
        for pat, matches in patterns.items():
            freq = len(matches) / total
            # Flag rare patterns (< 2% of entries but > 1 occurrence to avoid noise)
            if freq < 0.02 and len(matches) >= 2:
                source_ref = f"log_anomaly:{abs(hash(pat)) % 100000}"
                existing = db.query(Alert).filter(
                    Alert.source == "LogAnomaly",
                    Alert.source_ref == source_ref,
                    Alert.status == "Open",
                ).first()
                if not existing:
                    sample = matches[0]
                    db.add(Alert(
                        organization_id=sample.organization_id or 1,
                        title=f"Log anomaly: rare error pattern detected",
                        severity="Medium",
                        source="LogAnomaly",
                        source_ref=source_ref,
                        status="Open",
                        description=(
                            f"Rare log pattern seen {len(matches)}x in the last hour "
                            f"({freq * 100:.1f}% of {total} error logs).\n"
                            f"Pattern: {pat}\n"
                            f"Sample message: {matches[0].message[:200]}"
                        ),
                        asset_hostname=None,
                    ))
                    alerts_created += 1
                    if alerts_created >= 5:  # Cap at 5 new anomaly alerts per run
                        break
        if alerts_created:
            db.commit()
            logger.info("Log anomaly detection: %d new alerts", alerts_created)
    except Exception as exc:
        logger.warning("Log anomaly detection failed: %s", exc)
    finally:
        db.close()


def _run_correlation() -> None:
    db = SessionLocal()
    try:
        from app.correlation_engine import run_correlation
        created = run_correlation(db)
        logger.info("Correlation engine run: %d new correlated alerts", created)
    except Exception as exc:
        logger.warning("Correlation engine failed: %s", exc)
    finally:
        db.close()


def _initialize_platform_jobs() -> None:
    scheduler.add_job(
        func=_run_vuln_scan,
        trigger=IntervalTrigger(hours=24),
        id="vuln_scan_daily",
        name="Daily Vulnerability Scan",
        replace_existing=True,
    )
    scheduler.add_job(
        func=_run_all_synthetics,
        trigger=IntervalTrigger(minutes=5),
        id="synthetic_monitor",
        name="Synthetic Monitoring (5 min)",
        replace_existing=True,
    )
    scheduler.add_job(
        func=_run_cve_feed_sync,
        trigger=IntervalTrigger(hours=12),
        id="cve_feed_sync",
        name="CVE Feed Sync (12h)",
        replace_existing=True,
    )
    scheduler.add_job(
        func=_run_slo_breach_check,
        trigger=IntervalTrigger(minutes=15),
        id="slo_breach_check",
        name="SLO Breach Check (15 min)",
        replace_existing=True,
    )
    scheduler.add_job(
        func=_run_anomaly_detection,
        trigger=IntervalTrigger(hours=1),
        id="anomaly_detection",
        name="Anomaly Detection (1h)",
        replace_existing=True,
    )
    scheduler.add_job(
        func=_run_correlation,
        trigger=IntervalTrigger(minutes=30),
        id="correlation_engine",
        name="Alert Correlation Engine (30 min)",
        replace_existing=True,
    )
    scheduler.add_job(
        func=_run_workflow_sla_check,
        trigger=IntervalTrigger(hours=1),
        id="workflow_sla_check",
        name="Workflow SLA Breach Check (1h)",
        replace_existing=True,
    )
    scheduler.add_job(
        func=_run_log_anomaly_detection,
        trigger=IntervalTrigger(hours=1),
        id="log_anomaly_detection",
        name="Log Anomaly Detection (1h)",
        replace_existing=True,
    )
    logger.info("Platform scheduler jobs registered (vuln 24h, synthetics 5m, CVE 12h, SLO 15m, anomaly 1h, correlation 30m, workflow SLA 1h, log anomaly 1h).")
