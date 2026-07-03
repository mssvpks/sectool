from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
import json
import logging
import sys

if __name__ == "__main__" and __package__ is None:
    sys.path.append(str(Path(__file__).resolve().parents[1]))

from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.requests import Request
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import desc, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import Base, engine, get_db
from app.models import (
    AdAuthEvent, AgentEnrollmentKey, Alert, Asset, DetectionRule, DeviceControlPolicy,
    DiscoveredHost, FimEvent, Finding, GrcAudit, GrcAuditFinding, GrcControl, GrcFramework,
    GrcPolicy, GrcRisk, GrcVendor, GrcVendorAssessment,
    Incident, IncidentTimeline, LogEntry, MitreTactic, MitreTechnique,
    NetworkFlow, OidcConfig, Organization, PatchRecord, Playbook, ProcessSnapshot,
    RansomwareIndicator, ServiceLevelObjective, SoftwarePackage, SyntheticCheck, SyntheticResult,
    TelemetryPoint, ThreatFeed, User, UserTOTP, UsbDeviceEvent, WebhookConfig,
)
from app.schemas import (
    AlertRead, AssetCreate, AssetRead, AssetUpdate, AuthResponse,
    DetectionRuleCreate, DetectionRuleRead, EnrollmentKeyCreate,
    EnrollmentKeyCreated, EnrollmentKeyRead, FindingRead, IncidentCreate,
    IncidentRead, LoginRequest, Overview, ReportSummary, SoftwareRead,
    TelemetryCreate, TelemetryRead, UserRead,
)
from app.security import create_access_token, current_user, hash_token, new_agent_token, require_role, verify_password
from app.cis_router import router as cis_router
from app.admin_router import router as admin_router
from app.vuln_router import router as vuln_router
from app.edr_router import router as edr_router
from app.obs_router import router as obs_router
from app.grc_router import router as grc_router
from app.slo_router import router as slo_router
from app.enterprise_router import router as enterprise_router
from app.scan_router import router as scan_router
from app.workflow_router import router as workflow_router
from app.apm_router import router as apm_router
from app.upload_router import router as upload_router
from app.privacy_router import router as privacy_router
from app.oncall_router import router as oncall_router
from app.dbmon_router import router as dbmon_router
from app.integration_router import router as integration_router
from app.error_router import router as error_router
from app.qualys_router import router as qualys_router
from app.crowdstrike_router import router as crowdstrike_router

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)

settings = get_settings()

limiter = Limiter(key_func=get_remote_address)


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        Base.metadata.create_all(bind=engine)
        logger.info("Database tables verified/created.")
    except Exception as exc:
        logger.warning(f"DB unreachable at startup — tables not created yet: {exc}. "
                       "The app will start but DB-dependent routes will fail until the database is reachable.")
    try:
        from app.cis_scheduler import initialize_scheduler
        initialize_scheduler()
        logger.info("CIS scheduler started.")
    except Exception as exc:
        logger.warning(f"CIS scheduler failed to start: {exc}")
    try:
        from app.tool_checker import check_tools
        check_tools()
    except Exception as exc:
        logger.warning(f"Tool check failed: {exc}")
    logger.info("SecTool started.")
    yield
    try:
        from app.cis_scheduler import scheduler
        if scheduler.running:
            scheduler.shutdown()
    except Exception:
        pass
    logger.info("SecTool shutdown.")


app = FastAPI(title=settings.app_name, version="0.3.0", lifespan=lifespan)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

from app.audit_middleware import AuditMiddleware  # noqa: E402
app.add_middleware(AuditMiddleware)

app.include_router(cis_router)
app.include_router(admin_router)
app.include_router(vuln_router)
app.include_router(edr_router)
app.include_router(obs_router)
app.include_router(grc_router)
app.include_router(slo_router)
app.include_router(enterprise_router)
app.include_router(scan_router)
app.include_router(workflow_router)
app.include_router(apm_router)
app.include_router(upload_router)
app.include_router(privacy_router)
app.include_router(oncall_router)
app.include_router(dbmon_router)
app.include_router(integration_router)
app.include_router(error_router)
app.include_router(qualys_router)
app.include_router(crowdstrike_router)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception(f"Unhandled exception on {request.method} {request.url.path}")
    return JSONResponse(status_code=500, content={"detail": f"{type(exc).__name__}: {exc}"})


def telemetry_value(point: TelemetryPoint, metric: str) -> float:
    return {
        "cpu_percent": point.cpu_percent,
        "memory_percent": point.memory_percent,
        "disk_percent": point.disk_percent,
        "process_count": float(point.process_count),
        "network_connections": float(point.network_connections),
    }.get(metric, 0)


def rule_matches(value: float, operator: str, threshold: float) -> bool:
    if operator == ">":  return value > threshold
    if operator == "<":  return value < threshold
    if operator == "<=": return value <= threshold
    if operator == "==": return value == threshold
    return value >= threshold


def evaluate_rules(db: Session, asset: Asset, point: TelemetryPoint) -> None:
    rules = db.scalars(select(DetectionRule).where(DetectionRule.enabled.is_(True))).all()
    for rule in rules:
        value = telemetry_value(point, rule.metric)
        if rule_matches(value, rule.operator, rule.threshold):
            details = f"{asset.hostname} reported {rule.metric}={value} ({rule.operator} {rule.threshold})."
            db.add(Alert(
                title=rule.name, severity=rule.severity, source=rule.source,
                status="Open", details=details,
                asset_hostname=asset.hostname, created_at=point.captured_at,
            ))
            if rule.severity in ("Critical", "High"):
                try:
                    from app.notification_service import notify_alert
                    notify_alert(
                        title=rule.name,
                        severity=rule.severity,
                        details=details,
                        asset_hostname=asset.hostname,
                        organization_id=asset.organization_id,
                    )
                except Exception as exc:
                    logger.warning("Notification failed: %s", exc)
            # Notify Slack and other active integrations
            try:
                from app.integration_router import notify_integrations
                notify_integrations(
                    org_id=asset.organization_id,
                    event_type="alert",
                    payload={
                        "title": rule.name,
                        "severity": rule.severity,
                        "details": details,
                        "asset_hostname": asset.hostname,
                    },
                    db=db,
                )
            except Exception as exc:
                logger.warning("Integration notification failed: %s", exc)


def validate_agent_token(db: Session, token: str | None) -> AgentEnrollmentKey:
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing enrollment token")
    key = db.scalar(
        select(AgentEnrollmentKey).where(
            AgentEnrollmentKey.token_hash == hash_token(token),
            AgentEnrollmentKey.is_active.is_(True),
        )
    )
    if key is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid enrollment token")
    return key


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/api/auth/login", response_model=AuthResponse)
@limiter.limit("10/minute")
def login(request: Request, payload: LoginRequest, db: Session = Depends(get_db)) -> AuthResponse:
    user = db.scalar(select(User).where(User.email == payload.email, User.is_active.is_(True)))

    # Local password check
    if user and verify_password(payload.password, user.password_hash):
        return AuthResponse(access_token=create_access_token(user), user=user)

    # LDAP/AD fallback — try any active LDAP config for this org
    try:
        from app.models import LdapConfig
        from app.ldap_service import authenticate_ldap
        ldap_cfgs = db.scalars(
            select(LdapConfig).where(LdapConfig.organization_id == (user.organization_id if user else 1), LdapConfig.enabled.is_(True))
        ).all()
        for cfg in ldap_cfgs:
            ok, msg, ldap_user = authenticate_ldap(cfg, payload.email, payload.password)
            if ok and ldap_user:
                # Provision or find existing user by email
                email = ldap_user.get("email") or payload.email
                existing = db.scalar(select(User).where(User.email == email, User.is_active.is_(True)))
                if existing:
                    return AuthResponse(access_token=create_access_token(existing), user=existing)
                # Auto-provision LDAP user
                from app.security import hash_password
                new_user = User(
                    email=email,
                    full_name=ldap_user.get("display_name") or email,
                    password_hash=hash_password("ldap-sso-no-local-password"),
                    role="Analyst",
                    organization_id=cfg.organization_id,
                    is_active=True,
                )
                db.add(new_user)
                db.commit()
                db.refresh(new_user)
                logger.info("Auto-provisioned LDAP user: %s", email)
                return AuthResponse(access_token=create_access_token(new_user), user=new_user)
    except Exception as exc:
        logger.warning("LDAP auth attempt failed: %s", exc)

    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")


@app.get("/api/me", response_model=UserRead)
def me(user: User = Depends(current_user)) -> User:
    return user


@app.get("/api/overview", response_model=Overview)
def overview(user: User = Depends(current_user), db: Session = Depends(get_db)) -> Overview:
    asset_filter = Asset.organization_id == user.organization_id
    total_assets = db.scalar(select(func.count(Asset.id)).where(asset_filter)) or 0
    online_agents = db.scalar(select(func.count(Asset.id)).where(asset_filter, Asset.agent_status == "Online")) or 0
    critical_findings = db.scalar(
        select(func.count(Finding.id)).join(Asset).where(asset_filter, Finding.severity == "Critical", Finding.status == "Open")
    ) or 0
    open_alerts = db.scalar(select(func.count(Alert.id)).where(Alert.status == "Open")) or 0
    avg_cpu = db.scalar(select(func.avg(TelemetryPoint.cpu_percent)).join(Asset).where(asset_filter)) or 0
    avg_memory = db.scalar(select(func.avg(TelemetryPoint.memory_percent)).join(Asset).where(asset_filter)) or 0
    software_packages = db.scalar(select(func.count(SoftwarePackage.id)).join(Asset).where(asset_filter)) or 0
    open_incidents = db.scalar(select(func.count(Incident.id)).where(Incident.status != "Closed")) or 0
    return Overview(
        total_assets=total_assets, online_agents=online_agents, critical_findings=critical_findings,
        open_alerts=open_alerts, avg_cpu=round(float(avg_cpu), 1), avg_memory=round(float(avg_memory), 1),
        software_packages=software_packages, open_incidents=open_incidents,
    )


@app.get("/api/assets", response_model=list[AssetRead])
def list_assets(skip: int = 0, limit: int = 50, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return list(db.scalars(select(Asset).where(Asset.organization_id == user.organization_id).order_by(desc(Asset.last_seen)).offset(skip).limit(limit)).all())


@app.post("/api/assets", response_model=AssetRead)
def create_asset(payload: AssetCreate, user: User = Depends(require_role("Admin", "Analyst")), db: Session = Depends(get_db)):
    asset = Asset(**payload.model_dump(), organization_id=user.organization_id, last_seen=datetime.now(timezone.utc))
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


@app.patch("/api/assets/{asset_id}", response_model=AssetRead)
def update_asset(asset_id: int, payload: AssetUpdate, user: User = Depends(require_role("Admin", "Analyst")), db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if not asset or asset.organization_id != user.organization_id:
        raise HTTPException(status_code=404)
    for k, v in payload.model_dump(exclude_none=True).items():
        setattr(asset, k, v)
    db.commit()
    db.refresh(asset)
    return asset


@app.delete("/api/assets/{asset_id}", status_code=204)
def delete_asset(asset_id: int, user: User = Depends(require_role("Admin")), db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if not asset or asset.organization_id != user.organization_id:
        raise HTTPException(status_code=404)
    db.delete(asset)
    db.commit()


@app.get("/api/telemetry", response_model=list[TelemetryRead])
def list_telemetry(limit: int = 100, user: User = Depends(current_user), db: Session = Depends(get_db)):
    stmt = (
        select(TelemetryPoint).join(Asset)
        .where(Asset.organization_id == user.organization_id)
        .order_by(desc(TelemetryPoint.captured_at)).limit(limit)
    )
    return list(db.scalars(stmt).all())


# ── CrowdStrike ingest helpers ─────────────────────────────────────────────────
_WINEV_MAP: dict[int, tuple[str, str]] = {
    4624: ("logon", "info"),              4625: ("failed_logon", "medium"),
    4634: ("logoff", "info"),             4647: ("logoff", "info"),
    4648: ("explicit_creds", "high"),     4672: ("special_logon", "medium"),
    4720: ("account_create", "high"),     4726: ("account_delete", "high"),
    4728: ("group_member_add", "medium"), 4733: ("group_member_remove", "medium"),
    4740: ("lockout", "high"),            4756: ("group_member_add", "medium"),
    4768: ("kerberos_tgt", "info"),       4769: ("kerberos_service", "info"),
    4771: ("kerberos_preauth_failed", "medium"), 4776: ("ntlm_auth", "low"),
    5136: ("directory_change", "medium"), 7045: ("service_install", "high"),
}
_HIGH_RISK_WINEV: frozenset[int] = frozenset({4625, 4648, 4720, 4726, 4740, 7045})
_RANSOM_EXTS: frozenset[str] = frozenset({
    ".locked", ".encrypted", ".enc", ".crypted", ".crypt", ".crypto",
    ".wcry", ".wncry", ".cerber", ".locky", ".dharma", ".onion",
    ".zepto", ".osiris", ".zzzzz", ".sage", ".pay2me", ".globe",
})
_ENTROPY_THRESH = 7.2


@app.post("/api/agent/check-in", response_model=TelemetryRead)
def agent_check_in(
    payload: TelemetryCreate,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
) -> TelemetryPoint:
    bearer_token = authorization.removeprefix("Bearer ").strip() if authorization else None
    enrollment_token = payload.enrollment_token or bearer_token
    key = validate_agent_token(db, enrollment_token)
    now = datetime.now(timezone.utc)
    asset = db.scalar(select(Asset).where(Asset.hostname == payload.hostname, Asset.organization_id == key.organization_id))
    if asset is None:
        try:
            with db.begin_nested():
                asset = Asset(
                    organization_id=key.organization_id, hostname=payload.hostname, ip_address=payload.ip_address,
                    os_name=payload.os_name, owner="Agent enrolled", environment="Production",
                    criticality="Medium", agent_status="Online", last_seen=now,
                )
                db.add(asset)
                db.flush()
        except IntegrityError:
            # Another concurrent check-in created the asset first — re-fetch it
            asset = db.scalar(select(Asset).where(Asset.hostname == payload.hostname, Asset.organization_id == key.organization_id))
    if asset is None:
        raise HTTPException(500, "Failed to create or retrieve asset")
    asset.ip_address = payload.ip_address
    asset.os_name = payload.os_name
    asset.agent_status = "Online"
    asset.last_seen = now

    point = TelemetryPoint(
        asset_id=asset.id, cpu_percent=payload.cpu_percent, memory_percent=payload.memory_percent,
        disk_percent=payload.disk_percent, process_count=payload.process_count,
        network_connections=payload.network_connections, captured_at=now,
    )
    db.add(point)
    db.query(SoftwarePackage).filter(SoftwarePackage.asset_id == asset.id).delete()
    for item in payload.software:
        db.add(SoftwarePackage(asset_id=asset.id, name=item.name, version=item.version, vendor=item.vendor))

    # Phase 3 — store EDR telemetry snapshots
    new_procs: list[ProcessSnapshot] = []
    new_flows: list[NetworkFlow] = []
    new_fim: list[FimEvent] = []
    if payload.processes:
        db.query(ProcessSnapshot).filter(ProcessSnapshot.asset_id == asset.id).delete()
        for p in payload.processes:
            row = ProcessSnapshot(
                asset_id=asset.id, pid=p.pid, name=p.name, exe_path=p.exe_path,
                cmd_line=p.cmd_line, parent_pid=p.parent_pid, parent_name=p.parent_name,
                username=p.username, cpu_percent=p.cpu_percent, memory_mb=p.memory_mb,
                captured_at=now,
            )
            db.add(row)
            new_procs.append(row)
    if payload.connections:
        db.query(NetworkFlow).filter(NetworkFlow.asset_id == asset.id).delete()
        for c in payload.connections:
            row = NetworkFlow(
                asset_id=asset.id, local_addr=c.local_addr, local_port=c.local_port,
                remote_addr=c.remote_addr, remote_port=c.remote_port,
                protocol=c.protocol, state=c.state, pid=c.pid, process_name=c.process_name,
                captured_at=now,
            )
            db.add(row)
            new_flows.append(row)
    for fe in payload.fim_events:
        row = FimEvent(
            asset_id=asset.id, path=fe.path, event_type=fe.event_type,
            file_hash=fe.file_hash, old_hash=fe.old_hash, captured_at=now,
        )
        db.add(row)
        new_fim.append(row)

    db.flush()
    evaluate_rules(db, asset, point)

    # IOC matching — only attempt when EDR data was submitted
    if new_procs or new_flows or new_fim:
        try:
            from app.ioc_matcher import match_all
            hits = match_all(db, asset, new_procs, new_flows, new_fim)
            if hits:
                logger.info("IOC matcher: %d hit(s) on %s", hits, asset.hostname)
        except Exception as exc:
            logger.warning("IOC matching failed: %s", exc)

    # Phase CS — ransomware indicators from high-entropy or known-extension FIM events
    for fe_schema, fim_row in zip(payload.fim_events, new_fim):
        ext = Path(fe_schema.path).suffix.lower()
        is_ransom_ext = ext in _RANSOM_EXTS
        high_entropy = (
            fe_schema.entropy_score is not None and fe_schema.entropy_score >= _ENTROPY_THRESH
        )
        if not (is_ransom_ext or high_entropy):
            continue
        if high_entropy and is_ransom_ext:
            indicator_type, confidence = "entropy", "high"
        elif high_entropy:
            indicator_type, confidence = "entropy", "high"
        else:
            indicator_type, confidence = "known_ransom_ext", "medium"
        db.add(RansomwareIndicator(
            organization_id=key.organization_id,
            asset_id=asset.id,
            fim_event_id=fim_row.id,
            file_path=fe_schema.path,
            file_hash=fe_schema.file_hash or None,
            entropy_score=fe_schema.entropy_score,
            new_extension=ext if is_ransom_ext else None,
            indicator_type=indicator_type,
            confidence=confidence,
        ))

    # Phase CS — AD authentication events from Windows Security Event Log
    if payload.ad_events:
        for ae in payload.ad_events[:200]:
            ev_type, severity = _WINEV_MAP.get(ae.event_id, ("unknown", "info"))
            risk_flag = ae.event_id in _HIGH_RISK_WINEV
            db.add(AdAuthEvent(
                organization_id=key.organization_id,
                asset_id=asset.id,
                event_id=ae.event_id,
                event_type=ev_type,
                username=ae.username or None,
                domain=ae.domain or None,
                source_ip=ae.source_ip or None,
                workstation=ae.workstation or asset.hostname,
                logon_type=ae.logon_type,
                failure_reason=ae.failure_reason or None,
                target_object=ae.target_object or None,
                extra_json=json.dumps(ae.extra) if ae.extra else "{}",
                severity=severity,
                risk_flag=risk_flag,
                created_at=ae.event_time or now,
            ))

    # Phase CS — USB device events with policy evaluation
    if payload.usb_events:
        policies = list(db.scalars(
            select(DeviceControlPolicy)
            .where(
                DeviceControlPolicy.organization_id == key.organization_id,
                DeviceControlPolicy.enabled == True,  # noqa: E712
            )
            .order_by(DeviceControlPolicy.id)
        ))
        for ue in payload.usb_events[:50]:
            matched_policy = None
            for pol in policies:
                vid_ok = not pol.vendor_id or pol.vendor_id.lower() == (ue.vendor_id or "").lower()
                pid_ok = not pol.product_id or pol.product_id.lower() == (ue.product_id or "").lower()
                cls_ok = not pol.device_class or pol.device_class.lower() == (ue.device_class or "").lower()
                ser_ok = not pol.serial_number or pol.serial_number == (ue.serial_number or "")
                if vid_ok and pid_ok and cls_ok and ser_ok:
                    matched_policy = pol
                    break
            policy_action = matched_policy.action if matched_policy else "monitor"
            event_action = ue.action
            if event_action == "inserted":
                if policy_action == "block":
                    event_action = "blocked"
                elif policy_action == "allow":
                    event_action = "allowed"
            db.add(UsbDeviceEvent(
                organization_id=key.organization_id,
                asset_id=asset.id,
                event_action=event_action,
                vendor_id=ue.vendor_id or None,
                product_id=ue.product_id or None,
                vendor_name=ue.vendor_name or None,
                product_name=ue.product_name or None,
                serial_number=ue.serial_number or None,
                device_class=ue.device_class or None,
                policy_id=matched_policy.id if matched_policy else None,
                policy_action=policy_action,
            ))

    # Phase 4 — store agent log shipping
    if payload.logs:
        for log in payload.logs[:500]:
            ts = log.timestamp or now
            db.add(LogEntry(
                organization_id=key.organization_id,
                asset_id=asset.id,
                source=log.source[:120],
                level=log.level.upper()[:20],
                message=log.message[:4000],
                structured_json=json.dumps(log.structured) if log.structured else None,
                timestamp=ts,
            ))

    db.commit()
    db.refresh(point)
    return point


@app.get("/api/findings", response_model=list[FindingRead])
def list_findings(user: User = Depends(current_user), db: Session = Depends(get_db)):
    stmt = (
        select(Finding).join(Asset)
        .where(Asset.organization_id == user.organization_id)
        .order_by(desc(Finding.cvss), desc(Finding.detected_at))
    )
    return list(db.scalars(stmt).all())


@app.get("/api/software", response_model=list[SoftwareRead])
def list_software(skip: int = 0, limit: int = 50, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return list(db.scalars(select(SoftwarePackage).join(Asset).where(Asset.organization_id == user.organization_id).order_by(SoftwarePackage.name).offset(skip).limit(limit)).all())


@app.post("/api/vulnerabilities/match", response_model=list[FindingRead])
def match_vulnerabilities(user: User = Depends(require_role("Admin", "Analyst")), db: Session = Depends(get_db)):
    signatures = {
        "openssl": ("CVE-2025-54321", "Critical", 9.8, "Remote code execution exposure in cryptographic library."),
        "xz-utils": ("CVE-2024-3094", "High", 8.1, "Compromised package lineage requires validation and removal."),
        "containerd": ("CVE-2025-10018", "Medium", 6.5, "Container runtime denial-of-service condition."),
        "log4j": ("CVE-2021-44228", "Critical", 10.0, "Remote code execution exposure in Java logging library."),
    }
    existing = {(f.asset_id, f.cve) for f in db.scalars(select(Finding)).all()}
    created: list[Finding] = []
    for pkg in db.scalars(select(SoftwarePackage).join(Asset).where(Asset.organization_id == user.organization_id)).all():
        sig = signatures.get(pkg.name.lower())
        if sig is None or (pkg.asset_id, sig[0]) in existing:
            continue
        cve, severity, cvss, description = sig
        from app.nvd_service import compute_risk_score, compute_due_date
        asset = db.get(Asset, pkg.asset_id)
        now = datetime.now(timezone.utc)
        finding = Finding(
            asset_id=pkg.asset_id, cve=cve, package_name=pkg.name, severity=severity, cvss=cvss,
            status="Open", description=description, detected_at=now,
            risk_score=compute_risk_score(cvss, asset.criticality if asset else "Medium", asset.environment if asset else "Production"),
            due_date=compute_due_date(severity, now),
        )
        db.add(finding)
        created.append(finding)
    db.commit()
    for f in created:
        db.refresh(f)
    return created


@app.get("/api/alerts", response_model=list[AlertRead])
def list_alerts(skip: int = 0, limit: int = 50, user: User = Depends(current_user), db: Session = Depends(get_db)):
    from sqlalchemy import or_
    hostnames = select(Asset.hostname).where(Asset.organization_id == user.organization_id)
    return list(db.scalars(
        select(Alert).where(
            or_(
                Alert.organization_id == user.organization_id,
                Alert.asset_hostname.in_(hostnames),
            )
        ).order_by(desc(Alert.created_at)).offset(skip).limit(limit)
    ).all())


@app.get("/api/enrollment-keys", response_model=list[EnrollmentKeyRead])
def list_enrollment_keys(user: User = Depends(require_role("Admin", "Analyst")), db: Session = Depends(get_db)):
    return list(db.scalars(select(AgentEnrollmentKey).where(AgentEnrollmentKey.organization_id == user.organization_id)).all())


@app.post("/api/enrollment-keys", response_model=EnrollmentKeyCreated)
def create_enrollment_key(payload: EnrollmentKeyCreate, user: User = Depends(require_role("Admin")), db: Session = Depends(get_db)):
    token = new_agent_token()
    key = AgentEnrollmentKey(
        organization_id=user.organization_id, name=payload.name,
        token_hash=hash_token(token), prefix=token[:10], is_active=True,
    )
    db.add(key)
    db.commit()
    db.refresh(key)
    return EnrollmentKeyCreated.model_validate(key).model_copy(update={"token": token})


@app.get("/api/rules", response_model=list[DetectionRuleRead])
def list_rules(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return list(db.scalars(select(DetectionRule).order_by(DetectionRule.name)).all())


@app.post("/api/rules", response_model=DetectionRuleRead)
def create_rule(payload: DetectionRuleCreate, user: User = Depends(require_role("Admin", "Analyst")), db: Session = Depends(get_db)):
    rule = DetectionRule(**payload.model_dump())
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


@app.delete("/api/rules/{rule_id}", status_code=204)
def delete_rule(rule_id: int, user: User = Depends(require_role("Admin")), db: Session = Depends(get_db)):
    rule = db.get(DetectionRule, rule_id)
    if not rule:
        raise HTTPException(status_code=404)
    db.delete(rule)
    db.commit()


@app.get("/api/incidents", response_model=list[IncidentRead])
def list_incidents(skip: int = 0, limit: int = 50, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return list(db.scalars(select(Incident).where(Incident.organization_id == user.organization_id).order_by(desc(Incident.created_at)).offset(skip).limit(limit)).all())


@app.post("/api/incidents", response_model=IncidentRead)
async def create_incident(payload: IncidentCreate, user: User = Depends(require_role("Admin", "Analyst")), db: Session = Depends(get_db)):
    incident = Incident(organization_id=user.organization_id, **payload.model_dump())
    db.add(incident)
    db.commit()
    db.refresh(incident)
    from app.ws_manager import manager
    await manager.broadcast(user.organization_id, "incident_created", {
        "id": incident.id, "title": incident.title, "severity": incident.severity,
    })
    return incident


@app.get("/api/reports/summary", response_model=ReportSummary)
def report_summary(user: User = Depends(current_user), db: Session = Depends(get_db)):
    asset_rows = db.execute(select(Asset.criticality, func.count(Asset.id)).where(Asset.organization_id == user.organization_id).group_by(Asset.criticality))
    alert_rows = db.execute(select(Alert.severity, func.count(Alert.id)).group_by(Alert.severity))
    finding_rows = db.execute(select(Finding.severity, func.count(Finding.id)).join(Asset).where(Asset.organization_id == user.organization_id).group_by(Finding.severity))
    top_findings = db.scalars(select(Finding).join(Asset).where(Asset.organization_id == user.organization_id).order_by(desc(Finding.cvss)).limit(5)).all()
    return ReportSummary(
        top_risks=[f"{f.cve} on {f.package_name} ({f.severity})" for f in top_findings],
        asset_count_by_criticality={sev: cnt for sev, cnt in asset_rows},
        alert_count_by_severity={sev: cnt for sev, cnt in alert_rows},
        finding_count_by_severity={sev: cnt for sev, cnt in finding_rows},
    )


@app.patch("/api/incidents/{incident_id}", response_model=IncidentRead)
def update_incident(incident_id: int, payload: dict, user: User = Depends(require_role("Admin", "Analyst")), db: Session = Depends(get_db)):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    for field in ("title", "severity", "status", "owner", "summary"):
        if field in payload:
            setattr(incident, field, payload[field])
    if payload.get("status") in ("Resolved", "Closed") and not incident.resolved_at:
        incident.resolved_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(incident)
    return incident


@app.get("/api/incidents/{incident_id}/timeline")
def get_incident_timeline(incident_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404)
    entries = db.scalars(
        select(IncidentTimeline).where(IncidentTimeline.incident_id == incident_id).order_by(IncidentTimeline.created_at)
    ).all()
    return [{"id": e.id, "event_type": e.event_type, "body": e.body, "author_email": e.author_email, "created_at": e.created_at} for e in entries]


@app.post("/api/incidents/{incident_id}/timeline", status_code=201)
def add_incident_timeline(incident_id: int, payload: dict, user: User = Depends(require_role("Admin", "Analyst")), db: Session = Depends(get_db)):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404)
    if incident.organization_id != user.organization_id:
        raise HTTPException(status_code=403, detail="Access denied")
    entry = IncidentTimeline(
        incident_id=incident_id,
        author_email=user.email,
        event_type=payload.get("event_type", "note"),
        body=payload.get("body", ""),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return {"id": entry.id, "event_type": entry.event_type, "body": entry.body, "author_email": entry.author_email, "created_at": entry.created_at}


@app.get("/api/search")
def global_search(q: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not q or len(q.strip()) < 2:
        return {"assets": [], "findings": [], "alerts": [], "incidents": []}
    term = f"%{q.strip()}%"
    org = user.organization_id
    assets = db.scalars(
        select(Asset).where(Asset.organization_id == org, Asset.hostname.ilike(term)).limit(10)
    ).all()
    findings = db.scalars(
        select(Finding).join(Asset).where(
            Asset.organization_id == org,
            (Finding.cve.ilike(term) | Finding.package_name.ilike(term))
        ).limit(10)
    ).all()
    alerts = db.scalars(
        select(Alert).where(Alert.asset_hostname.in_(
            select(Asset.hostname).where(Asset.organization_id == org)
        ), Alert.title.ilike(term)).limit(10)
    ).all()
    incidents = db.scalars(
        select(Incident).where(Incident.title.ilike(term)).limit(10)
    ).all()
    return {
        "assets": [{"id": a.id, "hostname": a.hostname, "ip_address": a.ip_address, "os_name": a.os_name} for a in assets],
        "findings": [{"id": f.id, "cve": f.cve, "package_name": f.package_name, "severity": f.severity} for f in findings],
        "alerts": [{"id": a.id, "title": a.title, "severity": a.severity, "asset_hostname": a.asset_hostname} for a in alerts],
        "incidents": [{"id": i.id, "title": i.title, "severity": i.severity, "status": i.status} for i in incidents],
    }


@app.get("/api/findings/export.csv")
def export_findings_csv(user: User = Depends(current_user), db: Session = Depends(get_db)):
    from fastapi.responses import StreamingResponse
    import io, csv
    findings = db.scalars(
        select(Finding).join(Asset).where(Asset.organization_id == user.organization_id).order_by(desc(Finding.cvss))
    ).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "CVE", "Package", "Severity", "CVSS", "Status", "Risk Score", "Due Date", "Assigned To", "Detected At"])
    for f in findings:
        writer.writerow([f.id, f.cve, f.package_name, f.severity, f.cvss, f.status,
                         f.risk_score or "", f.due_date.date() if f.due_date else "",
                         f.assigned_to or "", f.detected_at.date()])
    output.seek(0)
    return StreamingResponse(iter([output.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=findings.csv"})


@app.get("/api/alerts/export.csv")
def export_alerts_csv(user: User = Depends(current_user), db: Session = Depends(get_db)):
    from fastapi.responses import StreamingResponse
    import io, csv
    hostnames = select(Asset.hostname).where(Asset.organization_id == user.organization_id)
    alerts = db.scalars(
        select(Alert).where(Alert.asset_hostname.in_(hostnames)).order_by(desc(Alert.created_at))
    ).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Title", "Severity", "Source", "Status", "Asset", "Details", "Created At"])
    for a in alerts:
        writer.writerow([a.id, a.title, a.severity, a.source, a.status, a.asset_hostname, a.details or "", a.created_at.date()])
    output.seek(0)
    return StreamingResponse(iter([output.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=alerts.csv"})


@app.get("/api/findings/export.pdf")
def export_findings_pdf(user: User = Depends(current_user), db: Session = Depends(get_db)):
    from fastapi.responses import Response as FR
    from app.pdf_service import generate_findings_pdf
    findings = db.scalars(
        select(Finding).join(Asset).where(Asset.organization_id == user.organization_id).order_by(desc(Finding.cvss))
    ).all()
    from app.nvd_service import sla_status
    dicts = [
        {
            "cve": f.cve,
            "package_name": f.package_name,
            "severity": f.severity,
            "cvss": f.cvss,
            "asset_hostname": db.get(Asset, f.asset_id).hostname if db.get(Asset, f.asset_id) else "",
            "status": f.status,
            "due_date": f.due_date.isoformat() if f.due_date else None,
        }
        for f in findings
    ]
    pdf_bytes = generate_findings_pdf(dicts, org_name="SecTool")
    return FR(content=pdf_bytes, media_type="application/pdf",
              headers={"Content-Disposition": "attachment; filename=findings.pdf"})


# ── WebSocket real-time push ──────────────────────────────────────────────────

@app.websocket("/ws/{org_id}")
async def ws_endpoint(websocket: WebSocket, org_id: int, token: str | None = None):
    from app.ws_manager import manager
    try:
        if token:
            from app.security import decode_access_token
            data = decode_access_token(token)
            if int(data.get("organization_id", -1)) != org_id:
                await websocket.close(code=1008)
                return
    except Exception:
        await websocket.close(code=1008)
        return
    await manager.connect(websocket, org_id)
    try:
        while True:
            await websocket.receive_text()   # keep alive
    except WebSocketDisconnect:
        manager.disconnect(websocket, org_id)


# ── MFA / TOTP ────────────────────────────────────────────────────────────────

@app.get("/api/mfa/status")
def mfa_status(user: User = Depends(current_user), db: Session = Depends(get_db)):
    totp = db.scalar(select(UserTOTP).where(UserTOTP.user_id == user.id))
    return {"enabled": bool(totp and totp.enabled), "user_id": user.id}


@app.post("/api/mfa/setup")
def mfa_setup(user: User = Depends(current_user), db: Session = Depends(get_db)):
    from app.totp_service import generate_totp_secret, get_provisioning_uri, generate_backup_codes, hash_backup_code
    from app.crypto_utils import encrypt
    import json as _json
    totp_row = db.scalar(select(UserTOTP).where(UserTOTP.user_id == user.id))
    if totp_row and totp_row.enabled:
        raise HTTPException(400, "MFA already enabled")
    secret = generate_totp_secret()
    backup_codes = generate_backup_codes()
    hashed = [hash_backup_code(c) for c in backup_codes]
    if not totp_row:
        totp_row = UserTOTP(
            user_id=user.id,
            secret_encrypted=encrypt(secret),
            backup_codes_json=_json.dumps(hashed),
            enabled=False,
        )
        db.add(totp_row)
    else:
        totp_row.secret_encrypted = encrypt(secret)
        totp_row.backup_codes_json = _json.dumps(hashed)
        totp_row.enabled = False
    db.commit()
    uri = get_provisioning_uri(secret, user.email)
    return {"provisioning_uri": uri, "backup_codes": backup_codes}


@app.post("/api/mfa/verify")
def mfa_verify(payload: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    from app.totp_service import verify_totp
    from app.crypto_utils import decrypt
    totp_row = db.scalar(select(UserTOTP).where(UserTOTP.user_id == user.id))
    if not totp_row:
        raise HTTPException(400, "MFA setup not started")
    secret = decrypt(totp_row.secret_encrypted)
    code = payload.get("code", "")
    if not verify_totp(secret, code):
        raise HTTPException(400, "Invalid TOTP code")
    totp_row.enabled = True
    totp_row.verified_at = datetime.now(timezone.utc)
    db.commit()
    return {"status": "enabled"}


@app.post("/api/mfa/disable")
def mfa_disable(user: User = Depends(current_user), db: Session = Depends(get_db)):
    from app.security import verify_password
    totp_row = db.scalar(select(UserTOTP).where(UserTOTP.user_id == user.id))
    if totp_row:
        totp_row.enabled = False
        db.commit()
    return {"status": "disabled"}


@app.post("/api/auth/login-mfa")
@limiter.limit("10/minute")
def login_mfa(request: Request, payload: dict, db: Session = Depends(get_db)):
    """Second factor: validate TOTP after first-factor password login."""
    from app.security import decode_access_token
    from app.totp_service import verify_totp, check_backup_code
    from app.crypto_utils import decrypt
    temp_token = payload.get("temp_token", "")
    code = payload.get("code", "")
    try:
        data = decode_access_token(temp_token)
    except Exception:
        raise HTTPException(401, "Invalid session token")
    user = db.scalar(select(User).where(User.id == int(data["sub"]), User.is_active.is_(True)))
    if not user:
        raise HTTPException(401)
    totp_row = db.scalar(select(UserTOTP).where(UserTOTP.user_id == user.id, UserTOTP.enabled.is_(True)))
    if not totp_row:
        raise HTTPException(400, "MFA not configured")
    secret = decrypt(totp_row.secret_encrypted)
    if verify_totp(secret, code):
        from app.security import create_access_token
        from app.schemas import AuthResponse
        return AuthResponse(access_token=create_access_token(user), user=user)
    valid, updated_codes = check_backup_code(code, totp_row.backup_codes_json)
    if valid:
        totp_row.backup_codes_json = updated_codes
        db.commit()
        from app.security import create_access_token
        from app.schemas import AuthResponse
        return AuthResponse(access_token=create_access_token(user), user=user)
    raise HTTPException(400, "Invalid MFA code")


# ── OIDC / SSO ────────────────────────────────────────────────────────────────

@app.get("/api/auth/oidc/redirect")
def oidc_redirect(db: Session = Depends(get_db)):
    from app.oidc_service import build_auth_url
    cfg = db.scalar(select(OidcConfig).where(OidcConfig.enabled.is_(True)))
    if not cfg:
        raise HTTPException(400, "SSO not configured")
    try:
        url = build_auth_url(cfg)
        return {"redirect_url": url}
    except Exception as exc:
        raise HTTPException(500, f"OIDC error: {exc}")


@app.get("/api/auth/oidc/callback")
def oidc_callback(code: str, state: str, db: Session = Depends(get_db)):
    from app.oidc_service import exchange_code
    from app.security import create_access_token, hash_password
    from app.schemas import AuthResponse
    import secrets as _secrets
    cfg = db.scalar(select(OidcConfig).where(OidcConfig.enabled.is_(True)))
    if not cfg:
        raise HTTPException(400, "SSO not configured")
    user_info = exchange_code(cfg, code, state)
    if not user_info:
        raise HTTPException(401, "OIDC exchange failed")
    email = (user_info.get("email") or "").lower().strip()
    if not email:
        raise HTTPException(400, "No email in OIDC token")

    # Determine role from group claim mapping
    assigned_role = cfg.default_role or "Analyst"
    if cfg.group_claim and cfg.group_role_map_json:
        try:
            group_role_map = json.loads(cfg.group_role_map_json)
            user_groups = user_info.get(cfg.group_claim, [])
            if isinstance(user_groups, str):
                user_groups = [user_groups]
            for group in user_groups:
                if group in group_role_map:
                    assigned_role = group_role_map[group]
                    break
        except Exception:
            pass

    user = db.scalar(select(User).where(User.email == email, User.is_active.is_(True)))
    if not user:
        user = User(
            organization_id=cfg.organization_id,
            email=email,
            full_name=user_info.get("name", email),
            role=assigned_role,
            password_hash=hash_password(_secrets.token_urlsafe(32)),
            is_active=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        logger.info("Auto-provisioned SSO user %s with role %s", email, assigned_role)
    elif cfg.group_claim and cfg.group_role_map_json and user.role != assigned_role:
        # Sync role on every login if group mapping is configured
        user.role = assigned_role
        db.commit()
    return AuthResponse(access_token=create_access_token(user), user=user)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=True)
