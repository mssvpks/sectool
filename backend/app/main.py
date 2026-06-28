from datetime import datetime, timezone
from pathlib import Path
import sys


if __name__ == "__main__" and __package__ is None:
    sys.path.append(str(Path(__file__).resolve().parents[1]))

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import desc, func, inspect, select, text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import Base, engine, get_db
from app.models import (
    AgentEnrollmentKey,
    Alert,
    Asset,
    DetectionRule,
    Finding,
    Incident,
    Organization,
    SoftwarePackage,
    TelemetryPoint,
    User,
)
from app.schemas import (
    AlertRead,
    AssetCreate,
    AssetRead,
    AuthResponse,
    DetectionRuleCreate,
    DetectionRuleRead,
    EnrollmentKeyCreate,
    EnrollmentKeyCreated,
    EnrollmentKeyRead,
    FindingRead,
    IncidentCreate,
    IncidentRead,
    LoginRequest,
    Overview,
    ReportSummary,
    SoftwareRead,
    TelemetryCreate,
    TelemetryRead,
    UserRead,
)
from app.security import create_access_token, current_user, hash_token, new_agent_token, require_role, verify_password


settings = get_settings()
app = FastAPI(title=settings.app_name, version="0.2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _ensure_sqlite_compatibility() -> None:
    if not settings.database_url.startswith("sqlite"):
        return
    inspector = inspect(engine)
    if "assets" not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns("assets")}
    with engine.begin() as conn:
        if "organization_id" not in columns:
            conn.execute(text("ALTER TABLE assets ADD COLUMN organization_id INTEGER DEFAULT 1"))


@app.on_event("startup")
def startup() -> None:
    Base.metadata.create_all(bind=engine)
    _ensure_sqlite_compatibility()


def telemetry_value(point: TelemetryPoint, metric: str) -> float:
    metric_map = {
        "cpu_percent": point.cpu_percent,
        "memory_percent": point.memory_percent,
        "disk_percent": point.disk_percent,
        "process_count": float(point.process_count),
        "network_connections": float(point.network_connections),
    }
    return metric_map.get(metric, 0)


def rule_matches(value: float, operator: str, threshold: float) -> bool:
    if operator == ">":
        return value > threshold
    if operator == "<":
        return value < threshold
    if operator == "<=":
        return value <= threshold
    if operator == "==":
        return value == threshold
    return value >= threshold


def evaluate_rules(db: Session, asset: Asset, point: TelemetryPoint) -> None:
    rules = db.scalars(select(DetectionRule).where(DetectionRule.enabled.is_(True))).all()
    for rule in rules:
        value = telemetry_value(point, rule.metric)
        if rule_matches(value, rule.operator, rule.threshold):
            db.add(
                Alert(
                    title=rule.name,
                    severity=rule.severity,
                    source=rule.source,
                    status="Open",
                    details=f"{asset.hostname} reported {rule.metric}={value} ({rule.operator} {rule.threshold}).",
                    asset_hostname=asset.hostname,
                    created_at=point.captured_at,
                )
            )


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
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/auth/login", response_model=AuthResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> AuthResponse:
    user = db.scalar(select(User).where(User.email == payload.email, User.is_active.is_(True)))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
    return AuthResponse(access_token=create_access_token(user), user=user)


@app.get("/api/me", response_model=UserRead)
def me(user: User = Depends(current_user)) -> User:
    return user


@app.get("/api/overview", response_model=Overview)
def overview(user: User = Depends(current_user), db: Session = Depends(get_db)) -> Overview:
    asset_filter = Asset.organization_id == user.organization_id
    total_assets = db.scalar(select(func.count(Asset.id)).where(asset_filter)) or 0
    online_agents = db.scalar(select(func.count(Asset.id)).where(asset_filter, Asset.agent_status == "Online")) or 0
    critical_findings = db.scalar(
        select(func.count(Finding.id)).join(Asset).where(
            asset_filter, Finding.severity == "Critical", Finding.status == "Open"
        )
    ) or 0
    open_alerts = db.scalar(select(func.count(Alert.id)).where(Alert.status == "Open")) or 0
    avg_cpu = db.scalar(select(func.avg(TelemetryPoint.cpu_percent)).join(Asset).where(asset_filter)) or 0
    avg_memory = db.scalar(select(func.avg(TelemetryPoint.memory_percent)).join(Asset).where(asset_filter)) or 0
    software_packages = db.scalar(select(func.count(SoftwarePackage.id)).join(Asset).where(asset_filter)) or 0
    open_incidents = db.scalar(select(func.count(Incident.id)).where(Incident.status != "Closed")) or 0
    return Overview(
        total_assets=total_assets,
        online_agents=online_agents,
        critical_findings=critical_findings,
        open_alerts=open_alerts,
        avg_cpu=round(float(avg_cpu), 1),
        avg_memory=round(float(avg_memory), 1),
        software_packages=software_packages,
        open_incidents=open_incidents,
    )


@app.get("/api/assets", response_model=list[AssetRead])
def list_assets(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[Asset]:
    stmt = select(Asset).where(Asset.organization_id == user.organization_id).order_by(desc(Asset.last_seen))
    return list(db.scalars(stmt).all())


@app.post("/api/assets", response_model=AssetRead)
def create_asset(
    payload: AssetCreate,
    user: User = Depends(require_role("Admin", "Analyst")),
    db: Session = Depends(get_db),
) -> Asset:
    asset = Asset(**payload.model_dump(), organization_id=user.organization_id, last_seen=datetime.now(timezone.utc))
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


@app.get("/api/telemetry", response_model=list[TelemetryRead])
def list_telemetry(
    limit: int = 100,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> list[TelemetryPoint]:
    stmt = (
        select(TelemetryPoint)
        .join(Asset)
        .where(Asset.organization_id == user.organization_id)
        .order_by(desc(TelemetryPoint.captured_at))
        .limit(limit)
    )
    return list(db.scalars(stmt).all())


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
    asset = db.scalar(
        select(Asset).where(Asset.hostname == payload.hostname, Asset.organization_id == key.organization_id)
    )
    if asset is None:
        asset = Asset(
            organization_id=key.organization_id,
            hostname=payload.hostname,
            ip_address=payload.ip_address,
            os_name=payload.os_name,
            owner="Agent enrolled",
            environment="Production",
            criticality="Medium",
            agent_status="Online",
            last_seen=now,
        )
        db.add(asset)
        db.flush()
    else:
        asset.ip_address = payload.ip_address
        asset.os_name = payload.os_name
        asset.agent_status = "Online"
        asset.last_seen = now

    point = TelemetryPoint(
        asset_id=asset.id,
        cpu_percent=payload.cpu_percent,
        memory_percent=payload.memory_percent,
        disk_percent=payload.disk_percent,
        process_count=payload.process_count,
        network_connections=payload.network_connections,
        captured_at=now,
    )
    db.add(point)
    db.query(SoftwarePackage).filter(SoftwarePackage.asset_id == asset.id).delete()
    for item in payload.software:
        db.add(SoftwarePackage(asset_id=asset.id, name=item.name, version=item.version, vendor=item.vendor))
    db.flush()
    evaluate_rules(db, asset, point)
    db.commit()
    db.refresh(point)
    return point


@app.get("/api/findings", response_model=list[FindingRead])
def list_findings(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[Finding]:
    stmt = (
        select(Finding)
        .join(Asset)
        .where(Asset.organization_id == user.organization_id)
        .order_by(desc(Finding.cvss), desc(Finding.detected_at))
    )
    return list(db.scalars(stmt).all())


@app.get("/api/software", response_model=list[SoftwareRead])
def list_software(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[SoftwarePackage]:
    stmt = (
        select(SoftwarePackage)
        .join(Asset)
        .where(Asset.organization_id == user.organization_id)
        .order_by(SoftwarePackage.name)
    )
    return list(db.scalars(stmt).all())


@app.post("/api/vulnerabilities/match", response_model=list[FindingRead])
def match_vulnerabilities(
    user: User = Depends(require_role("Admin", "Analyst")),
    db: Session = Depends(get_db),
) -> list[Finding]:
    signatures = {
        "openssl": ("CVE-2025-54321", "Critical", 9.8, "Remote code execution exposure in cryptographic library."),
        "xz-utils": ("CVE-2024-3094", "High", 8.1, "Compromised package lineage requires validation and removal."),
        "containerd": ("CVE-2025-10018", "Medium", 6.5, "Container runtime denial-of-service condition."),
        "log4j": ("CVE-2021-44228", "Critical", 10.0, "Remote code execution exposure in Java logging library."),
    }
    existing = {(finding.asset_id, finding.cve) for finding in db.scalars(select(Finding)).all()}
    created: list[Finding] = []
    software = db.scalars(select(SoftwarePackage).join(Asset).where(Asset.organization_id == user.organization_id)).all()
    for package in software:
        signature = signatures.get(package.name.lower())
        if signature is None:
            continue
        cve, severity, cvss, description = signature
        if (package.asset_id, cve) in existing:
            continue
        finding = Finding(
            asset_id=package.asset_id,
            cve=cve,
            package_name=package.name,
            severity=severity,
            cvss=cvss,
            status="Open",
            description=description,
            detected_at=datetime.now(timezone.utc),
        )
        db.add(finding)
        created.append(finding)
    db.commit()
    for finding in created:
        db.refresh(finding)
    return created


@app.get("/api/alerts", response_model=list[AlertRead])
def list_alerts(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[Alert]:
    hostnames = select(Asset.hostname).where(Asset.organization_id == user.organization_id)
    stmt = select(Alert).where(Alert.asset_hostname.in_(hostnames)).order_by(desc(Alert.created_at))
    return list(db.scalars(stmt).all())


@app.get("/api/enrollment-keys", response_model=list[EnrollmentKeyRead])
def list_enrollment_keys(
    user: User = Depends(require_role("Admin", "Analyst")),
    db: Session = Depends(get_db),
) -> list[AgentEnrollmentKey]:
    stmt = select(AgentEnrollmentKey).where(AgentEnrollmentKey.organization_id == user.organization_id)
    return list(db.scalars(stmt).all())


@app.post("/api/enrollment-keys", response_model=EnrollmentKeyCreated)
def create_enrollment_key(
    payload: EnrollmentKeyCreate,
    user: User = Depends(require_role("Admin")),
    db: Session = Depends(get_db),
) -> EnrollmentKeyCreated:
    token = new_agent_token()
    key = AgentEnrollmentKey(
        organization_id=user.organization_id,
        name=payload.name,
        token_hash=hash_token(token),
        prefix=token[:10],
        is_active=True,
    )
    db.add(key)
    db.commit()
    db.refresh(key)
    return EnrollmentKeyCreated.model_validate(key).model_copy(update={"token": token})


@app.get("/api/rules", response_model=list[DetectionRuleRead])
def list_rules(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[DetectionRule]:
    return list(db.scalars(select(DetectionRule).order_by(DetectionRule.name)).all())


@app.post("/api/rules", response_model=DetectionRuleRead)
def create_rule(
    payload: DetectionRuleCreate,
    user: User = Depends(require_role("Admin", "Analyst")),
    db: Session = Depends(get_db),
) -> DetectionRule:
    rule = DetectionRule(**payload.model_dump())
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


@app.get("/api/incidents", response_model=list[IncidentRead])
def list_incidents(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[Incident]:
    return list(db.scalars(select(Incident).order_by(desc(Incident.created_at))).all())


@app.post("/api/incidents", response_model=IncidentRead)
def create_incident(
    payload: IncidentCreate,
    user: User = Depends(require_role("Admin", "Analyst")),
    db: Session = Depends(get_db),
) -> Incident:
    incident = Incident(**payload.model_dump())
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


@app.get("/api/reports/summary", response_model=ReportSummary)
def report_summary(user: User = Depends(current_user), db: Session = Depends(get_db)) -> ReportSummary:
    asset_rows = db.execute(
        select(Asset.criticality, func.count(Asset.id)).where(Asset.organization_id == user.organization_id).group_by(Asset.criticality)
    )
    alert_rows = db.execute(select(Alert.severity, func.count(Alert.id)).group_by(Alert.severity))
    finding_rows = db.execute(
        select(Finding.severity, func.count(Finding.id)).join(Asset).where(Asset.organization_id == user.organization_id).group_by(Finding.severity)
    )
    top_findings = db.scalars(
        select(Finding).join(Asset).where(Asset.organization_id == user.organization_id).order_by(desc(Finding.cvss)).limit(5)
    ).all()
    return ReportSummary(
        top_risks=[f"{finding.cve} on {finding.package_name} ({finding.severity})" for finding in top_findings],
        asset_count_by_criticality={severity: count for severity, count in asset_rows},
        alert_count_by_severity={severity: count for severity, count in alert_rows},
        finding_count_by_severity={severity: count for severity, count in finding_rows},
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=True)
