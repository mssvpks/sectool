from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys


if __name__ == "__main__" and __package__ is None:
    sys.path.append(str(Path(__file__).resolve().parents[1]))

from sqlalchemy import inspect, select, text

from app.config import get_settings
from app.database import Base, SessionLocal, engine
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
from app.security import hash_password, hash_token


DEFAULT_AGENT_TOKEN = "agt_dev_enrollment_token"


def ensure_sqlite_compatibility() -> None:
    settings = get_settings()
    if not settings.database_url.startswith("sqlite"):
        return
    inspector = inspect(engine)
    if "assets" not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns("assets")}
    if "organization_id" not in columns:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE assets ADD COLUMN organization_id INTEGER DEFAULT 1"))


def seed() -> None:
    Base.metadata.create_all(bind=engine)
    ensure_sqlite_compatibility()
    db = SessionLocal()
    try:
        org = db.scalar(select(Organization).where(Organization.slug == "acme-security"))
        if org is None:
            org = Organization(name="Acme Security Lab", slug="acme-security")
            db.add(org)
            db.flush()

        user = db.scalar(select(User).where(User.email == "admin@sectool.local"))
        if user is None:
            db.add(
                User(
                    organization_id=org.id,
                    email="admin@sectool.local",
                    full_name="SecTool Admin",
                    role="Admin",
                    password_hash=hash_password("ChangeMe123!"),
                    is_active=True,
                )
            )

        key = db.scalar(select(AgentEnrollmentKey).where(AgentEnrollmentKey.prefix == DEFAULT_AGENT_TOKEN[:10]))
        if key is None:
            db.add(
                AgentEnrollmentKey(
                    organization_id=org.id,
                    name="Default development enrollment",
                    token_hash=hash_token(DEFAULT_AGENT_TOKEN),
                    prefix=DEFAULT_AGENT_TOKEN[:10],
                    is_active=True,
                )
            )

        if db.query(DetectionRule).count() == 0:
            db.add_all(
                [
                    DetectionRule(
                        name="Sustained CPU pressure detected",
                        source="Telemetry",
                        severity="High",
                        metric="cpu_percent",
                        operator=">=",
                        threshold=90,
                        enabled=True,
                    ),
                    DetectionRule(
                        name="Unusual network connection volume",
                        source="Endpoint",
                        severity="Medium",
                        metric="network_connections",
                        operator=">=",
                        threshold=250,
                        enabled=True,
                    ),
                    DetectionRule(
                        name="Disk utilization requires attention",
                        source="Telemetry",
                        severity="Medium",
                        metric="disk_percent",
                        operator=">=",
                        threshold=85,
                        enabled=True,
                    ),
                ]
            )

        if db.query(Asset).count() > 0:
            db.commit()
            return

        now = datetime.now(timezone.utc)
        assets = [
            Asset(
                organization_id=org.id,
                hostname="win-finance-014",
                ip_address="10.24.8.14",
                os_name="Windows 11 Enterprise",
                owner="Finance",
                environment="Production",
                criticality="High",
                agent_status="Online",
                last_seen=now,
            ),
            Asset(
                organization_id=org.id,
                hostname="api-prod-02",
                ip_address="10.12.3.22",
                os_name="Ubuntu 24.04 LTS",
                owner="Platform",
                environment="Production",
                criticality="Critical",
                agent_status="Online",
                last_seen=now - timedelta(minutes=6),
            ),
            Asset(
                organization_id=org.id,
                hostname="k8s-worker-7",
                ip_address="10.30.1.77",
                os_name="Debian 12",
                owner="SRE",
                environment="Production",
                criticality="Medium",
                agent_status="Degraded",
                last_seen=now - timedelta(hours=2),
            ),
        ]
        db.add_all(assets)
        db.flush()

        db.add_all(
            [
                SoftwarePackage(asset_id=assets[0].id, name="xz-utils", version="5.6.1", vendor="Tukaani"),
                SoftwarePackage(asset_id=assets[0].id, name="Chrome", version="126.0", vendor="Google"),
                SoftwarePackage(asset_id=assets[1].id, name="openssl", version="3.0.9", vendor="OpenSSL"),
                SoftwarePackage(asset_id=assets[1].id, name="nginx", version="1.26.0", vendor="F5"),
                SoftwarePackage(asset_id=assets[2].id, name="containerd", version="1.7.12", vendor="CNCF"),
                SoftwarePackage(asset_id=assets[2].id, name="log4j", version="2.14.1", vendor="Apache"),
            ]
        )

        db.add_all(
            [
                Finding(
                    asset_id=assets[1].id,
                    cve="CVE-2025-54321",
                    package_name="openssl",
                    severity="Critical",
                    cvss=9.8,
                    status="Open",
                    description="Remote code execution exposure in cryptographic library.",
                    detected_at=now - timedelta(hours=3),
                ),
                Finding(
                    asset_id=assets[0].id,
                    cve="CVE-2024-3094",
                    package_name="xz-utils",
                    severity="High",
                    cvss=8.1,
                    status="Open",
                    description="Compromised package lineage requires validation and removal.",
                    detected_at=now - timedelta(days=1),
                ),
                Finding(
                    asset_id=assets[2].id,
                    cve="CVE-2021-44228",
                    package_name="log4j",
                    severity="Critical",
                    cvss=10.0,
                    status="Open",
                    description="Remote code execution exposure in Java logging library.",
                    detected_at=now - timedelta(days=2),
                ),
            ]
        )

        for index, asset in enumerate(assets):
            for offset in range(12):
                db.add(
                    TelemetryPoint(
                        asset_id=asset.id,
                        cpu_percent=24 + index * 13 + offset * 1.7,
                        memory_percent=44 + index * 9 + offset * 0.8,
                        disk_percent=61 + index * 4,
                        process_count=128 + index * 37 + offset,
                        network_connections=72 + index * 42 + offset * 3,
                        captured_at=now - timedelta(minutes=(12 - offset) * 5),
                    )
                )

        db.add_all(
            [
                Alert(
                    title="Critical vulnerability on internet-facing API",
                    severity="Critical",
                    source="Vulnerability",
                    status="Open",
                    details="api-prod-02 has a critical OpenSSL finding and public ingress.",
                    asset_hostname="api-prod-02",
                    created_at=now - timedelta(minutes=18),
                ),
                Alert(
                    title="Endpoint agent heartbeat delayed",
                    severity="Medium",
                    source="Endpoint",
                    status="Open",
                    details="k8s-worker-7 has not checked in for more than 90 minutes.",
                    asset_hostname="k8s-worker-7",
                    created_at=now - timedelta(hours=1),
                ),
            ]
        )
        db.add(
            Incident(
                title="External API critical exposure",
                severity="Critical",
                status="Investigating",
                owner="SOC",
                summary="Critical vulnerability and internet exposure detected on api-prod-02.",
                created_at=now - timedelta(minutes=12),
            )
        )
        db.commit()
    finally:
        db.close()


if __name__ == "__main__":
    seed()
    print("Seeded SecTool. Login: admin@sectool.local / ChangeMe123!")
    print(f"Default agent token: {DEFAULT_AGENT_TOKEN}")
