from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    slug: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    users: Mapped[list["User"]] = relationship(back_populates="organization")
    assets: Mapped[list["Asset"]] = relationship(back_populates="organization")


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id"), default=1, index=True)
    email: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(30), default="Analyst")
    password_hash: Mapped[str] = mapped_column(String(240))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    organization: Mapped[Organization] = relationship(back_populates="users")


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id"), default=1, index=True)
    hostname: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), index=True)
    os_name: Mapped[str] = mapped_column(String(120))
    owner: Mapped[str] = mapped_column(String(120), default="Unassigned")
    environment: Mapped[str] = mapped_column(String(40), default="Production")
    criticality: Mapped[str] = mapped_column(String(20), default="Medium")
    agent_status: Mapped[str] = mapped_column(String(20), default="Unknown")
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    organization: Mapped[Organization] = relationship(back_populates="assets")
    telemetry: Mapped[list["TelemetryPoint"]] = relationship(back_populates="asset", cascade="all, delete-orphan")
    findings: Mapped[list["Finding"]] = relationship(back_populates="asset", cascade="all, delete-orphan")
    software: Mapped[list["SoftwarePackage"]] = relationship(back_populates="asset", cascade="all, delete-orphan")


class TelemetryPoint(Base):
    __tablename__ = "telemetry_points"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    cpu_percent: Mapped[float] = mapped_column(Float)
    memory_percent: Mapped[float] = mapped_column(Float)
    disk_percent: Mapped[float] = mapped_column(Float)
    process_count: Mapped[int] = mapped_column(Integer)
    network_connections: Mapped[int] = mapped_column(Integer)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)

    asset: Mapped[Asset] = relationship(back_populates="telemetry")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    cve: Mapped[str] = mapped_column(String(40), index=True)
    package_name: Mapped[str] = mapped_column(String(120))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    cvss: Mapped[float] = mapped_column(Float, index=True)
    status: Mapped[str] = mapped_column(String(20), default="Open", index=True)
    description: Mapped[str] = mapped_column(Text)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    # Phase 2 — vulnerability lifecycle
    assigned_to: Mapped[str | None] = mapped_column(String(160))
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    risk_score: Mapped[float | None] = mapped_column(Float)
    remediation_notes: Mapped[str | None] = mapped_column(Text)
    remediated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    epss_score: Mapped[float | None] = mapped_column(Float)                        # EPSS probability from FIRST.org

    asset: Mapped[Asset] = relationship(back_populates="findings")
    comments: Mapped[list["VulnComment"]] = relationship(back_populates="finding", cascade="all, delete-orphan")


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_org_severity", "organization_id", "severity"),
        Index("ix_alerts_org_created_at", "organization_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int | None] = mapped_column(ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(160))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    source: Mapped[str] = mapped_column(String(40), index=True)
    source_ref: Mapped[str | None] = mapped_column(String(80))                      # e.g. check_id for synthetic
    status: Mapped[str] = mapped_column(String(20), default="open")
    description: Mapped[str | None] = mapped_column(Text)
    details: Mapped[str | None] = mapped_column(Text)
    asset_hostname: Mapped[str | None] = mapped_column(String(120), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


class AgentEnrollmentKey(Base):
    __tablename__ = "agent_enrollment_keys"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id"), default=1, index=True)
    name: Mapped[str] = mapped_column(String(120))
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    prefix: Mapped[str] = mapped_column(String(16), index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SoftwarePackage(Base):
    __tablename__ = "software_packages"
    __table_args__ = (UniqueConstraint("asset_id", "name", "version", name="uq_asset_software_version"),)

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    name: Mapped[str] = mapped_column(String(140), index=True)
    version: Mapped[str] = mapped_column(String(80), index=True)
    vendor: Mapped[str] = mapped_column(String(120), default="Unknown")
    installed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    asset: Mapped[Asset] = relationship(back_populates="software")


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(160), unique=True)
    source: Mapped[str] = mapped_column(String(40), default="Telemetry")
    severity: Mapped[str] = mapped_column(String(20), default="Medium")
    metric: Mapped[str] = mapped_column(String(60))
    operator: Mapped[str] = mapped_column(String(8), default=">=")
    threshold: Mapped[float] = mapped_column(Float)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_org_severity", "organization_id", "severity"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int | None] = mapped_column(ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True, default=1)
    title: Mapped[str] = mapped_column(String(180))
    severity: Mapped[str] = mapped_column(String(20), default="Medium", index=True)
    status: Mapped[str] = mapped_column(String(30), default="Open")
    owner: Mapped[str] = mapped_column(String(120), default="SOC")
    summary: Mapped[str] = mapped_column(Text)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    external_ref_json: Mapped[str | None] = mapped_column(Text)                # e.g. {"jira_issue_key": "SEC-42", "servicenow_sys_id": "abc123"}
    timeline: Mapped[list["IncidentTimeline"]] = relationship("IncidentTimeline", back_populates="incident", cascade="all, delete-orphan")


# ── Phase 3: EDR models ────────────────────────────────────────────────────────

class ProcessSnapshot(Base):
    __tablename__ = "process_snapshots"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    pid: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(255))
    exe_path: Mapped[str | None] = mapped_column(String(1024))
    cmd_line: Mapped[str | None] = mapped_column(Text)
    parent_pid: Mapped[int | None] = mapped_column(Integer)
    parent_name: Mapped[str | None] = mapped_column(String(255))
    username: Mapped[str | None] = mapped_column(String(120))
    cpu_percent: Mapped[float] = mapped_column(Float, default=0)
    memory_mb: Mapped[float] = mapped_column(Float, default=0)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)

    asset: Mapped["Asset"] = relationship()


class NetworkFlow(Base):
    __tablename__ = "network_flows"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    local_addr: Mapped[str] = mapped_column(String(64))
    local_port: Mapped[int] = mapped_column(Integer)
    remote_addr: Mapped[str | None] = mapped_column(String(64), index=True)
    remote_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(8), default="TCP")
    state: Mapped[str | None] = mapped_column(String(20))
    pid: Mapped[int | None] = mapped_column(Integer)
    process_name: Mapped[str | None] = mapped_column(String(255))
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)

    asset: Mapped["Asset"] = relationship()


class FimEvent(Base):
    __tablename__ = "fim_events"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    path: Mapped[str] = mapped_column(String(2048))
    event_type: Mapped[str] = mapped_column(String(20))   # created | modified | deleted
    file_hash: Mapped[str | None] = mapped_column(String(128), index=True)
    old_hash: Mapped[str | None] = mapped_column(String(128))
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)

    asset: Mapped["Asset"] = relationship()


class ThreatIOC(Base):
    __tablename__ = "threat_iocs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    ioc_type: Mapped[str] = mapped_column(String(30), index=True)   # ip | domain | hash | process | cmdline
    value: Mapped[str] = mapped_column(String(1024), index=True)
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20), default="High")
    source: Mapped[str] = mapped_column(String(120), default="Manual")
    technique_id: Mapped[str | None] = mapped_column(String(15))    # MITRE technique e.g. T1059.001
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str | None] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ThreatHit(Base):
    __tablename__ = "threat_hits"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    ioc_id: Mapped[int] = mapped_column(ForeignKey("threat_iocs.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    matched_value: Mapped[str] = mapped_column(String(1024))
    context_json: Mapped[str | None] = mapped_column(Text)
    technique_id: Mapped[str | None] = mapped_column(String(15))                    # MITRE technique e.g. T1059.001
    matched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    reviewed: Mapped[bool] = mapped_column(Boolean, default=False)
    reviewed_by: Mapped[str | None] = mapped_column(String(160))

    ioc: Mapped["ThreatIOC"] = relationship()
    asset: Mapped["Asset"] = relationship()


class ResponseAction(Base):
    __tablename__ = "response_actions"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    action_type: Mapped[str] = mapped_column(String(40))   # isolate | kill_process | block_ip | collect_forensics
    target: Mapped[str | None] = mapped_column(String(512))
    parameters_json: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    initiated_by: Mapped[str] = mapped_column(String(160))
    initiated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    result: Mapped[str | None] = mapped_column(Text)

    asset: Mapped["Asset"] = relationship()


# ── Phase 2: Vulnerability management ─────────────────────────────────────────

class CveCache(Base):
    __tablename__ = "cve_cache"

    cve_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    description: Mapped[str | None] = mapped_column(Text)
    cvss_v3: Mapped[float | None] = mapped_column(Float)
    cvss_v2: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str | None] = mapped_column(String(20))
    vector_string: Mapped[str | None] = mapped_column(String(120))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    raw_json: Mapped[str | None] = mapped_column(Text)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class VulnComment(Base):
    __tablename__ = "vuln_comments"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    author_email: Mapped[str] = mapped_column(String(160))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    finding: Mapped["Finding"] = relationship(back_populates="comments")


# ── CIS Benchmark models ────────────────────────────────────────────────────────

class CisHost(Base):
    __tablename__ = "cis_hosts"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=22)
    username: Mapped[str] = mapped_column(String(100), nullable=False)
    password_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    os_type: Mapped[str] = mapped_column(String(50), default="amazon_linux_2")
    description: Mapped[str | None] = mapped_column(Text)
    notify_email: Mapped[str | None] = mapped_column(String(255))
    schedule_cron: Mapped[str | None] = mapped_column(String(100))
    schedule_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    jump_host_id: Mapped[int | None] = mapped_column(
        ForeignKey("cis_hosts.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())

    audits: Mapped[list["CisAudit"]] = relationship(back_populates="host", cascade="all, delete-orphan")
    jump_host: Mapped["CisHost | None"] = relationship(
        "CisHost", remote_side="CisHost.id", foreign_keys=[jump_host_id]
    )


class CisAudit(Base):
    __tablename__ = "cis_audits"
    __table_args__ = (
        Index("ix_cis_audits_host_status", "host_id", "status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("cis_hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime)
    status: Mapped[str] = mapped_column(String(20), default="running", index=True)
    total: Mapped[int] = mapped_column(Integer, default=0)
    passed: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    warned: Mapped[int] = mapped_column(Integer, default=0)
    score_pct: Mapped[str | None] = mapped_column(String(10))
    raw_json: Mapped[str | None] = mapped_column(Text)
    log_output: Mapped[str | None] = mapped_column(Text)
    error_message: Mapped[str | None] = mapped_column(Text)
    triggered_by: Mapped[str] = mapped_column(String(50), default="manual")

    host: Mapped[CisHost] = relationship(back_populates="audits")


# ── Phase 5A: GRC (Governance, Risk & Compliance) ─────────────────────────────

class GrcRisk(Base):
    __tablename__ = "grc_risks"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str | None] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(60), default="Security")          # Security|Operational|Compliance|Financial|Reputational
    likelihood: Mapped[int] = mapped_column(Integer, default=3)                     # 1-5
    impact: Mapped[int] = mapped_column(Integer, default=3)                         # 1-5
    risk_score: Mapped[int] = mapped_column(Integer, default=9)                     # likelihood * impact (1-25)
    status: Mapped[str] = mapped_column(String(30), default="Open")                 # Open|Accepted|Mitigated|Transferred|Closed
    treatment: Mapped[str | None] = mapped_column(String(30))                       # Avoid|Accept|Mitigate|Transfer
    treatment_plan: Mapped[str | None] = mapped_column(Text)
    treatment_requested_by: Mapped[str | None] = mapped_column(String(160))
    treatment_review_status: Mapped[str | None] = mapped_column(String(30))   # pending_approval|approved|rejected
    treatment_reviewed_by: Mapped[str | None] = mapped_column(String(160))
    treatment_reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    treatment_review_notes: Mapped[str | None] = mapped_column(Text)
    owner: Mapped[str | None] = mapped_column(String(160))
    residual_likelihood: Mapped[int | None] = mapped_column(Integer)
    residual_impact: Mapped[int | None] = mapped_column(Integer)
    review_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # FAIR quantitative fields
    sle: Mapped[float | None] = mapped_column(Float)                                 # Single Loss Expectancy ($)
    aro: Mapped[float | None] = mapped_column(Float)                                 # Annualized Rate of Occurrence
    ale: Mapped[float | None] = mapped_column(Float)                                 # Annualized Loss Expectancy ($) = SLE × ARO
    loss_magnitude_min: Mapped[float | None] = mapped_column(Float)                  # minimum financial impact ($)
    loss_magnitude_max: Mapped[float | None] = mapped_column(Float)                  # maximum financial impact ($)
    financial_impact_notes: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class GrcPolicy(Base):
    __tablename__ = "grc_policies"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(80), default="Information Security")
    content: Mapped[str | None] = mapped_column(Text)                               # Markdown
    version: Mapped[str] = mapped_column(String(20), default="1.0")
    status: Mapped[str] = mapped_column(String(30), default="Draft")                # Draft|Under Review|Approved|Archived|Expired
    owner: Mapped[str | None] = mapped_column(String(160))
    approved_by: Mapped[str | None] = mapped_column(String(160))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    effective_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class GrcFramework(Base):
    __tablename__ = "grc_frameworks"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)                     # SOC2|ISO27001|NIST-CSF|NIST-800-53|PCI-DSS|HIPAA|CIS
    version: Mapped[str] = mapped_column(String(30))
    description: Mapped[str | None] = mapped_column(Text)

    controls: Mapped[list["GrcControl"]] = relationship("GrcControl", back_populates="framework", cascade="all, delete-orphan")


class GrcControl(Base):
    __tablename__ = "grc_controls"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    # NULL = global/shared framework control; non-NULL = org-specific override
    organization_id: Mapped[int | None] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True, index=True)
    framework_id: Mapped[int] = mapped_column(ForeignKey("grc_frameworks.id", ondelete="CASCADE"), index=True)
    control_ref: Mapped[str] = mapped_column(String(40))                            # CC6.1, AC-2, PR.AC-1
    domain: Mapped[str] = mapped_column(String(120))
    title: Mapped[str] = mapped_column(String(400))
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(40), default="Not Started")          # Not Started|In Progress|Implemented|Not Applicable
    implementation_notes: Mapped[str | None] = mapped_column(Text)
    owner: Mapped[str | None] = mapped_column(String(160))
    last_tested: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    test_result: Mapped[str | None] = mapped_column(String(20))                     # Pass|Fail|Partial
    evidence_ref: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    framework: Mapped["GrcFramework"] = relationship("GrcFramework", back_populates="controls")


class GrcAudit(Base):
    __tablename__ = "grc_audits"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(300))
    framework_id: Mapped[int | None] = mapped_column(ForeignKey("grc_frameworks.id", ondelete="SET NULL"), nullable=True)
    audit_type: Mapped[str] = mapped_column(String(30), default="Internal")         # Internal|External|Gap Assessment|Certification
    status: Mapped[str] = mapped_column(String(30), default="Planned")              # Planned|In Progress|Completed|Cancelled
    scope: Mapped[str | None] = mapped_column(Text)
    lead_auditor: Mapped[str | None] = mapped_column(String(160))
    start_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    end_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    conclusion: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    findings: Mapped[list["GrcAuditFinding"]] = relationship("GrcAuditFinding", back_populates="audit", cascade="all, delete-orphan")
    framework: Mapped["GrcFramework | None"] = relationship("GrcFramework")


class GrcAuditFinding(Base):
    __tablename__ = "grc_audit_findings"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    audit_id: Mapped[int] = mapped_column(ForeignKey("grc_audits.id", ondelete="CASCADE"), index=True)
    control_id: Mapped[int | None] = mapped_column(ForeignKey("grc_controls.id", ondelete="SET NULL"), nullable=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20), default="Medium")
    recommendation: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(30), default="Open")                 # Open|Remediated|Accepted|Risk Accepted
    remediation_due: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    audit: Mapped["GrcAudit"] = relationship("GrcAudit", back_populates="findings")


class GrcVendor(Base):
    __tablename__ = "grc_vendors"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(60), default="SaaS")              # SaaS|Infrastructure|Professional Services|Hardware|Other
    website: Mapped[str | None] = mapped_column(String(255))
    data_access_level: Mapped[str] = mapped_column(String(20), default="Medium")   # None|Low|Medium|High|Critical
    criticality: Mapped[str] = mapped_column(String(20), default="Medium")
    status: Mapped[str] = mapped_column(String(30), default="Active")              # Active|Inactive|Under Review|Offboarding
    contact_name: Mapped[str | None] = mapped_column(String(160))
    contact_email: Mapped[str | None] = mapped_column(String(160))
    contract_expiry: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    risk_score: Mapped[int | None] = mapped_column(Integer)                         # 0-100 from latest assessment
    notes: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    assessments: Mapped[list["GrcVendorAssessment"]] = relationship("GrcVendorAssessment", back_populates="vendor", cascade="all, delete-orphan")


class GrcVendorAssessment(Base):
    __tablename__ = "grc_vendor_assessments"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    vendor_id: Mapped[int] = mapped_column(ForeignKey("grc_vendors.id", ondelete="CASCADE"), index=True)
    assessor: Mapped[str] = mapped_column(String(160))
    assessment_date: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    overall_score: Mapped[int] = mapped_column(Integer)                             # 0-100
    security_score: Mapped[int | None] = mapped_column(Integer)
    compliance_score: Mapped[int | None] = mapped_column(Integer)
    availability_score: Mapped[int | None] = mapped_column(Integer)
    findings: Mapped[str | None] = mapped_column(Text)
    recommendations: Mapped[str | None] = mapped_column(Text)
    next_review_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), default="Completed")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    vendor: Mapped["GrcVendor"] = relationship("GrcVendor", back_populates="assessments")


# ── Phase 5B: MITRE ATT&CK + Threat Intelligence ──────────────────────────────

class MitreTactic(Base):
    __tablename__ = "mitre_tactics"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    tactic_id: Mapped[str] = mapped_column(String(10), unique=True)                 # TA0001
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    url: Mapped[str | None] = mapped_column(String(300))


class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    technique_id: Mapped[str] = mapped_column(String(15), unique=True)              # T1059.001
    name: Mapped[str] = mapped_column(String(300))
    description: Mapped[str | None] = mapped_column(Text)
    tactic_ids_json: Mapped[str | None] = mapped_column(Text)                       # ["TA0002","TA0005"]
    url: Mapped[str | None] = mapped_column(String(300))
    is_subtechnique: Mapped[bool] = mapped_column(Boolean, default=False)


class ThreatFeed(Base):
    __tablename__ = "threat_feeds"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    source_type: Mapped[str] = mapped_column(String(30), default="manual")          # manual|stix|csv|taxii
    source_url: Mapped[str | None] = mapped_column(String(500))
    description: Mapped[str | None] = mapped_column(Text)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    indicator_count: Mapped[int] = mapped_column(Integer, default=0)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Phase 5C: SLO + Synthetic Monitoring ──────────────────────────────────────

class ServiceLevelObjective(Base):
    __tablename__ = "slos"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    service_name: Mapped[str] = mapped_column(String(200))
    slo_type: Mapped[str] = mapped_column(String(30), default="availability")       # availability|latency|error_rate|custom
    target_percent: Mapped[float] = mapped_column(Float, default=99.9)
    window_days: Mapped[int] = mapped_column(Integer, default=28)
    series_id: Mapped[int | None] = mapped_column(ForeignKey("metric_series.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="healthy")              # healthy|warning|breached
    current_value: Mapped[float | None] = mapped_column(Float)
    error_budget_remaining: Mapped[float | None] = mapped_column(Float)             # minutes/requests remaining
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SyntheticCheck(Base):
    __tablename__ = "synthetic_checks"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    check_type: Mapped[str] = mapped_column(String(20), default="http")             # http|https|tcp|dns
    target_url: Mapped[str] = mapped_column(String(500))
    interval_minutes: Mapped[int] = mapped_column(Integer, default=5)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=10)
    expected_status: Mapped[int] = mapped_column(Integer, default=200)
    keyword_match: Mapped[str | None] = mapped_column(String(200))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str | None] = mapped_column(String(20))                     # up|down|degraded
    last_latency_ms: Mapped[int | None] = mapped_column(Integer)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    results: Mapped[list["SyntheticResult"]] = relationship("SyntheticResult", back_populates="check", cascade="all, delete-orphan")


class SyntheticResult(Base):
    __tablename__ = "synthetic_results"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    check_id: Mapped[int] = mapped_column(ForeignKey("synthetic_checks.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20))                                 # up|down|degraded
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    http_status: Mapped[int | None] = mapped_column(Integer)
    error_message: Mapped[str | None] = mapped_column(String(500))
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    check: Mapped["SyntheticCheck"] = relationship("SyntheticCheck", back_populates="results")


# ── Incident Timeline ─────────────────────────────────────────────────────────

class IncidentTimeline(Base):
    __tablename__ = "incident_timelines"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    author_email: Mapped[str] = mapped_column(String(160))
    event_type: Mapped[str] = mapped_column(String(40), default="note")             # note|status_change|escalation|action|resolution
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    incident: Mapped["Incident"] = relationship(back_populates="timeline")


# ── Webhook / Notification Config ─────────────────────────────────────────────

class WebhookConfig(Base):
    __tablename__ = "webhook_configs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    name: Mapped[str] = mapped_column(String(120), default="Default")
    url: Mapped[str] = mapped_column(String(500))
    secret: Mapped[str | None] = mapped_column(String(256))                        # HMAC secret or Bearer token
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    notify_critical: Mapped[bool] = mapped_column(Boolean, default=True)
    notify_high: Mapped[bool] = mapped_column(Boolean, default=True)
    notify_medium: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Playbook(Base):
    __tablename__ = "playbooks"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    trigger_type: Mapped[str] = mapped_column(String(40), default="manual")         # manual|alert|threat|finding
    steps_json: Mapped[str] = mapped_column(Text, default="[]")                     # [{title, description, auto}]
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Phase 5E: Patch Management + Asset Discovery ──────────────────────────────

class PatchRecord(Base):
    __tablename__ = "patch_records"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    cve: Mapped[str | None] = mapped_column(String(40), index=True)
    package_name: Mapped[str] = mapped_column(String(140))
    installed_version: Mapped[str] = mapped_column(String(80))
    patched_version: Mapped[str | None] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(30), default="Pending")              # Pending|Scheduled|Applied|Deferred|Not Applicable
    priority: Mapped[str] = mapped_column(String(20), default="Medium")
    scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    applied_by: Mapped[str | None] = mapped_column(String(160))
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class DiscoveredHost(Base):
    __tablename__ = "discovered_hosts"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    ip_address: Mapped[str] = mapped_column(String(64), index=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    open_ports: Mapped[str | None] = mapped_column(Text)                            # JSON list of port numbers
    os_guess: Mapped[str | None] = mapped_column(String(120))
    is_enrolled: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    scan_id: Mapped[str | None] = mapped_column(String(40))


# ── Phase 4: Observability ────────────────────────────────────────────────────

class LogEntry(Base):
    __tablename__ = "log_entries"
    __table_args__ = (
        Index("ix_log_entries_org_level", "organization_id", "level"),
        Index("ix_log_entries_org_timestamp", "organization_id", "timestamp"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    source: Mapped[str] = mapped_column(String(120), index=True)
    level: Mapped[str] = mapped_column(String(20), index=True)          # DEBUG INFO WARN ERROR CRITICAL
    message: Mapped[str] = mapped_column(Text)
    structured_json: Mapped[str | None] = mapped_column(Text)           # extra key-value context as JSON
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


class MetricSeries(Base):
    __tablename__ = "metric_series"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200), index=True)
    unit: Mapped[str | None] = mapped_column(String(40))                # %, ms, count, bytes …
    description: Mapped[str | None] = mapped_column(Text)
    tags_json: Mapped[str | None] = mapped_column(Text)                 # {"service": "api", "env": "prod"}
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    points: Mapped[list["MetricPoint"]] = relationship(
        "MetricPoint", back_populates="series", cascade="all, delete-orphan"
    )


class MetricPoint(Base):
    __tablename__ = "metric_points"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    series_id: Mapped[int] = mapped_column(ForeignKey("metric_series.id", ondelete="CASCADE"), index=True)
    value: Mapped[float] = mapped_column(Float)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    series: Mapped["MetricSeries"] = relationship("MetricSeries", back_populates="points")


class ObsAlertRule(Base):
    __tablename__ = "obs_alert_rules"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    series_id: Mapped[int] = mapped_column(ForeignKey("metric_series.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(160))
    operator: Mapped[str] = mapped_column(String(8), default=">=")      # >= > < <= ==
    threshold: Mapped[float] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(20), default="High")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    series: Mapped["MetricSeries"] = relationship("MetricSeries")


class Dashboard(Base):
    __tablename__ = "dashboards"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    widgets: Mapped[list["DashboardWidget"]] = relationship(
        "DashboardWidget", back_populates="dashboard",
        cascade="all, delete-orphan", order_by="DashboardWidget.position"
    )


class DashboardWidget(Base):
    __tablename__ = "dashboard_widgets"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    dashboard_id: Mapped[int] = mapped_column(ForeignKey("dashboards.id", ondelete="CASCADE"), index=True)
    widget_type: Mapped[str] = mapped_column(String(50))                # metric_chart stat log_stream bar_chart asset_health
    title: Mapped[str] = mapped_column(String(200))
    config_json: Mapped[str] = mapped_column(Text, default="{}")
    position: Mapped[int] = mapped_column(Integer, default=0)
    width: Mapped[int] = mapped_column(Integer, default=2)              # grid cols (out of 4)

    dashboard: Mapped["Dashboard"] = relationship("Dashboard", back_populates="widgets")


# ── Shared platform services ────────────────────────────────────────────────────

class SmtpConfig(Base):
    __tablename__ = "smtp_config"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    smtp_host: Mapped[str] = mapped_column(String(255), nullable=False)
    smtp_port: Mapped[int] = mapped_column(Integer, default=587)
    smtp_username: Mapped[str] = mapped_column(String(255), nullable=False)
    smtp_password_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    from_address: Mapped[str] = mapped_column(String(255), nullable=False)
    use_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())


class LdapConfig(Base):
    __tablename__ = "ldap_config"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    server_uri: Mapped[str] = mapped_column(String(255), nullable=False)
    use_ssl: Mapped[bool] = mapped_column(Boolean, default=False)
    use_start_tls: Mapped[bool] = mapped_column(Boolean, default=False)
    verify_cert: Mapped[bool] = mapped_column(Boolean, default=True)
    bind_dn: Mapped[str] = mapped_column(String(500), nullable=False)
    bind_password_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    base_dn: Mapped[str] = mapped_column(String(500), nullable=False)
    user_search_filter: Mapped[str] = mapped_column(String(500), default="(sAMAccountName={username})")
    user_dn_attribute: Mapped[str] = mapped_column(String(100), default="distinguishedName")
    user_attr_email: Mapped[str] = mapped_column(String(100), default="mail")
    user_attr_display_name: Mapped[str] = mapped_column(String(100), default="displayName")
    updated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), onupdate=func.now())


# ── Audit Log ─────────────────────────────────────────────────────────────────

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int | None] = mapped_column(ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True)
    user_email: Mapped[str | None] = mapped_column(String(160), index=True)
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(500))
    status_code: Mapped[int] = mapped_column(Integer)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── API Key (service accounts) ────────────────────────────────────────────────

class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    key_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    prefix: Mapped[str] = mapped_column(String(12))
    created_by: Mapped[str] = mapped_column(String(160))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Vulnerability Exception / Waiver ──────────────────────────────────────────

class VulnException(Base):
    __tablename__ = "vuln_exceptions"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    reason: Mapped[str] = mapped_column(Text)
    exception_type: Mapped[str] = mapped_column(String(40), default="risk_accepted")  # risk_accepted|false_positive|compensating_control
    requested_by: Mapped[str] = mapped_column(String(160))
    approved_by: Mapped[str | None] = mapped_column(String(160))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), default="pending")               # pending|approved|rejected|expired
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Evidence Management ────────────────────────────────────────────────────────

class EvidenceFile(Base):
    __tablename__ = "evidence_files"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    control_ref: Mapped[str | None] = mapped_column(String(40), index=True)          # link to GrcControl.control_ref
    audit_id: Mapped[int | None] = mapped_column(ForeignKey("grc_audits.id", ondelete="SET NULL"), nullable=True, index=True)
    name: Mapped[str] = mapped_column(String(255))
    file_type: Mapped[str] = mapped_column(String(60), default="document")
    url: Mapped[str | None] = mapped_column(String(1000))                            # external URL or path
    description: Mapped[str | None] = mapped_column(Text)
    uploaded_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Playbook Run (execution history) ─────────────────────────────────────────

class PlaybookRun(Base):
    __tablename__ = "playbook_runs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    playbook_id: Mapped[int] = mapped_column(ForeignKey("playbooks.id", ondelete="CASCADE"), index=True)
    trigger_type: Mapped[str] = mapped_column(String(40), default="manual")
    trigger_ref: Mapped[str | None] = mapped_column(String(80))                      # e.g. "alert:123"
    status: Mapped[str] = mapped_column(String(20), default="running")               # running|completed|failed
    steps_result_json: Mapped[str] = mapped_column(Text, default="[]")
    started_by: Mapped[str] = mapped_column(String(160))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ── OIDC / SSO Configuration ──────────────────────────────────────────────────

class OidcConfig(Base):
    __tablename__ = "oidc_configs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    provider_name: Mapped[str] = mapped_column(String(80), default="Generic OIDC")
    issuer_url: Mapped[str] = mapped_column(String(500))
    client_id: Mapped[str] = mapped_column(String(200))
    client_secret_encrypted: Mapped[str] = mapped_column(Text)
    redirect_uri: Mapped[str] = mapped_column(String(500))
    scopes: Mapped[str] = mapped_column(String(200), default="openid email profile")
    default_role: Mapped[str] = mapped_column(String(40), default="Analyst")  # role assigned to new SSO users
    group_claim: Mapped[str | None] = mapped_column(String(80))                # OIDC claim name containing groups
    group_role_map_json: Mapped[str | None] = mapped_column(Text)              # JSON {"admins": "Admin", "ops": "Analyst"}
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── MFA / TOTP ─────────────────────────────────────────────────────────────────

class UserTOTP(Base):
    __tablename__ = "user_totps"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), unique=True, index=True)
    secret_encrypted: Mapped[str] = mapped_column(Text)
    backup_codes_json: Mapped[str] = mapped_column(Text, default="[]")
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Phase 8: Credentialed Scanner ────────────────────────────────────────────

class ScanTarget(Base):
    __tablename__ = "scan_targets"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    name: Mapped[str] = mapped_column(String(200))
    target_type: Mapped[str] = mapped_column(String(30), default="ssh")   # ssh | webapp | network
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer, default=22)
    username: Mapped[str | None] = mapped_column(String(120))
    credential_type: Mapped[str] = mapped_column(String(20), default="password")  # password | key
    credential_encrypted: Mapped[str | None] = mapped_column(Text)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_scan_status: Mapped[str | None] = mapped_column(String(30))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ScanResult(Base):
    __tablename__ = "scan_results"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("scan_targets.id", ondelete="CASCADE"), index=True)
    scan_type: Mapped[str] = mapped_column(String(30))    # ssh | webapp | network
    status: Mapped[str] = mapped_column(String(20), default="running")
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    high_count: Mapped[int] = mapped_column(Integer, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, default=0)
    raw_json: Mapped[str | None] = mapped_column(Text)
    error_message: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    triggered_by: Mapped[str] = mapped_column(String(160))


# ── Phase 8: Behavioral Detection ────────────────────────────────────────────

class BehaviorRule(Base):
    __tablename__ = "behavior_rules"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    rule_type: Mapped[str] = mapped_column(String(30), default="process")  # process | network | file | composite
    conditions_json: Mapped[str] = mapped_column(Text, default="[]")        # [{field, op, value}]
    severity: Mapped[str] = mapped_column(String(20), default="High")
    mitre_technique: Mapped[str | None] = mapped_column(String(20))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class BehaviorEvent(Base):
    __tablename__ = "behavior_events"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), index=True)
    rule_id: Mapped[int | None] = mapped_column(ForeignKey("behavior_rules.id", ondelete="SET NULL"))
    rule_name: Mapped[str] = mapped_column(String(200))
    event_type: Mapped[str] = mapped_column(String(40))
    severity: Mapped[str] = mapped_column(String(20), default="High")
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    mitre_technique: Mapped[str | None] = mapped_column(String(20))
    reviewed: Mapped[bool] = mapped_column(Boolean, default=False)
    reviewed_by: Mapped[str | None] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Phase 8: Alert Correlation ────────────────────────────────────────────────

class CorrelatedAlert(Base):
    __tablename__ = "correlated_alerts"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20), default="High")
    status: Mapped[str] = mapped_column(String(20), default="Open")
    alert_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    behavior_event_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    asset_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"))
    tactic: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ── Phase 8: GRC Workflow Engine ──────────────────────────────────────────────

class WorkflowTemplate(Base):
    __tablename__ = "workflow_templates"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    trigger_type: Mapped[str] = mapped_column(String(40), default="manual")  # manual|risk|audit|policy|vendor
    steps_json: Mapped[str] = mapped_column(Text, default="[]")              # [{name, assignee_role, sla_hours, instructions}]
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class WorkflowInstance(Base):
    __tablename__ = "workflow_instances"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    template_id: Mapped[int | None] = mapped_column(ForeignKey("workflow_templates.id", ondelete="SET NULL"))
    title: Mapped[str] = mapped_column(String(300))
    trigger_type: Mapped[str] = mapped_column(String(40))
    trigger_ref: Mapped[str | None] = mapped_column(String(100))            # e.g. risk_id:42
    status: Mapped[str] = mapped_column(String(20), default="active")       # active|running|completed|failed|cancelled|escalated
    current_step: Mapped[int] = mapped_column(Integer, default=0)
    steps_state_json: Mapped[str] = mapped_column(Text, default="[]")       # [{step, assignee, status, comment, completed_at}]
    last_error: Mapped[str | None] = mapped_column(Text)                    # populated on execution failure
    created_by: Mapped[str] = mapped_column(String(160))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ── Phase 8: Business Continuity ─────────────────────────────────────────────

class BcpPlan(Base):
    __tablename__ = "bcp_plans"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    name: Mapped[str] = mapped_column(String(200))
    scope: Mapped[str | None] = mapped_column(Text)
    plan_type: Mapped[str] = mapped_column(String(30), default="BCP")       # BCP | DRP | COOP
    rto_hours: Mapped[int | None] = mapped_column(Integer)                  # Recovery Time Objective
    rpo_hours: Mapped[int | None] = mapped_column(Integer)                  # Recovery Point Objective
    status: Mapped[str] = mapped_column(String(30), default="Draft")        # Draft|Active|Under Review|Retired
    owner: Mapped[str | None] = mapped_column(String(160))
    critical_assets_json: Mapped[str] = mapped_column(Text, default="[]")   # list of asset/system names
    recovery_steps_json: Mapped[str] = mapped_column(Text, default="[]")    # [{order, action, responsible, duration_min}]
    last_tested: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_test_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class BcpScenario(Base):
    __tablename__ = "bcp_scenarios"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    plan_id: Mapped[int] = mapped_column(ForeignKey("bcp_plans.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    scenario_type: Mapped[str] = mapped_column(String(40), default="ransomware")  # ransomware|outage|breach|natural_disaster|...
    description: Mapped[str | None] = mapped_column(Text)
    impact: Mapped[str] = mapped_column(String(20), default="High")
    probability: Mapped[str] = mapped_column(String(20), default="Medium")
    recovery_procedure: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Phase 8: Vendor Questionnaires ───────────────────────────────────────────

class VendorQuestionnaire(Base):
    __tablename__ = "vendor_questionnaires"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    vendor_id: Mapped[int] = mapped_column(ForeignKey("grc_vendors.id", ondelete="CASCADE"), index=True)
    template_name: Mapped[str] = mapped_column(String(200), default="Standard Security Assessment")
    status: Mapped[str] = mapped_column(String(20), default="draft")     # draft|sent|completed|reviewed
    score: Mapped[int | None] = mapped_column(Integer)
    max_score: Mapped[int] = mapped_column(Integer, default=100)
    questions_json: Mapped[str] = mapped_column(Text, default="[]")      # [{id, category, question, answer, score, max_score}]
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewed_by: Mapped[str | None] = mapped_column(String(160))
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Phase 8: APM ──────────────────────────────────────────────────────────────

class ApmService(Base):
    __tablename__ = "apm_services"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    name: Mapped[str] = mapped_column(String(120), index=True)
    language: Mapped[str | None] = mapped_column(String(40))
    version: Mapped[str | None] = mapped_column(String(40))
    environment: Mapped[str] = mapped_column(String(40), default="production")
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ApmTrace(Base):
    __tablename__ = "apm_traces"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("apm_services.id", ondelete="CASCADE"), index=True)
    trace_id: Mapped[str] = mapped_column(String(64), index=True)
    root_operation: Mapped[str] = mapped_column(String(200))
    http_method: Mapped[str | None] = mapped_column(String(10))
    http_url: Mapped[str | None] = mapped_column(String(500))
    http_status: Mapped[int | None] = mapped_column(Integer)
    duration_ms: Mapped[float] = mapped_column(Float)
    error: Mapped[bool] = mapped_column(Boolean, default=False)
    error_message: Mapped[str | None] = mapped_column(Text)
    span_count: Mapped[int] = mapped_column(Integer, default=1)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class ApmSpan(Base):
    __tablename__ = "apm_spans"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    trace_id: Mapped[str] = mapped_column(String(64), index=True)
    span_id: Mapped[str] = mapped_column(String(64))
    parent_span_id: Mapped[str | None] = mapped_column(String(64))
    service_id: Mapped[int] = mapped_column(ForeignKey("apm_services.id", ondelete="CASCADE"), index=True)
    operation: Mapped[str] = mapped_column(String(200))
    resource: Mapped[str | None] = mapped_column(String(300))
    span_type: Mapped[str] = mapped_column(String(30), default="web")    # web|db|cache|http|custom
    duration_ms: Mapped[float] = mapped_column(Float)
    error: Mapped[bool] = mapped_column(Boolean, default=False)
    tags_json: Mapped[str] = mapped_column(Text, default="{}")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


# ── Phase 8: Log Pipelines ────────────────────────────────────────────────────

class LogPipeline(Base):
    __tablename__ = "log_pipelines"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    source_filter: Mapped[str | None] = mapped_column(String(200))    # regex matched against log source
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # rules_json: [{type: grok|regex|kv|json, pattern, target_field, on_failure: skip|error}]
    rules_json: Mapped[str] = mapped_column(Text, default="[]")
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Phase 9: Asset Tagging ────────────────────────────────────────────────────

class AssetTag(Base):
    __tablename__ = "asset_tags"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    tag_name: Mapped[str] = mapped_column(String(80), index=True)
    tag_value: Mapped[str | None] = mapped_column(String(200))
    color: Mapped[str] = mapped_column(String(20), default="#6366f1")
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Phase 9: GRC Policy Versioning ───────────────────────────────────────────

class GrcPolicyVersion(Base):
    __tablename__ = "grc_policy_versions"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    policy_id: Mapped[int] = mapped_column(ForeignKey("grc_policies.id", ondelete="CASCADE"), index=True)
    version_number: Mapped[int] = mapped_column(Integer, default=1)
    version_label: Mapped[str] = mapped_column(String(40), default="1.0")
    content_snapshot: Mapped[str | None] = mapped_column(Text)           # full policy content at this point
    change_notes: Mapped[str | None] = mapped_column(Text)
    changed_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Phase 9: Agent Command Channel ───────────────────────────────────────────

class AgentCommand(Base):
    __tablename__ = "agent_commands"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=1)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    command_type: Mapped[str] = mapped_column(String(40))                # isolate|kill_process|block_ip|collect_forensics|unisolate
    parameters_json: Mapped[str] = mapped_column(Text, default="{}")
    status: Mapped[str] = mapped_column(String(20), default="pending")   # pending|acknowledged|executed|failed
    response_action_id: Mapped[int | None] = mapped_column(ForeignKey("response_actions.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    result_json: Mapped[str | None] = mapped_column(Text)


# ── GRC 100%: Privacy / GDPR Models ──────────────────────────────────────────

class DataAsset(Base):
    __tablename__ = "data_assets"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    asset_type: Mapped[str] = mapped_column(String(40), default="database")        # database|application|file_system|api|cloud_storage
    data_classification: Mapped[str] = mapped_column(String(30), default="internal")  # public|internal|confidential|restricted|secret
    sensitivity_level: Mapped[str] = mapped_column(String(20), default="medium")   # low|medium|high|critical
    owner: Mapped[str | None] = mapped_column(String(160))
    data_steward: Mapped[str | None] = mapped_column(String(160))
    location: Mapped[str | None] = mapped_column(String(255))
    retention_days: Mapped[int | None] = mapped_column(Integer)
    encryption_at_rest: Mapped[bool] = mapped_column(Boolean, default=False)
    encryption_in_transit: Mapped[bool] = mapped_column(Boolean, default=False)
    personal_data: Mapped[bool] = mapped_column(Boolean, default=False)
    special_category_data: Mapped[bool] = mapped_column(Boolean, default=False)    # GDPR Art.9
    legal_basis: Mapped[str | None] = mapped_column(String(60))
    processing_purposes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class PIAAssessment(Base):
    __tablename__ = "pia_assessments"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(255))
    data_asset_id: Mapped[int | None] = mapped_column(ForeignKey("data_assets.id", ondelete="SET NULL"))
    description: Mapped[str | None] = mapped_column(Text)
    processing_activity: Mapped[str | None] = mapped_column(Text)
    is_high_risk: Mapped[bool] = mapped_column(Boolean, default=False)
    necessity_check: Mapped[str | None] = mapped_column(Text)
    risk_identified: Mapped[str | None] = mapped_column(Text)
    risk_mitigation: Mapped[str | None] = mapped_column(Text)
    dpo_consulted: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(20), default="draft")               # draft|in_review|approved|rejected
    reviewer: Mapped[str | None] = mapped_column(String(160))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class DataSubjectRequest(Base):
    __tablename__ = "data_subject_requests"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    request_type: Mapped[str] = mapped_column(String(30), default="access")        # access|erasure|rectification|portability|restriction|objection
    data_subject_name: Mapped[str] = mapped_column(String(200))
    data_subject_email: Mapped[str | None] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="received")            # received|in_progress|completed|rejected
    assigned_to: Mapped[str | None] = mapped_column(String(160))
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    response_notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── GRC 100%: Training & Awareness ───────────────────────────────────────────

class TrainingCampaign(Base):
    __tablename__ = "training_campaigns"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    campaign_type: Mapped[str] = mapped_column(String(30), default="awareness")    # awareness|phishing|compliance|technical
    target_group: Mapped[str | None] = mapped_column(String(255))
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), default="planned")             # planned|active|completed|cancelled
    completion_target_pct: Mapped[float] = mapped_column(Float, default=100.0)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class TrainingRecord(Base):
    __tablename__ = "training_records"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    campaign_id: Mapped[int] = mapped_column(ForeignKey("training_campaigns.id", ondelete="CASCADE"), index=True)
    user_email: Mapped[str] = mapped_column(String(255), index=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")             # pending|in_progress|completed|failed|expired
    score: Mapped[float | None] = mapped_column(Float)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    time_spent_minutes: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class PhishingSimulation(Base):
    __tablename__ = "phishing_simulations"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    campaign_id: Mapped[int | None] = mapped_column(ForeignKey("training_campaigns.id", ondelete="SET NULL"))
    title: Mapped[str] = mapped_column(String(255))
    template_type: Mapped[str] = mapped_column(String(30), default="link")         # credential_harvest|attachment|link
    target_count: Mapped[int] = mapped_column(Integer, default=0)
    sent_count: Mapped[int] = mapped_column(Integer, default=0)
    opened_count: Mapped[int] = mapped_column(Integer, default=0)
    clicked_count: Mapped[int] = mapped_column(Integer, default=0)
    reported_count: Mapped[int] = mapped_column(Integer, default=0)
    credentials_entered_count: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(20), default="planned")             # planned|running|completed
    launched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── GRC 100%: Regulatory Change Management ───────────────────────────────────

class RegulatoryChange(Base):
    __tablename__ = "regulatory_changes"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(255))
    regulation: Mapped[str] = mapped_column(String(60))                            # GDPR|CCPA|HIPAA|PCI-DSS|SOX|NIST|ISO27001|other
    change_type: Mapped[str] = mapped_column(String(30), default="amendment")      # new_regulation|amendment|guidance|enforcement_action
    description: Mapped[str | None] = mapped_column(Text)
    effective_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    impact_assessment: Mapped[str | None] = mapped_column(Text)
    affected_controls_json: Mapped[str] = mapped_column(Text, default="[]")        # JSON list of control refs
    status: Mapped[str] = mapped_column(String(30), default="identified")          # identified|under_review|action_required|implemented|no_action
    assigned_to: Mapped[str | None] = mapped_column(String(160))
    source_url: Mapped[str | None] = mapped_column(String(512))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


# ── GRC 100%: Vendor Contract Lifecycle ──────────────────────────────────────

class VendorContract(Base):
    __tablename__ = "vendor_contracts"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    vendor_id: Mapped[int] = mapped_column(ForeignKey("grc_vendors.id", ondelete="CASCADE"), index=True)
    contract_name: Mapped[str] = mapped_column(String(255))
    contract_type: Mapped[str] = mapped_column(String(30), default="msa")          # nda|msa|sow|dpa|subscription|saas
    contract_value: Mapped[float | None] = mapped_column(Float)
    currency: Mapped[str] = mapped_column(String(5), default="USD")
    start_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    end_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    auto_renewal: Mapped[bool] = mapped_column(Boolean, default=False)
    renewal_notice_days: Mapped[int] = mapped_column(Integer, default=30)
    status: Mapped[str] = mapped_column(String(20), default="active")              # draft|active|expired|terminated|renewed
    owner: Mapped[str | None] = mapped_column(String(160))
    document_url: Mapped[str | None] = mapped_column(String(512))
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


# ── GRC 100%: Key Risk Indicators ────────────────────────────────────────────

class KeyRiskIndicator(Base):
    __tablename__ = "key_risk_indicators"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(30), default="operational")       # operational|financial|compliance|strategic|technology
    metric_source: Mapped[str | None] = mapped_column(Text)
    current_value: Mapped[float | None] = mapped_column(Float)
    threshold_green: Mapped[float | None] = mapped_column(Float)
    threshold_amber: Mapped[float | None] = mapped_column(Float)
    threshold_red: Mapped[float | None] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(10), default="green")               # green|amber|red
    trend: Mapped[str] = mapped_column(String(15), default="stable")               # improving|stable|worsening
    last_measured_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    owner: Mapped[str | None] = mapped_column(String(160))
    review_frequency: Mapped[str] = mapped_column(String(15), default="monthly")   # daily|weekly|monthly|quarterly
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


# ── Datadog 100%: On-Call Scheduling ─────────────────────────────────────────

class OncallSchedule(Base):
    __tablename__ = "oncall_schedules"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    timezone: Mapped[str] = mapped_column(String(60), default="UTC")
    escalation_policy_id: Mapped[int | None] = mapped_column(ForeignKey("oncall_escalation_policies.id", ondelete="SET NULL"), use_alter=True)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class OncallLayer(Base):
    """A rotation layer within a schedule (circular list of users)."""
    __tablename__ = "oncall_layers"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    schedule_id: Mapped[int] = mapped_column(ForeignKey("oncall_schedules.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120), default="Primary")
    rotation_type: Mapped[str] = mapped_column(String(20), default="weekly")       # daily|weekly|custom
    handoff_day: Mapped[int] = mapped_column(Integer, default=0)                   # 0=Mon … 6=Sun
    handoff_hour: Mapped[int] = mapped_column(Integer, default=9)
    users_json: Mapped[str] = mapped_column(Text, default="[]")                    # JSON list of email strings (rotation order)
    current_index: Mapped[int] = mapped_column(Integer, default=0)
    restriction_json: Mapped[str] = mapped_column(Text, default="{}")              # {start_hour, end_hour, days} restrictions
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class OncallOverride(Base):
    """Temporary on-call override (vacation swap etc.)."""
    __tablename__ = "oncall_overrides"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    schedule_id: Mapped[int] = mapped_column(ForeignKey("oncall_schedules.id", ondelete="CASCADE"), index=True)
    layer_id: Mapped[int | None] = mapped_column(ForeignKey("oncall_layers.id", ondelete="SET NULL"))
    override_user: Mapped[str] = mapped_column(String(160))                        # email of the covering person
    original_user: Mapped[str | None] = mapped_column(String(160))
    start_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    end_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class OncallEscalationPolicy(Base):
    __tablename__ = "oncall_escalation_policies"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    steps_json: Mapped[str] = mapped_column(Text, default="[]")
    repeat_count: Mapped[int] = mapped_column(Integer, default=0)                  # 0 = no repeat
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class OncallPage(Base):
    """A fired page / alert delivered via on-call."""
    __tablename__ = "oncall_pages"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    schedule_id: Mapped[int | None] = mapped_column(ForeignKey("oncall_schedules.id", ondelete="SET NULL"))
    escalation_policy_id: Mapped[int | None] = mapped_column(ForeignKey("oncall_escalation_policies.id", ondelete="SET NULL"))
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(20), default="critical")
    body: Mapped[str | None] = mapped_column(Text)
    notified_user: Mapped[str | None] = mapped_column(String(160))
    status: Mapped[str] = mapped_column(String(20), default="fired")               # fired|triggered|acknowledged|resolved
    escalation_level: Mapped[int] = mapped_column(Integer, default=0)              # current step index within the policy
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Datadog 100%: Database Monitoring ────────────────────────────────────────

class DbMonitorConfig(Base):
    __tablename__ = "db_monitor_configs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    db_type: Mapped[str] = mapped_column(String(30), default="postgresql")         # postgresql|mysql|mssql|mongodb|redis|oracle
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer, default=5432)
    database_name: Mapped[str | None] = mapped_column(String(120))
    username: Mapped[str | None] = mapped_column(String(120))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    collection_interval_seconds: Mapped[int] = mapped_column(Integer, default=60)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class DbQuerySample(Base):
    """Aggregated query performance data (like pg_stat_statements)."""
    __tablename__ = "db_query_samples"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    config_id: Mapped[int] = mapped_column(ForeignKey("db_monitor_configs.id", ondelete="CASCADE"), index=True)
    query_hash: Mapped[str] = mapped_column(String(64), index=True)                # sha256 of normalized query
    query_normalized: Mapped[str] = mapped_column(Text)                            # $1/$2 placeholders
    calls: Mapped[int] = mapped_column(Integer, default=1)
    total_time_ms: Mapped[float] = mapped_column(Float, default=0)
    mean_time_ms: Mapped[float] = mapped_column(Float, default=0)
    max_time_ms: Mapped[float] = mapped_column(Float, default=0)
    rows_returned: Mapped[int] = mapped_column(Integer, default=0)
    cache_hit_ratio: Mapped[float | None] = mapped_column(Float)
    is_slow: Mapped[bool] = mapped_column(Boolean, default=False)                  # mean > slow_query_ms threshold
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── Datadog 100%: Integrations Catalog ───────────────────────────────────────

class Integration(Base):
    __tablename__ = "integrations"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    integration_type: Mapped[str] = mapped_column(String(40))
    description: Mapped[str | None] = mapped_column(Text)
    config_json: Mapped[str] = mapped_column(Text, default="{}")                   # type-specific config
    status: Mapped[str] = mapped_column(String(20), default="configured")          # configured|testing|healthy|error|disabled
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    metrics_collected: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


# ── Datadog 100%: Error Tracking ─────────────────────────────────────────────

class ErrorGroup(Base):
    """Fingerprinted error group — like Sentry issues."""
    __tablename__ = "error_groups"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)               # sha256(type+culprit)
    title: Mapped[str] = mapped_column(String(500))
    culprit: Mapped[str | None] = mapped_column(String(500))                       # file:line or function
    platform: Mapped[str] = mapped_column(String(30), default="python")
    service_name: Mapped[str | None] = mapped_column(String(120))
    environment: Mapped[str] = mapped_column(String(40), default="production")
    status: Mapped[str] = mapped_column(String(20), default="unresolved")          # unresolved|resolved|ignored
    times_seen: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    assigned_to: Mapped[str | None] = mapped_column(String(160))
    tags_json: Mapped[str] = mapped_column(Text, default="{}")


class ErrorEvent(Base):
    """Individual error occurrence within a group."""
    __tablename__ = "error_events"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("error_groups.id", ondelete="CASCADE"), index=True)
    message: Mapped[str] = mapped_column(Text)
    stack_trace: Mapped[str | None] = mapped_column(Text)
    exception_type: Mapped[str | None] = mapped_column(String(200))
    service_name: Mapped[str | None] = mapped_column(String(120))
    environment: Mapped[str] = mapped_column(String(40), default="production")
    release: Mapped[str | None] = mapped_column(String(120))
    user_id: Mapped[str | None] = mapped_column(String(200))                       # optional user context
    request_url: Mapped[str | None] = mapped_column(String(1000))
    tags_json: Mapped[str] = mapped_column(Text, default="{}")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── Datadog 100%: Deployment Markers ─────────────────────────────────────────

class Deployment(Base):
    __tablename__ = "deployments"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    service_name: Mapped[str] = mapped_column(String(120), index=True)
    version: Mapped[str] = mapped_column(String(120))
    environment: Mapped[str] = mapped_column(String(40), default="production")
    deployed_by: Mapped[str | None] = mapped_column(String(160))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    description: Mapped[str | None] = mapped_column(Text)
    deploy_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Datadog 100%: Real User Monitoring (RUM) ─────────────────────────────────

class RumSession(Base):
    __tablename__ = "rum_sessions"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    session_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)   # UUID from browser SDK
    application_id: Mapped[str] = mapped_column(String(64), index=True)            # matches Integration API token
    page_url: Mapped[str | None] = mapped_column(String(2000))
    user_agent: Mapped[str | None] = mapped_column(String(512))
    country: Mapped[str | None] = mapped_column(String(60))
    device_type: Mapped[str] = mapped_column(String(20), default="desktop")        # desktop|mobile|tablet
    page_views: Mapped[int] = mapped_column(Integer, default=0)
    actions: Mapped[int] = mapped_column(Integer, default=0)
    errors: Mapped[int] = mapped_column(Integer, default=0)
    lcp_ms: Mapped[float | None] = mapped_column(Float)                            # Largest Contentful Paint
    fid_ms: Mapped[float | None] = mapped_column(Float)                            # First Input Delay
    cls_score: Mapped[float | None] = mapped_column(Float)                         # Cumulative Layout Shift
    start_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    end_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int | None] = mapped_column(Integer)


class RumEvent(Base):
    __tablename__ = "rum_events"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    event_type: Mapped[str] = mapped_column(String(20), index=True)                # pageview|click|error|resource|custom|vitals
    page_url: Mapped[str | None] = mapped_column(String(2000))
    element: Mapped[str | None] = mapped_column(String(500))                       # CSS selector for clicks
    duration_ms: Mapped[float | None] = mapped_column(Float)
    error_message: Mapped[str | None] = mapped_column(Text)
    resource_url: Mapped[str | None] = mapped_column(String(2000))
    resource_type: Mapped[str | None] = mapped_column(String(30))                  # script|image|css|fetch|xhr
    custom_name: Mapped[str | None] = mapped_column(String(200))
    attributes_json: Mapped[str] = mapped_column(Text, default="{}")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── Qualys 100%: EPSS Score Cache ────────────────────────────────────────────

class EpssScore(Base):
    """Cached EPSS probability-of-exploitation scores from FIRST.org."""
    __tablename__ = "epss_scores"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    cve_id: Mapped[str] = mapped_column(String(20), unique=True, index=True)
    epss_probability: Mapped[float] = mapped_column(Float)                         # 0.0 – 1.0
    epss_percentile: Mapped[float] = mapped_column(Float)                          # 0.0 – 1.0
    score_date: Mapped[str] = mapped_column(String(12))                            # YYYY-MM-DD from FIRST.org
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Qualys 100%: Network Scanner ─────────────────────────────────────────────

class NetworkScanJob(Base):
    __tablename__ = "network_scan_jobs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    target: Mapped[str] = mapped_column(String(512))                               # CIDR, range, or hostname list
    scan_type: Mapped[str] = mapped_column(String(20), default="portscan")         # portscan|service_detect|os_detect|full
    ports: Mapped[str] = mapped_column(String(200), default="1-1024,3306,5432,6379,27017,8080,8443")
    status: Mapped[str] = mapped_column(String(20), default="queued")              # queued|running|completed|failed
    hosts_discovered: Mapped[int] = mapped_column(Integer, default=0)
    open_ports_found: Mapped[int] = mapped_column(Integer, default=0)
    triggered_by: Mapped[str] = mapped_column(String(160))
    error_message: Mapped[str | None] = mapped_column(Text)
    raw_json: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class NetworkScanHost(Base):
    __tablename__ = "network_scan_hosts"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("network_scan_jobs.id", ondelete="CASCADE"), index=True)
    ip_address: Mapped[str] = mapped_column(String(64), index=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    os_guess: Mapped[str | None] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(10), default="up")                  # up|down|filtered
    open_ports: Mapped[str] = mapped_column(Text, default="[]")                    # JSON list of port dicts
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)


# ── Qualys 100%: DAST Scanner ────────────────────────────────────────────────

class DastScanJob(Base):
    __tablename__ = "dast_scan_jobs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    target_url: Mapped[str] = mapped_column(String(2000))
    template_tags: Mapped[str] = mapped_column(String(200), default="cves,vulnerabilities")  # nuclei template filter
    severity_filter: Mapped[str] = mapped_column(String(100), default="critical,high,medium")
    status: Mapped[str] = mapped_column(String(20), default="queued")
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    high_count: Mapped[int] = mapped_column(Integer, default=0)
    triggered_by: Mapped[str] = mapped_column(String(160))
    error_message: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DastFinding(Base):
    __tablename__ = "dast_findings"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("dast_scan_jobs.id", ondelete="CASCADE"), index=True)
    template_id: Mapped[str | None] = mapped_column(String(120))
    name: Mapped[str] = mapped_column(String(500))
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    matched_url: Mapped[str | None] = mapped_column(String(2000))
    description: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    cvss: Mapped[float | None] = mapped_column(Float)
    cve: Mapped[str | None] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(20), default="open")
    tags_json: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ── Qualys 100%: CSPM ────────────────────────────────────────────────────────

class CspmRule(Base):
    __tablename__ = "cspm_rules"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True, default=0)
    rule_id: Mapped[str] = mapped_column(String(60), index=True)                   # e.g. AWS-S3-001
    provider: Mapped[str] = mapped_column(String(20))                              # aws|azure|gcp
    service: Mapped[str] = mapped_column(String(60))                               # s3|iam|ec2|rds|…
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    remediation: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class CspmFinding(Base):
    __tablename__ = "cspm_findings"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    rule_id: Mapped[str] = mapped_column(String(60), index=True)
    provider: Mapped[str] = mapped_column(String(20))
    account_id: Mapped[str | None] = mapped_column(String(120))
    region: Mapped[str | None] = mapped_column(String(40))
    resource_id: Mapped[str | None] = mapped_column(String(512))
    resource_type: Mapped[str | None] = mapped_column(String(120))
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="open")                # open|resolved|suppressed
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ── Qualys 100%: Container Scanner ───────────────────────────────────────────

class ContainerScanJob(Base):
    __tablename__ = "container_scan_jobs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    image: Mapped[str] = mapped_column(String(512))                                # e.g. nginx:1.25, sha256:...
    registry: Mapped[str | None] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(20), default="queued")
    os_name: Mapped[str | None] = mapped_column(String(120))
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    high_count: Mapped[int] = mapped_column(Integer, default=0)
    triggered_by: Mapped[str] = mapped_column(String(160))
    error_message: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ContainerFinding(Base):
    __tablename__ = "container_findings"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("container_scan_jobs.id", ondelete="CASCADE"), index=True)
    cve: Mapped[str | None] = mapped_column(String(20), index=True)
    package_name: Mapped[str] = mapped_column(String(120))
    installed_version: Mapped[str | None] = mapped_column(String(80))
    fixed_version: Mapped[str | None] = mapped_column(String(80))
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    cvss: Mapped[float | None] = mapped_column(Float)
    title: Mapped[str | None] = mapped_column(String(500))
    description: Mapped[str | None] = mapped_column(Text)
    layer: Mapped[str | None] = mapped_column(String(80))                          # Docker layer digest
    status: Mapped[str] = mapped_column(String(20), default="open")


# ── Qualys 100%: SSL / Certificate Scanner ────────────────────────────────────

class CertScanResult(Base):
    __tablename__ = "cert_scan_results"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    host: Mapped[str] = mapped_column(String(255), index=True)
    port: Mapped[int] = mapped_column(Integer, default=443)
    subject_cn: Mapped[str | None] = mapped_column(String(255))
    issuer: Mapped[str | None] = mapped_column(String(255))
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    days_until_expiry: Mapped[int | None] = mapped_column(Integer)
    tls_version: Mapped[str | None] = mapped_column(String(20))                    # TLSv1.2|TLSv1.3
    cipher_suite: Mapped[str | None] = mapped_column(String(120))
    san_json: Mapped[str] = mapped_column(Text, default="[]")                      # Subject Alternative Names
    is_expired: Mapped[bool] = mapped_column(Boolean, default=False)
    is_self_signed: Mapped[bool] = mapped_column(Boolean, default=False)
    has_weak_cipher: Mapped[bool] = mapped_column(Boolean, default=False)
    has_old_tls: Mapped[bool] = mapped_column(Boolean, default=False)
    grade: Mapped[str | None] = mapped_column(String(5))                           # A+|A|B|C|F
    issues_json: Mapped[str] = mapped_column(Text, default="[]")                   # list of issue strings
    scanned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── CrowdStrike 100%: YARA Rule Engine ───────────────────────────────────────

class YaraRule(Base):
    __tablename__ = "yara_rules"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    rule_text: Mapped[str] = mapped_column(Text)                                   # raw YARA rule source
    tags_json: Mapped[str] = mapped_column(Text, default="[]")                    # JSON list of tag strings
    severity: Mapped[str] = mapped_column(String(20), default="high")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    compiled_ok: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class YaraMatch(Base):
    __tablename__ = "yara_matches"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    rule_id: Mapped[int] = mapped_column(ForeignKey("yara_rules.id", ondelete="CASCADE"), index=True)
    rule_name: Mapped[str] = mapped_column(String(200))
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    fim_event_id: Mapped[int | None] = mapped_column(ForeignKey("fim_events.id", ondelete="SET NULL"), index=True)
    file_path: Mapped[str | None] = mapped_column(String(2048))
    file_hash: Mapped[str | None] = mapped_column(String(128))
    matched_strings_json: Mapped[str] = mapped_column(Text, default="[]")         # matched YARA string identifiers
    severity: Mapped[str] = mapped_column(String(20), default="high")
    reviewed: Mapped[bool] = mapped_column(Boolean, default=False)
    reviewed_by: Mapped[str | None] = mapped_column(String(160))
    matched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── CrowdStrike 100%: AD / Identity Monitoring ────────────────────────────────

class AdAuthEvent(Base):
    """Windows Security Event Log ingestion — logon/logoff/lockout/Kerberos."""
    __tablename__ = "ad_auth_events"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), index=True)
    event_id: Mapped[int] = mapped_column(Integer, index=True)                     # Windows Event ID: 4624/4625/4648/4740/…
    event_type: Mapped[str] = mapped_column(String(40), index=True)                # logon|failed_logon|lockout|kerberos_tgt|kerberos_service|explicit_creds|passthehash|directory_change
    username: Mapped[str | None] = mapped_column(String(160), index=True)
    domain: Mapped[str | None] = mapped_column(String(160))
    source_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    workstation: Mapped[str | None] = mapped_column(String(255))
    logon_type: Mapped[int | None] = mapped_column(Integer)                        # 2=interactive, 3=network, 10=remote interactive
    failure_reason: Mapped[str | None] = mapped_column(String(255))
    target_object: Mapped[str | None] = mapped_column(String(512))                 # for directory changes
    extra_json: Mapped[str] = mapped_column(Text, default="{}")
    severity: Mapped[str] = mapped_column(String(20), default="info")             # info|low|medium|high|critical
    risk_flag: Mapped[bool] = mapped_column(Boolean, default=False)               # True if anomalous
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── CrowdStrike 100%: Device Control (USB) ────────────────────────────────────

class DeviceControlPolicy(Base):
    __tablename__ = "device_control_policies"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(10), default="block")               # allow|block|monitor
    vendor_id: Mapped[str | None] = mapped_column(String(10))                      # USB VID hex e.g. 0x0781
    product_id: Mapped[str | None] = mapped_column(String(10))                     # USB PID hex
    serial_number: Mapped[str | None] = mapped_column(String(120))
    device_class: Mapped[str | None] = mapped_column(String(60))                   # MassStorage|HID|Audio|…
    description: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class UsbDeviceEvent(Base):
    __tablename__ = "usb_device_events"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), index=True)
    event_action: Mapped[str] = mapped_column(String(20))                          # inserted|removed|blocked|allowed
    vendor_id: Mapped[str | None] = mapped_column(String(10))
    product_id: Mapped[str | None] = mapped_column(String(10))
    vendor_name: Mapped[str | None] = mapped_column(String(120))
    product_name: Mapped[str | None] = mapped_column(String(120))
    serial_number: Mapped[str | None] = mapped_column(String(120))
    device_class: Mapped[str | None] = mapped_column(String(60))
    policy_id: Mapped[int | None] = mapped_column(ForeignKey("device_control_policies.id", ondelete="SET NULL"))
    policy_action: Mapped[str | None] = mapped_column(String(10))                  # allow|block|monitor
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── CrowdStrike 100%: Zero Trust Assessment ───────────────────────────────────

class DeviceHealthScore(Base):
    __tablename__ = "device_health_scores"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True, unique=True)
    overall_score: Mapped[float] = mapped_column(Float, default=0.0)               # 0–100
    patch_score: Mapped[float] = mapped_column(Float, default=100.0)
    auth_score: Mapped[float] = mapped_column(Float, default=100.0)
    integrity_score: Mapped[float] = mapped_column(Float, default=100.0)
    agent_score: Mapped[float] = mapped_column(Float, default=100.0)
    fim_score: Mapped[float] = mapped_column(Float, default=100.0)
    usb_score: Mapped[float] = mapped_column(Float, default=100.0)
    firewall_score: Mapped[float] = mapped_column(Float, default=100.0)
    grade: Mapped[str] = mapped_column(String(2), default="A")                    # A|B|C|D|F
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── CrowdStrike 100%: Firewall Management ─────────────────────────────────────

class FirewallRule(Base):
    __tablename__ = "firewall_rules"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    direction: Mapped[str] = mapped_column(String(10), default="inbound")          # inbound|outbound|both
    protocol: Mapped[str] = mapped_column(String(10), default="tcp")               # tcp|udp|icmp|any
    local_port: Mapped[str | None] = mapped_column(String(40))                     # "443" or "8000-9000" or "*"
    remote_ip: Mapped[str | None] = mapped_column(String(120))                     # CIDR or single IP or "*"
    remote_port: Mapped[str | None] = mapped_column(String(40))
    action: Mapped[str] = mapped_column(String(10), default="deny")               # allow|deny|log
    priority: Mapped[int] = mapped_column(Integer, default=100)                    # lower = higher priority
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    platform: Mapped[str] = mapped_column(String(20), default="all")              # windows|linux|macos|all
    description: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class FirewallPolicyChange(Base):
    __tablename__ = "firewall_policy_changes"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), index=True)
    rule_id: Mapped[int | None] = mapped_column(ForeignKey("firewall_rules.id", ondelete="SET NULL"))
    change_type: Mapped[str] = mapped_column(String(20))                           # created|updated|deleted|deployed|reverted
    changed_by: Mapped[str] = mapped_column(String(160))
    diff_json: Mapped[str | None] = mapped_column(Text)                            # before/after snapshot
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


# ── CrowdStrike 100%: Ransomware / Entropy Detection ─────────────────────────

class RansomwareIndicator(Base):
    __tablename__ = "ransomware_indicators"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), index=True)
    fim_event_id: Mapped[int | None] = mapped_column(ForeignKey("fim_events.id", ondelete="SET NULL"), index=True)
    file_path: Mapped[str | None] = mapped_column(String(2048))
    file_hash: Mapped[str | None] = mapped_column(String(128))
    entropy_score: Mapped[float | None] = mapped_column(Float)                    # Shannon entropy 0–8
    entropy_delta: Mapped[float | None] = mapped_column(Float)                    # change from last scan
    extension_changed: Mapped[bool] = mapped_column(Boolean, default=False)
    original_extension: Mapped[str | None] = mapped_column(String(20))
    new_extension: Mapped[str | None] = mapped_column(String(20))
    rapid_modification: Mapped[bool] = mapped_column(Boolean, default=False)       # > threshold modifications/min
    indicator_type: Mapped[str] = mapped_column(String(40), default="entropy")     # entropy|extension_rename|rapid_modification|known_ransom_ext
    confidence: Mapped[str] = mapped_column(String(20), default="medium")         # low|medium|high
    status: Mapped[str] = mapped_column(String(20), default="open")               # open|reviewed|false_positive
    reviewed_by: Mapped[str | None] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
