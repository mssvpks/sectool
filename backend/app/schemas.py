from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    email: str
    password: str


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    role: str
    organization_id: int


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserRead


class AssetBase(BaseModel):
    hostname: str
    ip_address: str
    os_name: str
    owner: str = "Unassigned"
    environment: str = "Production"
    criticality: str = "Medium"
    agent_status: str = "Online"


class AssetCreate(AssetBase):
    pass


class AssetRead(AssetBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    last_seen: datetime
    created_at: datetime


class TelemetryCreate(BaseModel):
    hostname: str
    ip_address: str
    os_name: str
    enrollment_token: str | None = None
    cpu_percent: float = Field(ge=0, le=100)
    memory_percent: float = Field(ge=0, le=100)
    disk_percent: float = Field(ge=0, le=100)
    process_count: int = Field(ge=0)
    network_connections: int = Field(ge=0)
    software: list["SoftwareCreate"] = Field(default_factory=list)


class TelemetryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    cpu_percent: float
    memory_percent: float
    disk_percent: float
    process_count: int
    network_connections: int
    captured_at: datetime


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    cve: str
    package_name: str
    severity: str
    cvss: float
    status: str
    description: str
    detected_at: datetime


class AlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    severity: str
    source: str
    status: str
    details: str
    asset_hostname: str
    created_at: datetime


class EnrollmentKeyCreate(BaseModel):
    name: str


class EnrollmentKeyRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    prefix: str
    is_active: bool
    created_at: datetime


class EnrollmentKeyCreated(EnrollmentKeyRead):
    token: str


class SoftwareCreate(BaseModel):
    name: str
    version: str
    vendor: str = "Unknown"


class SoftwareRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    name: str
    version: str
    vendor: str
    installed_at: datetime


class DetectionRuleCreate(BaseModel):
    name: str
    source: str = "Telemetry"
    severity: str = "Medium"
    metric: str
    operator: str = ">="
    threshold: float
    enabled: bool = True


class DetectionRuleRead(DetectionRuleCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime


class IncidentCreate(BaseModel):
    title: str
    severity: str = "Medium"
    status: str = "Open"
    owner: str = "SOC"
    summary: str


class IncidentRead(IncidentCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime


class ReportSummary(BaseModel):
    top_risks: list[str]
    asset_count_by_criticality: dict[str, int]
    alert_count_by_severity: dict[str, int]
    finding_count_by_severity: dict[str, int]


class Overview(BaseModel):
    total_assets: int
    online_agents: int
    critical_findings: int
    open_alerts: int
    avg_cpu: float
    avg_memory: float
    software_packages: int = 0
    open_incidents: int = 0
