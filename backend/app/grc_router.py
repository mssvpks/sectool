"""GRC (Governance, Risk & Compliance) router."""

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.sql.expression import literal
from sqlalchemy.orm import Session

from app.security import current_user, require_role
from app.database import get_db
from app.models import (
    GrcAudit,
    GrcAuditFinding,
    GrcControl,
    GrcFramework,
    GrcPolicy,
    GrcPolicyVersion,
    GrcRisk,
    EvidenceFile,
    GrcVendor,
    GrcVendorAssessment,
    Incident,
    User,
    TrainingCampaign,
    TrainingRecord,
    PhishingSimulation,
    RegulatoryChange,
    VendorContract,
    KeyRiskIndicator,
)

router = APIRouter(prefix="/api/grc", tags=["GRC"])
_analyst = require_role("Admin", "Analyst")

# ── Helpers ───────────────────────────────────────────────────────────────────

FRAMEWORK_SEED: list[dict] = [
    {
        "name": "SOC2",
        "version": "2017",
        "description": "AICPA Trust Services Criteria",
        "controls": [
            {"ref": "CC1.1", "domain": "Control Environment", "title": "COSO Principle 1 – Integrity and ethical values"},
            {"ref": "CC1.2", "domain": "Control Environment", "title": "COSO Principle 2 – Board independence and oversight"},
            {"ref": "CC1.3", "domain": "Control Environment", "title": "COSO Principle 3 – Organizational structure and authority"},
            {"ref": "CC2.1", "domain": "Communication & Information", "title": "Information relevant to internal control is identified"},
            {"ref": "CC3.1", "domain": "Risk Assessment", "title": "Specifies suitable objectives to enable risk identification"},
            {"ref": "CC3.2", "domain": "Risk Assessment", "title": "Risk identification and analysis"},
            {"ref": "CC4.1", "domain": "Monitoring Activities", "title": "Ongoing or separate evaluations"},
            {"ref": "CC5.1", "domain": "Control Activities", "title": "Selects and develops control activities"},
            {"ref": "CC6.1", "domain": "Logical Access", "title": "Logical access security software, infrastructure, and architectures"},
            {"ref": "CC6.2", "domain": "Logical Access", "title": "Prior to issuing credentials, entity registers and authorizes new users"},
            {"ref": "CC6.3", "domain": "Logical Access", "title": "Access roles are reviewed periodically"},
            {"ref": "CC6.6", "domain": "Logical Access", "title": "Logical access security measures for external party access"},
            {"ref": "CC6.7", "domain": "Logical Access", "title": "Encryption of data in transit"},
            {"ref": "CC6.8", "domain": "Logical Access", "title": "Detection and prevention of unauthorized software"},
            {"ref": "CC7.1", "domain": "System Operations", "title": "Detection and monitoring of new vulnerabilities"},
            {"ref": "CC7.2", "domain": "System Operations", "title": "Monitoring system components for anomalies"},
            {"ref": "CC7.3", "domain": "System Operations", "title": "Incident response procedures"},
            {"ref": "CC7.4", "domain": "System Operations", "title": "Response to identified security incidents"},
            {"ref": "CC8.1", "domain": "Change Management", "title": "Authorizes, designs, develops or acquires, configures changes"},
            {"ref": "CC9.1", "domain": "Risk Mitigation", "title": "Risk mitigation activities"},
            {"ref": "A1.1", "domain": "Availability", "title": "Capacity demand planning"},
            {"ref": "A1.2", "domain": "Availability", "title": "Environmental protection mechanisms"},
            {"ref": "A1.3", "domain": "Availability", "title": "Recovery plan testing"},
            {"ref": "C1.1", "domain": "Confidentiality", "title": "Identifies confidential information"},
            {"ref": "C1.2", "domain": "Confidentiality", "title": "Disposes of confidential information"},
            {"ref": "P1.1", "domain": "Privacy", "title": "Privacy policy communicated"},
            {"ref": "P3.1", "domain": "Privacy", "title": "Collection consistent with objectives"},
            {"ref": "P6.1", "domain": "Privacy", "title": "Disclosure of personal information"},
        ],
    },
    {
        "name": "ISO27001",
        "version": "2022",
        "description": "ISO/IEC 27001:2022 Information Security Management",
        "controls": [
            {"ref": "A.5.1", "domain": "Organizational Controls", "title": "Policies for information security"},
            {"ref": "A.5.2", "domain": "Organizational Controls", "title": "Information security roles and responsibilities"},
            {"ref": "A.5.7", "domain": "Organizational Controls", "title": "Threat intelligence"},
            {"ref": "A.5.14", "domain": "Organizational Controls", "title": "Information transfer"},
            {"ref": "A.5.23", "domain": "Organizational Controls", "title": "Information security for cloud services"},
            {"ref": "A.5.24", "domain": "Organizational Controls", "title": "Information security incident management planning"},
            {"ref": "A.5.25", "domain": "Organizational Controls", "title": "Assessment and decision on information security events"},
            {"ref": "A.5.26", "domain": "Organizational Controls", "title": "Response to information security incidents"},
            {"ref": "A.5.27", "domain": "Organizational Controls", "title": "Learning from information security incidents"},
            {"ref": "A.6.1", "domain": "People Controls", "title": "Screening"},
            {"ref": "A.6.3", "domain": "People Controls", "title": "Information security awareness, education and training"},
            {"ref": "A.6.8", "domain": "People Controls", "title": "Information security event reporting"},
            {"ref": "A.7.1", "domain": "Physical Controls", "title": "Physical security perimeters"},
            {"ref": "A.7.5", "domain": "Physical Controls", "title": "Protection against physical and environmental threats"},
            {"ref": "A.8.1", "domain": "Technological Controls", "title": "User endpoint devices"},
            {"ref": "A.8.2", "domain": "Technological Controls", "title": "Privileged access rights"},
            {"ref": "A.8.3", "domain": "Technological Controls", "title": "Information access restriction"},
            {"ref": "A.8.5", "domain": "Technological Controls", "title": "Secure authentication"},
            {"ref": "A.8.7", "domain": "Technological Controls", "title": "Protection against malware"},
            {"ref": "A.8.8", "domain": "Technological Controls", "title": "Management of technical vulnerabilities"},
            {"ref": "A.8.9", "domain": "Technological Controls", "title": "Configuration management"},
            {"ref": "A.8.12", "domain": "Technological Controls", "title": "Data leakage prevention"},
            {"ref": "A.8.15", "domain": "Technological Controls", "title": "Logging"},
            {"ref": "A.8.16", "domain": "Technological Controls", "title": "Monitoring activities"},
            {"ref": "A.8.23", "domain": "Technological Controls", "title": "Web filtering"},
            {"ref": "A.8.24", "domain": "Technological Controls", "title": "Use of cryptography"},
            {"ref": "A.8.28", "domain": "Technological Controls", "title": "Secure coding"},
        ],
    },
    {
        "name": "NIST-CSF",
        "version": "2.0",
        "description": "NIST Cybersecurity Framework 2.0",
        "controls": [
            {"ref": "GV.OC-01", "domain": "GOVERN – Organizational Context", "title": "Mission, stakeholder expectations documented"},
            {"ref": "GV.OC-02", "domain": "GOVERN – Organizational Context", "title": "Legal, regulatory, contractual requirements"},
            {"ref": "GV.RM-01", "domain": "GOVERN – Risk Management Strategy", "title": "Risk management objectives established"},
            {"ref": "GV.SC-01", "domain": "GOVERN – Supply Chain", "title": "Cybersecurity supply chain risk management policy"},
            {"ref": "ID.AM-01", "domain": "IDENTIFY – Asset Management", "title": "Inventories of hardware managed"},
            {"ref": "ID.AM-02", "domain": "IDENTIFY – Asset Management", "title": "Inventories of software managed"},
            {"ref": "ID.AM-07", "domain": "IDENTIFY – Asset Management", "title": "Data inventories maintained"},
            {"ref": "ID.RA-01", "domain": "IDENTIFY – Risk Assessment", "title": "Vulnerabilities identified and documented"},
            {"ref": "ID.RA-02", "domain": "IDENTIFY – Risk Assessment", "title": "Cyber threat intelligence received"},
            {"ref": "ID.RA-05", "domain": "IDENTIFY – Risk Assessment", "title": "Threats, vulnerabilities and impacts used to risk prioritization"},
            {"ref": "PR.AA-01", "domain": "PROTECT – Identity Management", "title": "Identities and credentials managed"},
            {"ref": "PR.AA-05", "domain": "PROTECT – Identity Management", "title": "Access permissions managed"},
            {"ref": "PR.AT-01", "domain": "PROTECT – Awareness and Training", "title": "Personnel awareness activities"},
            {"ref": "PR.DS-01", "domain": "PROTECT – Data Security", "title": "Data-at-rest protected"},
            {"ref": "PR.DS-02", "domain": "PROTECT – Data Security", "title": "Data-in-transit protected"},
            {"ref": "PR.DS-10", "domain": "PROTECT – Data Security", "title": "Data-in-use protected"},
            {"ref": "PR.PS-01", "domain": "PROTECT – Platform Security", "title": "Configuration management practices established"},
            {"ref": "PR.PS-04", "domain": "PROTECT – Platform Security", "title": "Logs generated and reviewed"},
            {"ref": "DE.AE-02", "domain": "DETECT – Adverse Event Analysis", "title": "Anomalous activity analyzed"},
            {"ref": "DE.AE-06", "domain": "DETECT – Adverse Event Analysis", "title": "Information on adverse events shared"},
            {"ref": "DE.CM-01", "domain": "DETECT – Continuous Monitoring", "title": "Networks and systems monitored"},
            {"ref": "DE.CM-06", "domain": "DETECT – Continuous Monitoring", "title": "External service provider activities monitored"},
            {"ref": "RS.MA-01", "domain": "RESPOND – Incident Management", "title": "Incident response plan executed"},
            {"ref": "RS.AN-03", "domain": "RESPOND – Incident Analysis", "title": "Analysis performed to characterize incidents"},
            {"ref": "RS.CO-02", "domain": "RESPOND – Incident Communication", "title": "Incidents reported to authorities"},
            {"ref": "RC.RP-01", "domain": "RECOVER – Incident Recovery Plan", "title": "Recovery plan executed"},
            {"ref": "RC.CO-03", "domain": "RECOVER – Incident Recovery Communication", "title": "Recovery activities communicated"},
        ],
    },
    {
        "name": "PCI-DSS",
        "version": "4.0",
        "description": "Payment Card Industry Data Security Standard 4.0",
        "controls": [
            {"ref": "1.1", "domain": "Install and Maintain Network Security Controls", "title": "Network security control processes defined and understood"},
            {"ref": "1.2", "domain": "Install and Maintain Network Security Controls", "title": "Network security controls configured and maintained"},
            {"ref": "2.1", "domain": "Apply Secure Configurations", "title": "Processes for managing and protecting configurations"},
            {"ref": "2.2", "domain": "Apply Secure Configurations", "title": "System components configured and managed securely"},
            {"ref": "3.1", "domain": "Protect Stored Account Data", "title": "Processes for protection of stored account data"},
            {"ref": "3.4", "domain": "Protect Stored Account Data", "title": "Access to displays of full PAN and ability to copy cardholder data"},
            {"ref": "4.1", "domain": "Protect Cardholder Data with Cryptography", "title": "Processes for protecting cardholder data with cryptography"},
            {"ref": "5.1", "domain": "Protect Systems Against Malicious Software", "title": "Processes to protect against malicious software"},
            {"ref": "5.2", "domain": "Protect Systems Against Malicious Software", "title": "Malicious software (malware) is prevented, or detected and addressed"},
            {"ref": "6.1", "domain": "Develop and Maintain Secure Systems", "title": "Processes for security of bespoke and custom software"},
            {"ref": "6.3", "domain": "Develop and Maintain Secure Systems", "title": "Security vulnerabilities are identified and addressed"},
            {"ref": "7.1", "domain": "Restrict Access to System Components", "title": "Processes for restricting access to components"},
            {"ref": "8.1", "domain": "Identify Users and Authenticate Access", "title": "Processes for identification and authentication"},
            {"ref": "8.3", "domain": "Identify Users and Authenticate Access", "title": "User identification and related accounts managed via automated identity management"},
            {"ref": "9.1", "domain": "Restrict Physical Access", "title": "Processes for restricting physical access"},
            {"ref": "10.1", "domain": "Log and Monitor All Access", "title": "Audit logs capture user activities"},
            {"ref": "10.4", "domain": "Log and Monitor All Access", "title": "Audit logs are reviewed for anomalies"},
            {"ref": "11.1", "domain": "Test Security of Systems and Networks Regularly", "title": "Processes for security testing"},
            {"ref": "11.3", "domain": "Test Security of Systems and Networks Regularly", "title": "External and internal vulnerabilities are identified, prioritized, and addressed"},
            {"ref": "12.1", "domain": "Support Information Security with Organizational Policies and Programs", "title": "Comprehensive information security policy"},
            {"ref": "12.6", "domain": "Support Information Security with Organizational Policies and Programs", "title": "Security awareness education ongoing"},
        ],
    },
    {
        "name": "HIPAA",
        "version": "2013",
        "description": "Health Insurance Portability and Accountability Act Security Rule",
        "controls": [
            {"ref": "164.308(a)(1)", "domain": "Administrative Safeguards", "title": "Risk analysis and management"},
            {"ref": "164.308(a)(2)", "domain": "Administrative Safeguards", "title": "Assigned security responsibility"},
            {"ref": "164.308(a)(3)", "domain": "Administrative Safeguards", "title": "Workforce security"},
            {"ref": "164.308(a)(4)", "domain": "Administrative Safeguards", "title": "Information access management"},
            {"ref": "164.308(a)(5)", "domain": "Administrative Safeguards", "title": "Security awareness and training"},
            {"ref": "164.308(a)(6)", "domain": "Administrative Safeguards", "title": "Security incident procedures"},
            {"ref": "164.308(a)(7)", "domain": "Administrative Safeguards", "title": "Contingency plan"},
            {"ref": "164.308(a)(8)", "domain": "Administrative Safeguards", "title": "Evaluation"},
            {"ref": "164.310(a)(1)", "domain": "Physical Safeguards", "title": "Facility access controls"},
            {"ref": "164.310(b)", "domain": "Physical Safeguards", "title": "Workstation use"},
            {"ref": "164.310(c)", "domain": "Physical Safeguards", "title": "Workstation security"},
            {"ref": "164.310(d)(1)", "domain": "Physical Safeguards", "title": "Device and media controls"},
            {"ref": "164.312(a)(1)", "domain": "Technical Safeguards", "title": "Access control"},
            {"ref": "164.312(b)", "domain": "Technical Safeguards", "title": "Audit controls"},
            {"ref": "164.312(c)(1)", "domain": "Technical Safeguards", "title": "Integrity controls"},
            {"ref": "164.312(d)", "domain": "Technical Safeguards", "title": "Person or entity authentication"},
            {"ref": "164.312(e)(1)", "domain": "Technical Safeguards", "title": "Transmission security"},
        ],
    },
]


def _ensure_frameworks(db: Session) -> None:
    """Seed control frameworks if missing."""
    for fw in FRAMEWORK_SEED:
        existing = db.scalar(select(GrcFramework).where(GrcFramework.name == fw["name"]))
        if existing:
            continue
        framework = GrcFramework(name=fw["name"], version=fw["version"], description=fw["description"])
        db.add(framework)
        db.flush()
        for c in fw["controls"]:
            db.add(GrcControl(
                organization_id=None,
                framework_id=framework.id,
                control_ref=c["ref"],
                domain=c["domain"],
                title=c["title"],
            ))
    db.commit()


# ── Pydantic schemas ──────────────────────────────────────────────────────────

class RiskCreate(BaseModel):
    title: str
    description: str | None = None
    category: str = "Security"
    likelihood: int = Field(3, ge=1, le=5)
    impact: int = Field(3, ge=1, le=5)
    status: str = "Open"
    treatment: str | None = None
    treatment_plan: str | None = None
    owner: str | None = None
    residual_likelihood: int | None = None
    residual_impact: int | None = None
    review_date: datetime | None = None


class PolicyCreate(BaseModel):
    title: str
    category: str = "Information Security"
    content: str | None = None
    version: str = "1.0"
    status: str = "Draft"
    owner: str | None = None
    effective_date: datetime | None = None
    review_date: datetime | None = None


class PolicyApprove(BaseModel):
    approved_by: str


class ControlUpdate(BaseModel):
    status: str
    implementation_notes: str | None = None
    owner: str | None = None
    last_tested: datetime | None = None
    test_result: str | None = None
    evidence_ref: str | None = None


class AuditCreate(BaseModel):
    name: str
    framework_id: int | None = None
    audit_type: str = "Internal"
    scope: str | None = None
    lead_auditor: str | None = None
    start_date: datetime | None = None
    end_date: datetime | None = None


class FindingCreate(BaseModel):
    title: str
    description: str | None = None
    severity: str = "Medium"
    recommendation: str | None = None
    remediation_due: datetime | None = None
    control_id: int | None = None


class VendorCreate(BaseModel):
    name: str
    category: str = "SaaS"
    website: str | None = None
    data_access_level: str = "Medium"
    criticality: str = "Medium"
    contact_name: str | None = None
    contact_email: str | None = None
    contract_expiry: datetime | None = None
    notes: str | None = None


class AssessmentCreate(BaseModel):
    assessor: str
    assessment_date: datetime
    overall_score: int = Field(..., ge=0, le=100)
    security_score: int | None = None
    compliance_score: int | None = None
    availability_score: int | None = None
    findings: str | None = None
    recommendations: str | None = None
    next_review_date: datetime | None = None


# ── Risk Register ─────────────────────────────────────────────────────────────

@router.get("/risks")
def list_risks(
    status: str | None = None,
    category: str | None = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> list[dict]:
    q = select(GrcRisk).where(GrcRisk.organization_id == user.organization_id)
    if status:
        q = q.where(GrcRisk.status == status)
    if category:
        q = q.where(GrcRisk.category == category)
    q = q.order_by(GrcRisk.risk_score.desc()).offset(skip).limit(limit)
    risks = db.scalars(q).all()
    return [_risk_out(r) for r in risks]


@router.post("/risks", status_code=201)
def create_risk(payload: RiskCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    risk = GrcRisk(
        organization_id=user.organization_id,
        created_by=user.email,
        risk_score=payload.likelihood * payload.impact,
        **payload.model_dump(),
    )
    db.add(risk)
    db.commit()
    db.refresh(risk)
    return _risk_out(risk)


@router.patch("/risks/{risk_id}")
def update_risk(risk_id: int, payload: RiskCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    risk = db.get(GrcRisk, risk_id)
    if not risk or risk.organization_id != user.organization_id:
        raise HTTPException(404, "Risk not found")
    for k, v in payload.model_dump(exclude_none=True).items():
        setattr(risk, k, v)
    risk.risk_score = risk.likelihood * risk.impact
    db.commit()
    db.refresh(risk)
    return _risk_out(risk)


@router.delete("/risks/{risk_id}", status_code=204)
def delete_risk(risk_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    risk = db.get(GrcRisk, risk_id)
    if not risk or risk.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(risk)
    db.commit()


@router.post("/risks/{risk_id}/request-treatment")
def request_treatment(
    risk_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> dict:
    risk = db.get(GrcRisk, risk_id)
    if not risk or risk.organization_id != user.organization_id:
        raise HTTPException(404, "Risk not found")
    if not risk.treatment:
        raise HTTPException(400, "Set a treatment type before requesting approval")
    risk.treatment_requested_by = user.email
    risk.treatment_review_status = "pending_approval"
    risk.treatment_reviewed_by = None
    risk.treatment_reviewed_at = None
    risk.treatment_review_notes = None
    db.commit()
    db.refresh(risk)
    return _risk_out(risk)


@router.post("/risks/{risk_id}/review-treatment")
def review_treatment(
    risk_id: int,
    payload: dict,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("Admin")),
) -> dict:
    risk = db.get(GrcRisk, risk_id)
    if not risk or risk.organization_id != user.organization_id:
        raise HTTPException(404, "Risk not found")
    decision = payload.get("decision")
    if decision not in ("approved", "rejected"):
        raise HTTPException(400, "decision must be 'approved' or 'rejected'")
    risk.treatment_review_status = decision
    risk.treatment_reviewed_by = user.email
    risk.treatment_reviewed_at = datetime.now(timezone.utc)
    risk.treatment_review_notes = payload.get("notes", "")
    if decision == "approved":
        status_map = {"Accept": "Accepted", "Mitigate": "Mitigated", "Transfer": "Transferred", "Avoid": "Closed"}
        risk.status = status_map.get(risk.treatment or "", risk.status)
    db.commit()
    db.refresh(risk)
    return _risk_out(risk)


def _risk_out(r: GrcRisk) -> dict:
    return {
        "id": r.id, "title": r.title, "description": r.description,
        "category": r.category, "likelihood": r.likelihood, "impact": r.impact,
        "risk_score": r.risk_score, "status": r.status, "treatment": r.treatment,
        "treatment_plan": r.treatment_plan, "owner": r.owner,
        "treatment_requested_by": r.treatment_requested_by,
        "treatment_review_status": r.treatment_review_status,
        "treatment_reviewed_by": r.treatment_reviewed_by,
        "treatment_reviewed_at": r.treatment_reviewed_at.isoformat() if r.treatment_reviewed_at else None,
        "treatment_review_notes": r.treatment_review_notes,
        "residual_likelihood": r.residual_likelihood, "residual_impact": r.residual_impact,
        "residual_score": (r.residual_likelihood * r.residual_impact) if (r.residual_likelihood and r.residual_impact) else None,
        "review_date": r.review_date.isoformat() if r.review_date else None,
        "created_by": r.created_by, "created_at": r.created_at.isoformat(),
    }


# ── Policy Library ────────────────────────────────────────────────────────────

@router.get("/policies")
def list_policies(
    status: str | None = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> list[dict]:
    q = select(GrcPolicy).where(GrcPolicy.organization_id == user.organization_id)
    if status:
        q = q.where(GrcPolicy.status == status)
    q = q.order_by(GrcPolicy.title).offset(skip).limit(limit)
    return [_policy_out(p) for p in db.scalars(q).all()]


@router.post("/policies", status_code=201)
def create_policy(payload: PolicyCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    policy = GrcPolicy(organization_id=user.organization_id, created_by=user.email, **payload.model_dump())
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return _policy_out(policy)


@router.get("/policies/{policy_id}")
def get_policy(policy_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    policy = db.get(GrcPolicy, policy_id)
    if not policy or policy.organization_id != user.organization_id:
        raise HTTPException(404)
    return _policy_out(policy)


@router.patch("/policies/{policy_id}")
def update_policy(policy_id: int, payload: PolicyCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    policy = db.get(GrcPolicy, policy_id)
    if not policy or policy.organization_id != user.organization_id:
        raise HTTPException(404)

    # Snapshot current version before applying changes
    _snapshot_policy_version(policy, user.email, payload.dict().get("change_notes"), db)

    for k, v in payload.model_dump(exclude_none=True).items():
        if k != "change_notes":
            setattr(policy, k, v)
    db.commit()
    db.refresh(policy)
    return _policy_out(policy)


def _snapshot_policy_version(policy: GrcPolicy, changed_by: str, change_notes: str | None, db):
    """Auto-create a version snapshot whenever policy content changes."""
    from sqlalchemy import select as sa_select
    last_ver = db.scalar(
        sa_select(GrcPolicyVersion)
        .where(GrcPolicyVersion.policy_id == policy.id)
        .order_by(GrcPolicyVersion.version_number.desc())
        .limit(1)
    )
    next_num = (last_ver.version_number + 1) if last_ver else 1
    major = next_num // 10 + 1
    minor = next_num % 10
    ver = GrcPolicyVersion(
        policy_id=policy.id,
        version_number=next_num,
        version_label=f"{major}.{minor}",
        content_snapshot=policy.content,
        change_notes=change_notes,
        changed_by=changed_by,
    )
    db.add(ver)


@router.get("/policies/{policy_id}/versions")
def list_policy_versions(policy_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    policy = db.get(GrcPolicy, policy_id)
    if not policy or policy.organization_id != user.organization_id:
        raise HTTPException(404)
    versions = db.scalars(
        select(GrcPolicyVersion)
        .where(GrcPolicyVersion.policy_id == policy_id)
        .order_by(GrcPolicyVersion.version_number.desc())
    ).all()
    return [_version_out(v) for v in versions]


@router.get("/policies/{policy_id}/versions/{v1_id}/{v2_id}/diff")
def diff_policy_versions(policy_id: int, v1_id: int, v2_id: int,
                         db: Session = Depends(get_db), user: User = Depends(_analyst)):
    policy = db.get(GrcPolicy, policy_id)
    if not policy or policy.organization_id != user.organization_id:
        raise HTTPException(404)
    v1 = db.get(GrcPolicyVersion, v1_id)
    v2 = db.get(GrcPolicyVersion, v2_id)
    if not v1 or not v2 or v1.policy_id != policy_id or v2.policy_id != policy_id:
        raise HTTPException(404)

    import difflib
    a = (v1.content_snapshot or "").splitlines(keepends=True)
    b = (v2.content_snapshot or "").splitlines(keepends=True)
    diff = list(difflib.unified_diff(a, b,
                                     fromfile=f"v{v1.version_label}",
                                     tofile=f"v{v2.version_label}"))
    return {
        "v1": _version_out(v1),
        "v2": _version_out(v2),
        "diff": "".join(diff),
        "additions": sum(1 for l in diff if l.startswith("+") and not l.startswith("+++")),
        "deletions": sum(1 for l in diff if l.startswith("-") and not l.startswith("---")),
    }


def _version_out(v: GrcPolicyVersion) -> dict:
    return {
        "id": v.id, "policy_id": v.policy_id, "version_number": v.version_number,
        "version_label": v.version_label, "change_notes": v.change_notes,
        "changed_by": v.changed_by,
        "created_at": v.created_at.isoformat(),
        "content_length": len(v.content_snapshot or ""),
    }


@router.post("/policies/{policy_id}/approve")
def approve_policy(policy_id: int, payload: PolicyApprove, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))) -> dict:
    policy = db.get(GrcPolicy, policy_id)
    if not policy or policy.organization_id != user.organization_id:
        raise HTTPException(404)
    policy.status = "Approved"
    policy.approved_by = payload.approved_by
    policy.approved_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(policy)
    return _policy_out(policy)


@router.delete("/policies/{policy_id}", status_code=204)
def delete_policy(policy_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    policy = db.get(GrcPolicy, policy_id)
    if not policy or policy.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(policy)
    db.commit()


def _policy_out(p: GrcPolicy) -> dict:
    return {
        "id": p.id, "title": p.title, "category": p.category, "version": p.version,
        "status": p.status, "owner": p.owner, "content": p.content,
        "approved_by": p.approved_by,
        "approved_at": p.approved_at.isoformat() if p.approved_at else None,
        "effective_date": p.effective_date.isoformat() if p.effective_date else None,
        "review_date": p.review_date.isoformat() if p.review_date else None,
        "created_by": p.created_by, "created_at": p.created_at.isoformat(),
    }


# ── Control Frameworks ────────────────────────────────────────────────────────

@router.get("/frameworks")
def list_frameworks(db: Session = Depends(get_db), user: User = Depends(_analyst)) -> list[dict]:
    _ensure_frameworks(db)
    frameworks = db.scalars(select(GrcFramework).order_by(GrcFramework.name)).all()
    return [{"id": f.id, "name": f.name, "version": f.version, "description": f.description,
             "control_count": len(f.controls)} for f in frameworks]


@router.get("/frameworks/{framework_id}/controls")
def list_controls(
    framework_id: int,
    domain: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> list[dict]:
    q = select(GrcControl).where(
        GrcControl.framework_id == framework_id,
    ).where(
        (GrcControl.organization_id == user.organization_id) | (GrcControl.organization_id.is_(None))
    )
    if domain:
        q = q.where(GrcControl.domain == domain)
    q = q.order_by(GrcControl.control_ref)
    controls = db.scalars(q).all()
    return [_ctrl_out(c) for c in controls]


@router.patch("/frameworks/{framework_id}/controls/{control_ref}")
def update_control(
    framework_id: int,
    control_ref: str,
    payload: ControlUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> dict:
    ctrl = db.scalar(
        select(GrcControl).where(
            GrcControl.framework_id == framework_id,
            GrcControl.control_ref == control_ref,
            (GrcControl.organization_id == user.organization_id) | (GrcControl.organization_id == 0),
        )
    )
    if not ctrl:
        raise HTTPException(404, "Control not found")

    if ctrl.organization_id == 0:
        new_ctrl = GrcControl(
            organization_id=user.organization_id,
            framework_id=ctrl.framework_id,
            control_ref=ctrl.control_ref,
            domain=ctrl.domain,
            title=ctrl.title,
            description=ctrl.description,
        )
        db.add(new_ctrl)
        db.flush()
        ctrl = new_ctrl

    for k, v in payload.model_dump(exclude_none=True).items():
        setattr(ctrl, k, v)
    db.commit()
    db.refresh(ctrl)
    return _ctrl_out(ctrl)


@router.get("/frameworks/{framework_id}/stats")
def framework_stats(framework_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    org_ctrls = db.scalars(select(GrcControl).where(
        GrcControl.framework_id == framework_id,
        GrcControl.organization_id == user.organization_id,
    )).all()
    all_ctrls = db.scalars(select(GrcControl).where(
        GrcControl.framework_id == framework_id,
        GrcControl.organization_id == 0,
    )).all()

    status_map: dict[str, int] = {}
    for c in org_ctrls:
        status_map[c.control_ref] = 1 if c.status == "Implemented" else (2 if c.status == "In Progress" else 0)

    total = len(all_ctrls)
    implemented = sum(1 for c in org_ctrls if c.status == "Implemented")
    in_progress = sum(1 for c in org_ctrls if c.status == "In Progress")
    na = sum(1 for c in org_ctrls if c.status == "Not Applicable")
    pct = round(implemented / max(total - na, 1) * 100, 1)

    return {
        "total": total, "implemented": implemented, "in_progress": in_progress,
        "not_applicable": na, "not_started": total - implemented - in_progress - na,
        "compliance_pct": pct,
    }


def _ctrl_out(c: GrcControl) -> dict:
    return {
        "id": c.id, "control_ref": c.control_ref, "domain": c.domain, "title": c.title,
        "description": c.description, "status": c.status,
        "implementation_notes": c.implementation_notes, "owner": c.owner,
        "last_tested": c.last_tested.isoformat() if c.last_tested else None,
        "test_result": c.test_result, "evidence_ref": c.evidence_ref,
    }


# ── Audit Management ──────────────────────────────────────────────────────────

@router.get("/audits")
def list_audits(skip: int = 0, limit: int = 50, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> list[dict]:
    audits = db.scalars(
        select(GrcAudit).where(GrcAudit.organization_id == user.organization_id)
        .order_by(GrcAudit.created_at.desc()).offset(skip).limit(limit)
    ).all()
    return [_audit_out(a) for a in audits]


@router.post("/audits", status_code=201)
def create_audit(payload: AuditCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    audit = GrcAudit(organization_id=user.organization_id, created_by=user.email, **payload.model_dump())
    db.add(audit)
    db.commit()
    db.refresh(audit)
    return _audit_out(audit)


@router.get("/audits/{audit_id}")
def get_audit(audit_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    audit = db.get(GrcAudit, audit_id)
    if not audit or audit.organization_id != user.organization_id:
        raise HTTPException(404)
    findings = db.scalars(select(GrcAuditFinding).where(GrcAuditFinding.audit_id == audit_id)).all()
    return {**_audit_out(audit), "findings": [_finding_out(f) for f in findings]}


@router.delete("/audits/{audit_id}", status_code=204)
def delete_audit(audit_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    audit = db.get(GrcAudit, audit_id)
    if not audit or audit.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(audit)
    db.commit()


@router.patch("/audits/{audit_id}/status")
def update_audit_status(
    audit_id: int, status: str = Query(...),
    conclusion: str | None = Query(None),
    db: Session = Depends(get_db), user: User = Depends(_analyst),
) -> dict:
    audit = db.get(GrcAudit, audit_id)
    if not audit or audit.organization_id != user.organization_id:
        raise HTTPException(404)
    audit.status = status
    if conclusion:
        audit.conclusion = conclusion
    db.commit()
    db.refresh(audit)
    return _audit_out(audit)


@router.post("/audits/{audit_id}/findings", status_code=201)
def add_finding(audit_id: int, payload: FindingCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    audit = db.get(GrcAudit, audit_id)
    if not audit or audit.organization_id != user.organization_id:
        raise HTTPException(404)
    finding = GrcAuditFinding(audit_id=audit_id, **payload.model_dump())
    db.add(finding)
    db.commit()
    db.refresh(finding)
    return _finding_out(finding)


@router.patch("/audits/{audit_id}/findings/{finding_id}")
def update_finding(
    audit_id: int, finding_id: int, status: str = Query(...),
    db: Session = Depends(get_db), user: User = Depends(_analyst),
) -> dict:
    finding = db.get(GrcAuditFinding, finding_id)
    if not finding or finding.audit_id != audit_id:
        raise HTTPException(404)
    finding.status = status
    db.commit()
    db.refresh(finding)
    return _finding_out(finding)


def _audit_out(a: GrcAudit) -> dict:
    return {
        "id": a.id, "name": a.name, "framework_id": a.framework_id,
        "framework_name": a.framework.name if a.framework else None,
        "audit_type": a.audit_type, "status": a.status, "scope": a.scope,
        "lead_auditor": a.lead_auditor,
        "start_date": a.start_date.isoformat() if a.start_date else None,
        "end_date": a.end_date.isoformat() if a.end_date else None,
        "conclusion": a.conclusion, "created_by": a.created_by,
        "finding_count": len(a.findings),
        "open_findings": sum(1 for f in a.findings if f.status == "Open"),
    }


def _finding_out(f: GrcAuditFinding) -> dict:
    return {
        "id": f.id, "audit_id": f.audit_id, "control_id": f.control_id,
        "title": f.title, "description": f.description, "severity": f.severity,
        "recommendation": f.recommendation, "status": f.status,
        "remediation_due": f.remediation_due.isoformat() if f.remediation_due else None,
        "created_at": f.created_at.isoformat(),
    }


# ── Vendor Risk ───────────────────────────────────────────────────────────────

@router.get("/vendors")
def list_vendors(
    status: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
) -> list[dict]:
    q = select(GrcVendor).where(GrcVendor.organization_id == user.organization_id)
    if status:
        q = q.where(GrcVendor.status == status)
    q = q.order_by(GrcVendor.name)
    return [_vendor_out(v) for v in db.scalars(q).all()]


@router.post("/vendors", status_code=201)
def create_vendor(payload: VendorCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    vendor = GrcVendor(organization_id=user.organization_id, created_by=user.email, **payload.model_dump())
    db.add(vendor)
    db.commit()
    db.refresh(vendor)
    return _vendor_out(vendor)


@router.patch("/vendors/{vendor_id}")
def update_vendor(vendor_id: int, payload: VendorCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    vendor = db.get(GrcVendor, vendor_id)
    if not vendor or vendor.organization_id != user.organization_id:
        raise HTTPException(404)
    for k, v in payload.model_dump(exclude_none=True).items():
        setattr(vendor, k, v)
    db.commit()
    db.refresh(vendor)
    return _vendor_out(vendor)


@router.delete("/vendors/{vendor_id}", status_code=204)
def delete_vendor(vendor_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    vendor = db.get(GrcVendor, vendor_id)
    if not vendor or vendor.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(vendor)
    db.commit()


@router.post("/vendors/{vendor_id}/assessments", status_code=201)
def add_assessment(vendor_id: int, payload: AssessmentCreate, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    vendor = db.get(GrcVendor, vendor_id)
    if not vendor or vendor.organization_id != user.organization_id:
        raise HTTPException(404)
    assessment = GrcVendorAssessment(vendor_id=vendor_id, **payload.model_dump())
    db.add(assessment)
    vendor.risk_score = 100 - payload.overall_score
    db.commit()
    db.refresh(assessment)
    return _assessment_out(assessment)


@router.get("/vendors/{vendor_id}/assessments")
def list_assessments(vendor_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)) -> list[dict]:
    vendor = db.get(GrcVendor, vendor_id)
    if not vendor or vendor.organization_id != user.organization_id:
        raise HTTPException(404)
    assessments = db.scalars(
        select(GrcVendorAssessment).where(GrcVendorAssessment.vendor_id == vendor_id)
        .order_by(GrcVendorAssessment.assessment_date.desc())
    ).all()
    return [_assessment_out(a) for a in assessments]


def _vendor_out(v: GrcVendor) -> dict:
    return {
        "id": v.id, "name": v.name, "category": v.category, "website": v.website,
        "data_access_level": v.data_access_level, "criticality": v.criticality,
        "status": v.status, "contact_name": v.contact_name, "contact_email": v.contact_email,
        "contract_expiry": v.contract_expiry.isoformat() if v.contract_expiry else None,
        "risk_score": v.risk_score, "notes": v.notes, "created_by": v.created_by,
        "assessment_count": len(v.assessments),
    }


def _assessment_out(a: GrcVendorAssessment) -> dict:
    return {
        "id": a.id, "vendor_id": a.vendor_id, "assessor": a.assessor,
        "assessment_date": a.assessment_date.isoformat(),
        "overall_score": a.overall_score, "security_score": a.security_score,
        "compliance_score": a.compliance_score, "availability_score": a.availability_score,
        "findings": a.findings, "recommendations": a.recommendations,
        "next_review_date": a.next_review_date.isoformat() if a.next_review_date else None,
        "status": a.status, "created_at": a.created_at.isoformat(),
    }


# ── GRC Overview ──────────────────────────────────────────────────────────────

@router.get("/overview")
def grc_overview(db: Session = Depends(get_db), user: User = Depends(_analyst)) -> dict:
    org = user.organization_id

    risk_counts = {r: 0 for r in ["Open", "Accepted", "Mitigated", "Closed"]}
    for risk in db.scalars(select(GrcRisk).where(GrcRisk.organization_id == org)).all():
        risk_counts[risk.status] = risk_counts.get(risk.status, 0) + 1

    policy_counts = {s: 0 for s in ["Draft", "Under Review", "Approved", "Archived"]}
    for policy in db.scalars(select(GrcPolicy).where(GrcPolicy.organization_id == org)).all():
        policy_counts[policy.status] = policy_counts.get(policy.status, 0) + 1

    open_audit_findings = db.scalar(
        select(func.count(GrcAuditFinding.id))
        .join(GrcAudit)
        .where(GrcAudit.organization_id == org, GrcAuditFinding.status == "Open")
    ) or 0

    high_risk_vendors = db.scalar(
        select(func.count(GrcVendor.id))
        .where(GrcVendor.organization_id == org, GrcVendor.data_access_level.in_(["High", "Critical"]))
    ) or 0

    _ensure_frameworks(db)
    frameworks = db.scalars(select(GrcFramework)).all()
    framework_compliance: list[dict] = []
    for fw in frameworks:
        total = db.scalar(select(func.count(GrcControl.id)).where(
            GrcControl.framework_id == fw.id, GrcControl.organization_id == 0
        )) or 1
        implemented = db.scalar(select(func.count(GrcControl.id)).where(
            GrcControl.framework_id == fw.id,
            GrcControl.organization_id == org,
            GrcControl.status == "Implemented",
        )) or 0
        framework_compliance.append({
            "framework": fw.name, "total": total, "implemented": implemented,
            "pct": round(implemented / total * 100, 1),
        })

    risk_heatmap = []
    for lik in range(1, 6):
        for imp in range(1, 6):
            count = db.scalar(select(func.count(GrcRisk.id)).where(
                GrcRisk.organization_id == org,
                GrcRisk.likelihood == lik,
                GrcRisk.impact == imp,
            )) or 0
            risk_heatmap.append({"likelihood": lik, "impact": imp, "count": count})

    return {
        "risk_counts": risk_counts,
        "policy_counts": policy_counts,
        "open_audit_findings": open_audit_findings,
        "high_risk_vendors": high_risk_vendors,
        "framework_compliance": framework_compliance,
        "risk_heatmap": risk_heatmap,
    }


# ── Evidence Management ────────────────────────────────────────────────────────

def _evidence_out(e: EvidenceFile) -> dict:
    return {
        "id": e.id,
        "control_ref": e.control_ref,
        "audit_id": e.audit_id,
        "name": e.name,
        "file_type": e.file_type,
        "url": e.url,
        "description": e.description,
        "uploaded_by": e.uploaded_by,
        "created_at": e.created_at,
    }


@router.get("/evidence")
def list_evidence(
    control_ref: str | None = None,
    audit_id: int | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    stmt = select(EvidenceFile).where(EvidenceFile.organization_id == user.organization_id)
    if control_ref:
        stmt = stmt.where(EvidenceFile.control_ref == control_ref)
    if audit_id:
        stmt = stmt.where(EvidenceFile.audit_id == audit_id)
    return [_evidence_out(e) for e in db.scalars(stmt.order_by(EvidenceFile.created_at.desc())).all()]


@router.post("/evidence", status_code=201)
def add_evidence(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    e = EvidenceFile(
        organization_id=user.organization_id,
        control_ref=payload.get("control_ref"),
        audit_id=payload.get("audit_id"),
        name=payload.get("name", "Evidence"),
        file_type=payload.get("file_type", "document"),
        url=payload.get("url"),
        description=payload.get("description"),
        uploaded_by=user.email,
    )
    db.add(e)
    db.commit()
    db.refresh(e)
    return _evidence_out(e)


@router.delete("/evidence/{ev_id}", status_code=204)
def delete_evidence(ev_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    e = db.get(EvidenceFile, ev_id)
    if not e or e.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(e)
    db.commit()
    return Response(status_code=204)


# ── PDF report export ─────────────────────────────────────────────────────────

@router.get("/audits/{audit_id}/export.pdf")
def export_audit_pdf(audit_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from fastapi.responses import Response as FR
    from app.pdf_service import generate_grc_audit_pdf
    audit = db.get(GrcAudit, audit_id)
    if not audit:
        raise HTTPException(404)
    findings = db.scalars(select(GrcAuditFinding).where(GrcAuditFinding.audit_id == audit_id)).all()
    framework = db.get(GrcFramework, audit.framework_id) if audit.framework_id else None
    # Pre-load control refs to avoid N+1 and fix GrcAuditFinding.control_id → control_ref lookup
    from app.models import GrcControl as _GrcControl
    ctrl_ref_map: dict[int, str] = {}
    for f in findings:
        if f.control_id and f.control_id not in ctrl_ref_map:
            ctrl = db.get(_GrcControl, f.control_id)
            ctrl_ref_map[f.control_id] = ctrl.control_ref if ctrl else str(f.control_id)
    audit_dict = {
        "name": audit.name,
        "audit_type": audit.audit_type,
        "status": audit.status,
        "lead_auditor": audit.lead_auditor or "",
        "scope": audit.scope or "",
        "conclusion": audit.conclusion or "",
    }
    finding_dicts = [
        {
            "control_ref": ctrl_ref_map.get(f.control_id, "") if f.control_id else "",
            "title": f.title,
            "severity": f.severity,
            "recommendation": f.recommendation or "",
            "status": f.status,
        }
        for f in findings
    ]
    pdf_bytes = generate_grc_audit_pdf(audit_dict, finding_dicts, org_name="SecTool")
    return FR(content=pdf_bytes, media_type="application/pdf",
              headers={"Content-Disposition": f"attachment; filename=audit_{audit_id}.pdf"})


@router.get("/frameworks/{framework_id}/export.pdf")
def export_framework_pdf(framework_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    from fastapi.responses import Response as FR
    from app.pdf_service import generate_compliance_pdf
    framework = db.get(GrcFramework, framework_id)
    if not framework:
        raise HTTPException(404)
    controls = db.scalars(select(GrcControl).where(GrcControl.framework_id == framework_id)).all()
    stats = _calc_framework_stats(controls)
    fw_dict = {"name": framework.name, "version": framework.version}
    ctrl_dicts = [
        {
            "control_ref": c.control_ref,
            "domain": c.domain,
            "title": c.title,
            "status": c.status,
            "last_tested": c.last_tested.date() if c.last_tested else None,
            "test_result": c.test_result or "",
        }
        for c in controls
    ]
    pdf_bytes = generate_compliance_pdf(fw_dict, ctrl_dicts, stats, org_name="SecTool")
    return FR(content=pdf_bytes, media_type="application/pdf",
              headers={"Content-Disposition": f"attachment; filename=compliance_{framework_id}.pdf"})


def _calc_framework_stats(controls) -> dict:
    impl = part = not_impl = 0
    for c in controls:
        if c.status == "Implemented":
            impl += 1
        elif c.status == "Partial":
            part += 1
        else:
            not_impl += 1
    total = impl + part + not_impl
    return {
        "implemented": impl,
        "partial": part,
        "not_implemented": not_impl,
        "compliance_percent": round((impl + part * 0.5) / total * 100, 1) if total else 0,
    }


from fastapi.responses import Response  # noqa: E402 — needed for 204 responses in evidence


# ── FAIR Financial Exposure ───────────────────────────────────────────────────

@router.get("/risks/financial-exposure")
def financial_exposure(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    org = user.organization_id
    risks = db.scalars(select(GrcRisk).where(GrcRisk.organization_id == org)).all()
    total_ale = sum((r.ale or 0) for r in risks)
    total_min = sum((r.loss_magnitude_min or 0) for r in risks)
    total_max = sum((r.loss_magnitude_max or 0) for r in risks)
    top_risks = sorted(
        [r for r in risks if r.ale is not None],
        key=lambda r: r.ale or 0, reverse=True
    )[:10]
    return {
        "total_ale": total_ale,
        "exposure_range": {"min": total_min, "max": total_max},
        "top_risks": [
            {
                "id": r.id, "title": r.title, "ale": r.ale, "sle": r.sle, "aro": r.aro,
                "loss_magnitude_min": r.loss_magnitude_min, "loss_magnitude_max": r.loss_magnitude_max,
                "risk_level": r.risk_level,
            }
            for r in top_risks
        ],
    }


# ── Training Campaigns ────────────────────────────────────────────────────────

def _campaign_out(c: TrainingCampaign, db: Session) -> dict:
    total = db.scalar(
        select(func.count(TrainingRecord.id)).where(TrainingRecord.campaign_id == c.id)
    ) or 0
    completed = db.scalar(
        select(func.count(TrainingRecord.id)).where(
            TrainingRecord.campaign_id == c.id, TrainingRecord.status == "completed"
        )
    ) or 0
    return {
        "id": c.id, "title": c.title, "description": c.description,
        "campaign_type": c.campaign_type, "target_group": c.target_group,
        "due_date": c.due_date, "status": c.status,
        "completion_target_pct": c.completion_target_pct,
        "enrolled": total, "completed": completed,
        "completion_pct": round(completed / total * 100, 1) if total else 0,
        "created_by": c.created_by, "created_at": c.created_at,
    }


@router.get("/training/campaigns")
def list_training_campaigns(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    campaigns = db.scalars(
        select(TrainingCampaign)
        .where(TrainingCampaign.organization_id == user.organization_id)
        .order_by(TrainingCampaign.created_at.desc())
    ).all()
    return [_campaign_out(c, db) for c in campaigns]


@router.post("/training/campaigns", status_code=201)
def create_training_campaign(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    raw_due = payload.get("due_date")
    due_date = datetime.fromisoformat(raw_due) if isinstance(raw_due, str) else raw_due
    c = TrainingCampaign(
        organization_id=user.organization_id,
        title=payload.get("title", "New Campaign"),
        description=payload.get("description"),
        campaign_type=payload.get("campaign_type", "awareness"),
        target_group=payload.get("target_group"),
        due_date=due_date,
        status=payload.get("status", "planned"),
        completion_target_pct=payload.get("completion_target_pct", 100.0),
        created_by=user.email,
    )
    db.add(c)
    db.commit()
    db.refresh(c)
    return _campaign_out(c, db)


@router.patch("/training/campaigns/{campaign_id}")
def update_training_campaign(campaign_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    c = db.get(TrainingCampaign, campaign_id)
    if not c or c.organization_id != user.organization_id:
        raise HTTPException(404)
    for k in {"title", "description", "campaign_type", "target_group", "status", "completion_target_pct"}:
        if k in payload:
            setattr(c, k, payload[k])
    if "due_date" in payload:
        raw = payload["due_date"]
        c.due_date = datetime.fromisoformat(raw) if isinstance(raw, str) else raw
    db.commit()
    db.refresh(c)
    return _campaign_out(c, db)


@router.delete("/training/campaigns/{campaign_id}", status_code=204)
def delete_training_campaign(campaign_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    c = db.get(TrainingCampaign, campaign_id)
    if not c or c.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(c)
    db.commit()


# ── Training Records ──────────────────────────────────────────────────────────

@router.get("/training/campaigns/{campaign_id}/records")
def list_training_records(campaign_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    records = db.scalars(
        select(TrainingRecord)
        .where(TrainingRecord.campaign_id == campaign_id, TrainingRecord.organization_id == user.organization_id)
        .order_by(TrainingRecord.user_email)
    ).all()
    return [
        {
            "id": r.id, "campaign_id": r.campaign_id, "user_email": r.user_email,
            "status": r.status, "score": r.score, "completed_at": r.completed_at,
            "time_spent_minutes": r.time_spent_minutes, "created_at": r.created_at,
        }
        for r in records
    ]


@router.post("/training/campaigns/{campaign_id}/records", status_code=201)
def upsert_training_record(campaign_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    email = payload.get("user_email", user.email)
    existing = db.scalar(
        select(TrainingRecord).where(TrainingRecord.campaign_id == campaign_id, TrainingRecord.user_email == email)
    )
    if existing:
        for k in {"status", "score", "time_spent_minutes"}:
            if k in payload:
                setattr(existing, k, payload[k])
        if payload.get("status") == "completed" and not existing.completed_at:
            existing.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(existing)
        r = existing
    else:
        r = TrainingRecord(
            organization_id=user.organization_id,
            campaign_id=campaign_id,
            user_email=email,
            status=payload.get("status", "pending"),
            score=payload.get("score"),
            time_spent_minutes=payload.get("time_spent_minutes"),
        )
        if payload.get("status") == "completed":
            r.completed_at = datetime.now(timezone.utc)
        db.add(r)
        db.commit()
        db.refresh(r)
    return {"id": r.id, "campaign_id": r.campaign_id, "user_email": r.user_email,
            "status": r.status, "score": r.score, "completed_at": r.completed_at}


# ── Phishing Simulations ──────────────────────────────────────────────────────

def _phish_out(s: PhishingSimulation) -> dict:
    click_rate = round(s.clicked_count / s.sent_count * 100, 1) if s.sent_count else 0
    report_rate = round(s.reported_count / s.sent_count * 100, 1) if s.sent_count else 0
    return {
        "id": s.id, "campaign_id": s.campaign_id, "title": s.title,
        "template_type": s.template_type, "target_count": s.target_count,
        "sent_count": s.sent_count, "opened_count": s.opened_count,
        "clicked_count": s.clicked_count, "reported_count": s.reported_count,
        "credentials_entered_count": s.credentials_entered_count,
        "click_rate_pct": click_rate, "report_rate_pct": report_rate,
        "status": s.status, "launched_at": s.launched_at,
        "created_by": s.created_by, "created_at": s.created_at,
    }


@router.get("/training/phishing")
def list_phishing_simulations(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    sims = db.scalars(
        select(PhishingSimulation)
        .where(PhishingSimulation.organization_id == user.organization_id)
        .order_by(PhishingSimulation.created_at.desc())
    ).all()
    return [_phish_out(s) for s in sims]


@router.post("/training/phishing", status_code=201)
def create_phishing_simulation(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    s = PhishingSimulation(
        organization_id=user.organization_id,
        campaign_id=payload.get("campaign_id"),
        title=payload.get("title", "Phishing Simulation"),
        template_type=payload.get("template_type", "link"),
        target_count=payload.get("target_count", 0),
        status="planned",
        created_by=user.email,
    )
    db.add(s)
    db.commit()
    db.refresh(s)
    return _phish_out(s)


@router.patch("/training/phishing/{sim_id}")
def update_phishing_simulation(sim_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    s = db.get(PhishingSimulation, sim_id)
    if not s or s.organization_id != user.organization_id:
        raise HTTPException(404)
    for k in {"title", "status", "target_count", "sent_count", "opened_count",
              "clicked_count", "reported_count", "credentials_entered_count"}:
        if k in payload:
            setattr(s, k, payload[k])
    if payload.get("status") == "running" and not s.launched_at:
        s.launched_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(s)
    return _phish_out(s)


@router.delete("/training/phishing/{sim_id}", status_code=204)
def delete_phishing_simulation(sim_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    s = db.get(PhishingSimulation, sim_id)
    if not s or s.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(s)
    db.commit()


# ── Regulatory Change Management ─────────────────────────────────────────────

def _reg_out(r: RegulatoryChange) -> dict:
    return {
        "id": r.id, "title": r.title, "regulation": r.regulation,
        "change_type": r.change_type, "description": r.description,
        "effective_date": r.effective_date, "impact_assessment": r.impact_assessment,
        "affected_controls": r.affected_controls_json, "status": r.status,
        "assigned_to": r.assigned_to, "source_url": r.source_url,
        "created_at": r.created_at, "updated_at": r.updated_at,
    }


@router.get("/regulatory")
def list_regulatory_changes(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    changes = db.scalars(
        select(RegulatoryChange)
        .where(RegulatoryChange.organization_id == user.organization_id)
        .order_by(RegulatoryChange.created_at.desc())
    ).all()
    return [_reg_out(r) for r in changes]


@router.post("/regulatory", status_code=201)
def create_regulatory_change(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    raw_eff = payload.get("effective_date")
    eff_date = datetime.fromisoformat(raw_eff) if isinstance(raw_eff, str) else raw_eff
    r = RegulatoryChange(
        organization_id=user.organization_id,
        title=payload.get("title", "Regulatory Change"),
        regulation=payload.get("regulation", "other"),
        change_type=payload.get("change_type", "amendment"),
        description=payload.get("description"),
        effective_date=eff_date,
        impact_assessment=payload.get("impact_assessment"),
        affected_controls_json=payload.get("affected_controls", "[]"),
        status=payload.get("status", "identified"),
        assigned_to=payload.get("assigned_to"),
        source_url=payload.get("source_url"),
    )
    db.add(r)
    db.commit()
    db.refresh(r)
    return _reg_out(r)


@router.patch("/regulatory/{change_id}")
def update_regulatory_change(change_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    r = db.get(RegulatoryChange, change_id)
    if not r or r.organization_id != user.organization_id:
        raise HTTPException(404)
    for k in {"title", "regulation", "change_type", "description", "impact_assessment",
              "status", "assigned_to", "source_url"}:
        if k in payload:
            setattr(r, k, payload[k])
    if "effective_date" in payload:
        raw = payload["effective_date"]
        r.effective_date = datetime.fromisoformat(raw) if isinstance(raw, str) else raw
    if "affected_controls" in payload:
        r.affected_controls_json = payload["affected_controls"]
    db.commit()
    db.refresh(r)
    return _reg_out(r)


@router.delete("/regulatory/{change_id}", status_code=204)
def delete_regulatory_change(change_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    r = db.get(RegulatoryChange, change_id)
    if not r or r.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(r)
    db.commit()


# ── Vendor Contract Lifecycle ─────────────────────────────────────────────────

def _contract_out(c: VendorContract) -> dict:
    now = datetime.now(timezone.utc)
    days_to_expiry = (c.end_date - now).days if c.end_date else None
    expiry_warning = days_to_expiry is not None and days_to_expiry <= c.renewal_notice_days
    return {
        "id": c.id, "vendor_id": c.vendor_id, "contract_name": c.contract_name,
        "contract_type": c.contract_type, "contract_value": c.contract_value,
        "currency": c.currency, "start_date": c.start_date, "end_date": c.end_date,
        "auto_renewal": c.auto_renewal, "renewal_notice_days": c.renewal_notice_days,
        "status": c.status, "owner": c.owner, "document_url": c.document_url,
        "notes": c.notes, "days_to_expiry": days_to_expiry, "expiry_warning": expiry_warning,
        "created_at": c.created_at, "updated_at": c.updated_at,
    }


@router.get("/contracts")
def list_contracts(
    vendor_id: int | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    stmt = select(VendorContract).where(VendorContract.organization_id == user.organization_id)
    if vendor_id:
        stmt = stmt.where(VendorContract.vendor_id == vendor_id)
    contracts = db.scalars(stmt.order_by(func.coalesce(VendorContract.end_date, "9999-12-31").asc())).all()
    return [_contract_out(c) for c in contracts]


@router.post("/contracts", status_code=201)
def create_contract(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    def _parse_dt(v):
        return datetime.fromisoformat(v) if isinstance(v, str) else v
    c = VendorContract(
        organization_id=user.organization_id,
        vendor_id=payload["vendor_id"],
        contract_name=payload.get("contract_name", "Contract"),
        contract_type=payload.get("contract_type", "msa"),
        contract_value=payload.get("contract_value"),
        currency=payload.get("currency", "USD"),
        start_date=_parse_dt(payload.get("start_date")),
        end_date=_parse_dt(payload.get("end_date")),
        auto_renewal=payload.get("auto_renewal", False),
        renewal_notice_days=payload.get("renewal_notice_days", 30),
        status=payload.get("status", "active"),
        owner=payload.get("owner"),
        document_url=payload.get("document_url"),
        notes=payload.get("notes"),
    )
    db.add(c)
    db.commit()
    db.refresh(c)
    return _contract_out(c)


@router.patch("/contracts/{contract_id}")
def update_contract(contract_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    c = db.get(VendorContract, contract_id)
    if not c or c.organization_id != user.organization_id:
        raise HTTPException(404)
    for k in {"contract_name", "contract_type", "contract_value", "currency",
              "auto_renewal", "renewal_notice_days", "status", "owner", "document_url", "notes"}:
        if k in payload:
            setattr(c, k, payload[k])
    for dt_field in ("start_date", "end_date"):
        if dt_field in payload:
            raw = payload[dt_field]
            setattr(c, dt_field, datetime.fromisoformat(raw) if isinstance(raw, str) else raw)
    db.commit()
    db.refresh(c)
    return _contract_out(c)


@router.delete("/contracts/{contract_id}", status_code=204)
def delete_contract(contract_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    c = db.get(VendorContract, contract_id)
    if not c or c.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(c)
    db.commit()


# ── Key Risk Indicators (KRI) ─────────────────────────────────────────────────

def _kri_status(kri: KeyRiskIndicator) -> str:
    if kri.current_value is None:
        return kri.status
    v = kri.current_value
    if kri.threshold_red is not None and v >= kri.threshold_red:
        return "red"
    if kri.threshold_amber is not None and v >= kri.threshold_amber:
        return "amber"
    return "green"


def _kri_out(k: KeyRiskIndicator) -> dict:
    return {
        "id": k.id, "name": k.name, "description": k.description,
        "category": k.category, "metric_source": k.metric_source,
        "current_value": k.current_value, "threshold_green": k.threshold_green,
        "threshold_amber": k.threshold_amber, "threshold_red": k.threshold_red,
        "status": _kri_status(k), "trend": k.trend,
        "last_measured_at": k.last_measured_at, "owner": k.owner,
        "review_frequency": k.review_frequency,
        "created_at": k.created_at, "updated_at": k.updated_at,
    }


@router.get("/kri")
def list_kris(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    kris = db.scalars(
        select(KeyRiskIndicator)
        .where(KeyRiskIndicator.organization_id == user.organization_id)
        .order_by(KeyRiskIndicator.name)
    ).all()
    return [_kri_out(k) for k in kris]


@router.post("/kri", status_code=201)
def create_kri(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    k = KeyRiskIndicator(
        organization_id=user.organization_id,
        name=payload.get("name", "New KRI"),
        description=payload.get("description"),
        category=payload.get("category", "operational"),
        metric_source=payload.get("metric_source"),
        current_value=payload.get("current_value"),
        threshold_green=payload.get("threshold_green"),
        threshold_amber=payload.get("threshold_amber"),
        threshold_red=payload.get("threshold_red"),
        trend=payload.get("trend", "stable"),
        owner=payload.get("owner"),
        review_frequency=payload.get("review_frequency", "monthly"),
    )
    k.status = _kri_status(k)
    if k.current_value is not None:
        k.last_measured_at = datetime.now(timezone.utc)
    db.add(k)
    db.commit()
    db.refresh(k)
    return _kri_out(k)


@router.patch("/kri/{kri_id}")
def update_kri(kri_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    k = db.get(KeyRiskIndicator, kri_id)
    if not k or k.organization_id != user.organization_id:
        raise HTTPException(404)
    for key in {"name", "description", "category", "metric_source",
                "threshold_green", "threshold_amber", "threshold_red", "trend", "owner", "review_frequency"}:
        if key in payload:
            setattr(k, key, payload[key])
    if "current_value" in payload:
        k.current_value = payload["current_value"]
        k.last_measured_at = datetime.now(timezone.utc)
    k.status = _kri_status(k)
    db.commit()
    db.refresh(k)
    return _kri_out(k)


@router.delete("/kri/{kri_id}", status_code=204)
def delete_kri(kri_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    k = db.get(KeyRiskIndicator, kri_id)
    if not k or k.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(k)
    db.commit()


# ── Executive / Board Report ──────────────────────────────────────────────────

@router.get("/executive-report")
def executive_report(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    org = user.organization_id
    now = datetime.now(timezone.utc)

    # Risk posture
    risk_counts = {
        row[0]: row[1]
        for row in db.execute(
            select(GrcRisk.risk_level, func.count(GrcRisk.id))
            .where(GrcRisk.organization_id == org)
            .group_by(GrcRisk.risk_level)
        )
    }
    total_ale = db.scalar(
        select(func.sum(GrcRisk.ale)).where(GrcRisk.organization_id == org)
    ) or 0

    # Compliance
    frameworks = db.scalars(select(GrcFramework)).all()
    compliance_summary = []
    for fw in frameworks:
        total = db.scalar(select(func.count(GrcControl.id)).where(
            GrcControl.framework_id == fw.id, GrcControl.organization_id == 0
        )) or 1
        impl = db.scalar(select(func.count(GrcControl.id)).where(
            GrcControl.framework_id == fw.id, GrcControl.organization_id == org,
            GrcControl.status == "Implemented",
        )) or 0
        compliance_summary.append({"framework": fw.name, "pct": round(impl / total * 100, 1)})

    # Open incidents
    open_incidents = db.scalar(
        select(func.count(Incident.id)).where(
            Incident.organization_id == org, Incident.status.notin_(["Resolved", "Closed"])
        )
    ) or 0

    # Policy compliance
    total_policies = db.scalar(select(func.count(GrcPolicy.id)).where(GrcPolicy.organization_id == org)) or 0
    approved_policies = db.scalar(
        select(func.count(GrcPolicy.id)).where(GrcPolicy.organization_id == org, GrcPolicy.status == "Approved")
    ) or 0

    # Vendor risk
    high_risk_vendors = db.scalar(
        select(func.count(GrcVendor.id)).where(GrcVendor.organization_id == org, GrcVendor.risk_tier.in_(["High", "Critical"]))
    ) or 0

    # KRI status
    kri_red = db.scalar(
        select(func.count(KeyRiskIndicator.id)).where(
            KeyRiskIndicator.organization_id == org, KeyRiskIndicator.status == "red"
        )
    ) or 0
    kri_amber = db.scalar(
        select(func.count(KeyRiskIndicator.id)).where(
            KeyRiskIndicator.organization_id == org, KeyRiskIndicator.status == "amber"
        )
    ) or 0

    # Overdue audits
    overdue_audits = db.scalar(
        select(func.count(GrcAudit.id)).where(
            GrcAudit.organization_id == org,
            GrcAudit.status.notin_(["Closed"]),
            GrcAudit.planned_end < now,
        )
    ) or 0

    return {
        "generated_at": now,
        "risk_posture": {"counts": risk_counts, "total_ale_usd": total_ale},
        "compliance": compliance_summary,
        "incidents": {"open": open_incidents},
        "policies": {"total": total_policies, "approved": approved_policies, "pct": round(approved_policies / max(total_policies, 1) * 100, 1)},
        "vendors": {"high_risk": high_risk_vendors},
        "kri": {"red": kri_red, "amber": kri_amber},
        "audits": {"overdue": overdue_audits},
    }
