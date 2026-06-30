"""Privacy & Data Protection router — GDPR/CCPA/HIPAA compliance."""

from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import DataAsset, DataSubjectRequest, PIAAssessment, User
from app.security import current_user, require_role

router = APIRouter(prefix="/api/privacy", tags=["Privacy"])
_analyst = require_role("Admin", "Analyst")


def _asset_out(a: DataAsset) -> dict:
    return {
        "id": a.id,
        "name": a.name,
        "description": a.description,
        "asset_type": a.asset_type,
        "data_classification": a.data_classification,
        "sensitivity_level": a.sensitivity_level,
        "owner": a.owner,
        "data_steward": a.data_steward,
        "location": a.location,
        "retention_days": a.retention_days,
        "encryption_at_rest": a.encryption_at_rest,
        "encryption_in_transit": a.encryption_in_transit,
        "personal_data": a.personal_data,
        "special_category_data": a.special_category_data,
        "legal_basis": a.legal_basis,
        "processing_purposes": a.processing_purposes,
        "created_at": a.created_at,
        "updated_at": a.updated_at,
    }


def _pia_out(p: PIAAssessment) -> dict:
    return {
        "id": p.id,
        "title": p.title,
        "data_asset_id": p.data_asset_id,
        "description": p.description,
        "processing_activity": p.processing_activity,
        "is_high_risk": p.is_high_risk,
        "necessity_check": p.necessity_check,
        "risk_identified": p.risk_identified,
        "risk_mitigation": p.risk_mitigation,
        "dpo_consulted": p.dpo_consulted,
        "status": p.status,
        "reviewer": p.reviewer,
        "reviewed_at": p.reviewed_at,
        "created_by": p.created_by,
        "created_at": p.created_at,
        "updated_at": p.updated_at,
    }


def _dsr_out(d: DataSubjectRequest) -> dict:
    return {
        "id": d.id,
        "request_type": d.request_type,
        "data_subject_name": d.data_subject_name,
        "data_subject_email": d.data_subject_email,
        "description": d.description,
        "status": d.status,
        "assigned_to": d.assigned_to,
        "due_date": d.due_date,
        "completed_at": d.completed_at,
        "response_notes": d.response_notes,
        "created_at": d.created_at,
    }


# ── Data Asset CRUD ───────────────────────────────────────────────────────────

@router.get("/assets")
def list_data_assets(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    assets = db.scalars(
        select(DataAsset)
        .where(DataAsset.organization_id == user.organization_id)
        .order_by(DataAsset.name)
    ).all()
    return [_asset_out(a) for a in assets]


@router.post("/assets", status_code=201)
def create_data_asset(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    a = DataAsset(
        organization_id=user.organization_id,
        name=payload.get("name", "Unnamed Asset"),
        description=payload.get("description"),
        asset_type=payload.get("asset_type", "database"),
        data_classification=payload.get("data_classification", "internal"),
        sensitivity_level=payload.get("sensitivity_level", "medium"),
        owner=payload.get("owner"),
        data_steward=payload.get("data_steward"),
        location=payload.get("location"),
        retention_days=payload.get("retention_days"),
        encryption_at_rest=payload.get("encryption_at_rest", False),
        encryption_in_transit=payload.get("encryption_in_transit", False),
        personal_data=payload.get("personal_data", False),
        special_category_data=payload.get("special_category_data", False),
        legal_basis=payload.get("legal_basis"),
        processing_purposes=payload.get("processing_purposes"),
    )
    db.add(a)
    db.commit()
    db.refresh(a)
    return _asset_out(a)


@router.get("/assets/{asset_id}")
def get_data_asset(asset_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    a = db.get(DataAsset, asset_id)
    if not a or a.organization_id != user.organization_id:
        raise HTTPException(404, "Data asset not found")
    return _asset_out(a)


@router.patch("/assets/{asset_id}")
def update_data_asset(asset_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    a = db.get(DataAsset, asset_id)
    if not a or a.organization_id != user.organization_id:
        raise HTTPException(404, "Data asset not found")
    allowed = {
        "name", "description", "asset_type", "data_classification", "sensitivity_level",
        "owner", "data_steward", "location", "retention_days", "encryption_at_rest",
        "encryption_in_transit", "personal_data", "special_category_data", "legal_basis", "processing_purposes",
    }
    for k, v in payload.items():
        if k in allowed:
            setattr(a, k, v)
    db.commit()
    db.refresh(a)
    return _asset_out(a)


@router.delete("/assets/{asset_id}", status_code=204)
def delete_data_asset(asset_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    a = db.get(DataAsset, asset_id)
    if not a or a.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(a)
    db.commit()


# ── PIA / DPIA CRUD ───────────────────────────────────────────────────────────

@router.get("/pia")
def list_pias(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    pias = db.scalars(
        select(PIAAssessment)
        .where(PIAAssessment.organization_id == user.organization_id)
        .order_by(PIAAssessment.created_at.desc())
    ).all()
    return [_pia_out(p) for p in pias]


@router.post("/pia", status_code=201)
def create_pia(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    p = PIAAssessment(
        organization_id=user.organization_id,
        title=payload.get("title", "Untitled PIA"),
        data_asset_id=payload.get("data_asset_id"),
        description=payload.get("description"),
        processing_activity=payload.get("processing_activity"),
        is_high_risk=payload.get("is_high_risk", False),
        necessity_check=payload.get("necessity_check"),
        risk_identified=payload.get("risk_identified"),
        risk_mitigation=payload.get("risk_mitigation"),
        dpo_consulted=payload.get("dpo_consulted", False),
        status=payload.get("status", "draft"),
        created_by=user.email,
    )
    db.add(p)
    db.commit()
    db.refresh(p)
    return _pia_out(p)


@router.patch("/pia/{pia_id}")
def update_pia(pia_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    p = db.get(PIAAssessment, pia_id)
    if not p or p.organization_id != user.organization_id:
        raise HTTPException(404)
    allowed = {
        "title", "data_asset_id", "description", "processing_activity", "is_high_risk",
        "necessity_check", "risk_identified", "risk_mitigation", "dpo_consulted", "status",
        "reviewer", "reviewed_at",
    }
    for k, v in payload.items():
        if k in allowed:
            if k == "reviewed_at" and isinstance(v, str):
                v = datetime.fromisoformat(v)
            setattr(p, k, v)
    if payload.get("status") in ("approved", "rejected") and not p.reviewer:
        p.reviewer = user.email
        p.reviewed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(p)
    return _pia_out(p)


@router.delete("/pia/{pia_id}", status_code=204)
def delete_pia(pia_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    p = db.get(PIAAssessment, pia_id)
    if not p or p.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(p)
    db.commit()


# ── Data Subject Requests (DSR) ───────────────────────────────────────────────

@router.get("/dsr")
def list_dsrs(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    dsrs = db.scalars(
        select(DataSubjectRequest)
        .where(DataSubjectRequest.organization_id == user.organization_id)
        .order_by(DataSubjectRequest.created_at.desc())
    ).all()
    return [_dsr_out(d) for d in dsrs]


@router.post("/dsr", status_code=201)
def create_dsr(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    # GDPR mandates 30-day response SLA
    due = datetime.now(timezone.utc) + timedelta(days=30)
    d = DataSubjectRequest(
        organization_id=user.organization_id,
        request_type=payload.get("request_type", "access"),
        data_subject_name=payload.get("data_subject_name", "Unknown"),
        data_subject_email=payload.get("data_subject_email"),
        description=payload.get("description"),
        status="received",
        assigned_to=payload.get("assigned_to"),
        due_date=due,
    )
    db.add(d)
    db.commit()
    db.refresh(d)
    return _dsr_out(d)


@router.patch("/dsr/{dsr_id}")
def update_dsr(dsr_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    d = db.get(DataSubjectRequest, dsr_id)
    if not d or d.organization_id != user.organization_id:
        raise HTTPException(404)
    allowed = {"status", "assigned_to", "response_notes", "completed_at"}
    for k, v in payload.items():
        if k in allowed:
            setattr(d, k, v)
    if payload.get("status") == "completed" and not d.completed_at:
        d.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(d)
    return _dsr_out(d)


@router.delete("/dsr/{dsr_id}", status_code=204)
def delete_dsr(dsr_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("Admin"))):
    d = db.get(DataSubjectRequest, dsr_id)
    if not d or d.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(d)
    db.commit()


# ── Privacy Overview ──────────────────────────────────────────────────────────

@router.get("/overview")
def privacy_overview(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    org = user.organization_id

    asset_count = db.scalar(select(func.count(DataAsset.id)).where(DataAsset.organization_id == org)) or 0
    personal_data_count = db.scalar(
        select(func.count(DataAsset.id)).where(DataAsset.organization_id == org, DataAsset.personal_data.is_(True))
    ) or 0
    special_cat_count = db.scalar(
        select(func.count(DataAsset.id)).where(DataAsset.organization_id == org, DataAsset.special_category_data.is_(True))
    ) or 0

    pia_by_status = {
        row[0]: row[1]
        for row in db.execute(
            select(PIAAssessment.status, func.count(PIAAssessment.id))
            .where(PIAAssessment.organization_id == org)
            .group_by(PIAAssessment.status)
        )
    }

    dsr_by_status = {
        row[0]: row[1]
        for row in db.execute(
            select(DataSubjectRequest.status, func.count(DataSubjectRequest.id))
            .where(DataSubjectRequest.organization_id == org)
            .group_by(DataSubjectRequest.status)
        )
    }

    overdue_dsrs = db.scalar(
        select(func.count(DataSubjectRequest.id)).where(
            DataSubjectRequest.organization_id == org,
            DataSubjectRequest.status.notin_(["completed", "rejected"]),
            DataSubjectRequest.due_date < datetime.now(timezone.utc),
        )
    ) or 0

    return {
        "data_assets": {"total": asset_count, "with_personal_data": personal_data_count, "special_category": special_cat_count},
        "pia_assessments": pia_by_status,
        "data_subject_requests": {"by_status": dsr_by_status, "overdue": overdue_dsrs},
    }
