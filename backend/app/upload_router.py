"""File upload router — evidence attachments, policy documents."""
import logging
import os
import re
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import FileResponse

from app.database import get_db
from app.models import EvidenceFile, User
from app.security import current_user, require_role
from sqlalchemy.orm import Session

router = APIRouter(prefix="/api/upload", tags=["Upload"])
logger = logging.getLogger(__name__)

# Store uploads relative to backend root
_UPLOAD_DIR = Path(__file__).resolve().parents[1] / "uploads"
_EVIDENCE_DIR = _UPLOAD_DIR / "evidence"
_MAX_SIZE = 50 * 1024 * 1024  # 50 MB

_ALLOWED_TYPES = {
    "application/pdf", "image/png", "image/jpeg", "image/gif",
    "text/plain", "text/csv",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/zip",
}

_analyst = require_role("Admin", "Analyst")


def _safe_name(filename: str) -> str:
    stem, _, ext = filename.rpartition(".")
    stem = re.sub(r"[^a-zA-Z0-9_\-]", "_", stem)[:80]
    ext = re.sub(r"[^a-zA-Z0-9]", "", ext)[:10]
    uid = uuid.uuid4().hex[:8]
    return f"{stem}_{uid}.{ext}" if ext else f"{stem}_{uid}"


@router.post("/evidence")
async def upload_evidence(
    file: UploadFile = File(...),
    control_ref: str | None = None,
    audit_id: int | None = None,
    description: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(_analyst),
):
    if file.content_type not in _ALLOWED_TYPES:
        raise HTTPException(415, f"File type {file.content_type} not allowed")

    contents = await file.read()
    if len(contents) > _MAX_SIZE:
        raise HTTPException(413, "File exceeds 50 MB limit")

    _EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    safe = _safe_name(file.filename or "upload")
    dest = _EVIDENCE_DIR / safe

    dest.write_bytes(contents)

    # Determine a friendly file_type label
    ct = file.content_type or ""
    if "pdf" in ct:
        ftype = "pdf"
    elif "image" in ct:
        ftype = "image"
    elif "sheet" in ct or "csv" in ct:
        ftype = "spreadsheet"
    elif "word" in ct:
        ftype = "document"
    else:
        ftype = "document"

    ev = EvidenceFile(
        organization_id=user.organization_id,
        control_ref=control_ref,
        audit_id=audit_id,
        name=file.filename or safe,
        file_type=ftype,
        url=f"/api/upload/files/evidence/{safe}",
        description=description,
        uploaded_by=user.email,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)

    return {
        "id": ev.id,
        "name": ev.name,
        "url": ev.url,
        "file_type": ev.file_type,
        "uploaded_by": ev.uploaded_by,
        "created_at": ev.created_at.isoformat(),
    }


@router.get("/files/evidence/{filename}")
def serve_evidence(filename: str, user: User = Depends(current_user)):
    # Prevent path traversal
    safe = Path(filename).name
    path = _EVIDENCE_DIR / safe
    if not path.exists() or not path.is_file():
        raise HTTPException(404, "File not found")
    return FileResponse(str(path))


@router.delete("/evidence/{evidence_id}", status_code=204)
def delete_evidence(evidence_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    ev = db.get(EvidenceFile, evidence_id)
    if not ev or ev.organization_id != user.organization_id:
        raise HTTPException(404)
    # Remove physical file
    if ev.url:
        fname = ev.url.rsplit("/", 1)[-1]
        fpath = _EVIDENCE_DIR / fname
        try:
            fpath.unlink(missing_ok=True)
        except Exception:
            pass
    db.delete(ev)
    db.commit()
