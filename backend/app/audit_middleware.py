"""Audit logging middleware — records all mutating API requests for compliance."""
import logging

from starlette.middleware.base import BaseHTTPMiddleware
from fastapi import Request

logger = logging.getLogger(__name__)

_MUTABLE = {"POST", "PUT", "PATCH", "DELETE"}
_SKIP = ("/health", "/api/agent/check-in", "/api/obs/logs/ingest", "/ws")


class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        if request.method not in _MUTABLE:
            return response
        path = request.url.path
        if any(path.startswith(s) for s in _SKIP):
            return response
        try:
            user_email = org_id = None
            auth = request.headers.get("authorization", "")
            if auth.startswith("Bearer "):
                token = auth[7:].strip()
                try:
                    from app.security import decode_access_token
                    data = decode_access_token(token)
                    user_email = data.get("email")
                    org_id = data.get("organization_id")
                except Exception:
                    pass
            from app.models import AuditLog
            from app.database import SessionLocal
            db = SessionLocal()
            try:
                db.add(AuditLog(
                    organization_id=int(org_id) if org_id else None,
                    user_email=user_email,
                    method=request.method,
                    path=path[:500],
                    status_code=response.status_code,
                    ip_address=(request.client.host if request.client else None),
                ))
                db.commit()
            finally:
                db.close()
        except Exception as exc:
            logger.debug("Audit log write failed: %s", exc)
        return response
