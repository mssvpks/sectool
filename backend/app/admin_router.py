"""Administration routes — mounted under /api/admin. Restricted to Admin role."""
import hashlib
import logging
import secrets

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app import ldap_service
from app.cis_email import send_test_email
from app.crypto_utils import decrypt, encrypt
from app.database import get_current_db_config, get_db, reset_db_config, save_db_config, test_db_connection
from app.models import ApiKey, AuditLog, LdapConfig, OidcConfig, Organization, SmtpConfig, User, WebhookConfig
from app.security import current_user, hash_password, require_role, verify_password

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/admin", tags=["Administration"])

_admin = require_role("Admin")
_superadmin = require_role("Superadmin")


# ── Database configuration ────────────────────────────────────────────────────

@router.get("/database")
def get_database(_u: User = Depends(_admin)):
    cfg = get_current_db_config()
    cfg.pop("password", None)
    return cfg


@router.put("/database")
def save_database(payload: dict, _u: User = Depends(_admin)):
    required = {"host", "port", "name", "user"}
    missing = required - payload.keys()
    if missing:
        raise HTTPException(400, f"Missing fields: {', '.join(missing)}")
    save_db_config({
        "host": payload["host"],
        "port": int(payload["port"]),
        "name": payload["name"],
        "user": payload["user"],
        "password": payload.get("password", ""),
        "ssl_mode": payload.get("ssl_mode", ""),
    })
    return {"status": "saved", "restart_required": True}


@router.post("/database/test")
def test_database(payload: dict, _u: User = Depends(_admin)):
    ok, message = test_db_connection(payload)
    return {"ok": ok, "message": message}


@router.delete("/database/override", status_code=204)
def reset_database(_u: User = Depends(_admin)):
    reset_db_config()
    return Response(status_code=204)


# ── SMTP configuration ────────────────────────────────────────────────────────

@router.get("/smtp")
def get_smtp(db: Session = Depends(get_db), _u: User = Depends(_admin)):
    cfg = db.query(SmtpConfig).order_by(SmtpConfig.id.desc()).first()
    if not cfg:
        return None
    return {
        "id": cfg.id,
        "smtp_host": cfg.smtp_host,
        "smtp_port": cfg.smtp_port,
        "smtp_username": cfg.smtp_username,
        "from_address": cfg.from_address,
        "use_tls": cfg.use_tls,
        "updated_at": cfg.updated_at,
    }


@router.put("/smtp")
def save_smtp(payload: dict, db: Session = Depends(get_db), _u: User = Depends(_admin)):
    cfg = db.query(SmtpConfig).order_by(SmtpConfig.id.desc()).first()
    pw = payload.get("smtp_password", "")
    if not cfg:
        if not pw:
            raise HTTPException(400, "smtp_password required for new SMTP config")
        cfg = SmtpConfig(
            smtp_host=payload["smtp_host"],
            smtp_port=int(payload.get("smtp_port", 587)),
            smtp_username=payload["smtp_username"],
            smtp_password_encrypted=encrypt(pw),
            from_address=payload["from_address"],
            use_tls=payload.get("use_tls", True),
        )
        db.add(cfg)
    else:
        cfg.smtp_host = payload["smtp_host"]
        cfg.smtp_port = int(payload.get("smtp_port", 587))
        cfg.smtp_username = payload["smtp_username"]
        if pw:
            cfg.smtp_password_encrypted = encrypt(pw)
        cfg.from_address = payload["from_address"]
        cfg.use_tls = payload.get("use_tls", True)
    db.commit()
    db.refresh(cfg)
    return {"status": "saved", "id": cfg.id}


@router.post("/smtp/test")
def test_smtp(payload: dict, db: Session = Depends(get_db), _u: User = Depends(_admin)):
    to = payload.get("to_address", "")
    if not to:
        raise HTTPException(400, "to_address required")
    try:
        send_test_email(db, to)
    except Exception as exc:
        raise HTTPException(500, f"SMTP test failed: {exc}")
    return {"status": "sent", "to": to}


# ── LDAP configuration ────────────────────────────────────────────────────────

def _ldap_out(cfg: LdapConfig) -> dict:
    return {
        "id": cfg.id,
        "enabled": cfg.enabled,
        "server_uri": cfg.server_uri,
        "use_ssl": cfg.use_ssl,
        "use_start_tls": cfg.use_start_tls,
        "verify_cert": cfg.verify_cert,
        "bind_dn": cfg.bind_dn,
        "base_dn": cfg.base_dn,
        "user_search_filter": cfg.user_search_filter,
        "user_dn_attribute": cfg.user_dn_attribute,
        "user_attr_email": cfg.user_attr_email,
        "user_attr_display_name": cfg.user_attr_display_name,
        "updated_at": cfg.updated_at,
    }


@router.get("/ldap")
def get_ldap(db: Session = Depends(get_db), _u: User = Depends(_admin)):
    cfg = db.query(LdapConfig).order_by(LdapConfig.id.desc()).first()
    return _ldap_out(cfg) if cfg else None


@router.put("/ldap")
def save_ldap(payload: dict, db: Session = Depends(get_db), _u: User = Depends(_admin)):
    cfg = db.query(LdapConfig).order_by(LdapConfig.id.desc()).first()
    bind_pw = payload.get("bind_password", "")
    if not cfg:
        if not bind_pw:
            raise HTTPException(400, "bind_password required for new LDAP config")
        cfg = LdapConfig(
            enabled=payload.get("enabled", False),
            server_uri=payload["server_uri"],
            use_ssl=payload.get("use_ssl", False),
            use_start_tls=payload.get("use_start_tls", False),
            verify_cert=payload.get("verify_cert", True),
            bind_dn=payload["bind_dn"],
            bind_password_encrypted=encrypt(bind_pw),
            base_dn=payload["base_dn"],
            user_search_filter=payload.get("user_search_filter", "(sAMAccountName={username})"),
            user_dn_attribute=payload.get("user_dn_attribute", "distinguishedName"),
            user_attr_email=payload.get("user_attr_email", "mail"),
            user_attr_display_name=payload.get("user_attr_display_name", "displayName"),
        )
        db.add(cfg)
    else:
        for field in ("enabled", "server_uri", "use_ssl", "use_start_tls", "verify_cert",
                      "bind_dn", "base_dn", "user_search_filter", "user_dn_attribute",
                      "user_attr_email", "user_attr_display_name"):
            if field in payload:
                setattr(cfg, field, payload[field])
        if bind_pw:
            cfg.bind_password_encrypted = encrypt(bind_pw)
    db.commit()
    db.refresh(cfg)
    return _ldap_out(cfg)


@router.post("/ldap/test-bind")
def ldap_test_bind(db: Session = Depends(get_db), _u: User = Depends(_admin)):
    cfg = db.query(LdapConfig).order_by(LdapConfig.id.desc()).first()
    if not cfg:
        raise HTTPException(400, "LDAP not configured")
    ok, msg = ldap_service.test_service_bind(cfg)
    return {"ok": ok, "message": msg}


@router.post("/ldap/test-lookup")
def ldap_test_lookup(payload: dict, db: Session = Depends(get_db), _u: User = Depends(_admin)):
    cfg = db.query(LdapConfig).order_by(LdapConfig.id.desc()).first()
    if not cfg:
        raise HTTPException(400, "LDAP not configured")
    username = payload.get("username", "")
    if not username:
        raise HTTPException(400, "username required")
    ok, msg, info = ldap_service.test_user_lookup(cfg, username)
    return {"ok": ok, "message": msg, "user": info}


# ── User management ───────────────────────────────────────────────────────────

def _user_out(u: User) -> dict:
    return {
        "id": u.id,
        "email": u.email,
        "full_name": u.full_name,
        "role": u.role,
        "is_active": u.is_active,
        "organization_id": u.organization_id,
        "created_at": u.created_at,
    }


@router.get("/users")
def list_users(db: Session = Depends(get_db), _u: User = Depends(_admin)):
    return [_user_out(u) for u in db.scalars(select(User).order_by(User.email)).all()]


@router.post("/users", status_code=201)
def create_user(payload: dict, db: Session = Depends(get_db), acting: User = Depends(_admin)):
    email = payload.get("email", "").strip().lower()
    if not email:
        raise HTTPException(400, "email required")
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(400, "Email already exists")
    pw = payload.get("password", "")
    if not pw:
        raise HTTPException(400, "password required")
    u = User(
        organization_id=acting.organization_id,
        email=email,
        full_name=payload.get("full_name", email),
        role=payload.get("role", "Analyst"),
        password_hash=hash_password(pw),
        is_active=True,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return _user_out(u)


@router.patch("/users/{user_id}")
def update_user(user_id: int, payload: dict, db: Session = Depends(get_db), acting: User = Depends(_admin)):
    u = db.scalar(select(User).where(User.id == user_id))
    if not u:
        raise HTTPException(404, "User not found")

    if u.id == acting.id:
        if payload.get("role") and payload["role"] != acting.role:
            raise HTTPException(400, "You cannot change your own role")
        if payload.get("is_active") is False:
            raise HTTPException(400, "You cannot deactivate your own account")

    if (payload.get("role") and payload["role"] != "Admin" and u.role == "Admin") or \
       (payload.get("is_active") is False and u.role == "Admin"):
        remaining = db.scalar(
            select(__import__("sqlalchemy", fromlist=["func"]).func.count(User.id))
            .where(User.role == "Admin", User.is_active.is_(True), User.id != u.id)
        ) or 0
        if remaining == 0:
            raise HTTPException(400, "Cannot remove the last active Admin")

    for field in ("full_name", "role", "is_active"):
        if field in payload:
            setattr(u, field, payload[field])

    if payload.get("password"):
        u.password_hash = hash_password(payload["password"])

    db.commit()
    db.refresh(u)
    return _user_out(u)


@router.delete("/users/{user_id}", status_code=204)
def delete_user(user_id: int, db: Session = Depends(get_db), acting: User = Depends(_admin)):
    u = db.scalar(select(User).where(User.id == user_id))
    if not u:
        raise HTTPException(404, "User not found")
    if u.id == acting.id:
        raise HTTPException(400, "You cannot delete your own account")
    db.delete(u)
    db.commit()
    return Response(status_code=204)


# ── Webhook / Notification config ────────────────────────────────────────────

@router.get("/webhooks")
def list_webhooks(db: Session = Depends(get_db), u: User = Depends(_admin)):
    hooks = db.query(WebhookConfig).filter(WebhookConfig.organization_id == u.organization_id).all()
    return [_wh_out(w) for w in hooks]


@router.post("/webhooks", status_code=201)
def create_webhook(payload: dict, db: Session = Depends(get_db), u: User = Depends(_admin)):
    raw_secret = payload.get("secret")
    hook = WebhookConfig(
        organization_id=u.organization_id,
        name=payload.get("name", "Webhook"),
        url=payload["url"],
        secret=encrypt(raw_secret) if raw_secret else None,
        enabled=payload.get("enabled", True),
        notify_critical=payload.get("notify_critical", True),
        notify_high=payload.get("notify_high", True),
        notify_medium=payload.get("notify_medium", False),
    )
    db.add(hook)
    db.commit()
    db.refresh(hook)
    return _wh_out(hook)


@router.put("/webhooks/{hook_id}")
def update_webhook(hook_id: int, payload: dict, db: Session = Depends(get_db), u: User = Depends(_admin)):
    hook = db.get(WebhookConfig, hook_id)
    if not hook or hook.organization_id != u.organization_id:
        raise HTTPException(404)
    for field in ("name", "url", "enabled", "notify_critical", "notify_high", "notify_medium"):
        if field in payload:
            setattr(hook, field, payload[field])
    if "secret" in payload and payload["secret"]:
        hook.secret = encrypt(payload["secret"])
    db.commit()
    db.refresh(hook)
    return _wh_out(hook)


@router.delete("/webhooks/{hook_id}", status_code=204)
def delete_webhook(hook_id: int, db: Session = Depends(get_db), u: User = Depends(_admin)):
    hook = db.get(WebhookConfig, hook_id)
    if not hook or hook.organization_id != u.organization_id:
        raise HTTPException(404)
    db.delete(hook)
    db.commit()
    return Response(status_code=204)


def _wh_out(w: WebhookConfig) -> dict:
    return {
        "id": w.id, "name": w.name, "url": w.url,
        "enabled": w.enabled,
        "notify_critical": w.notify_critical,
        "notify_high": w.notify_high,
        "notify_medium": w.notify_medium,
        "created_at": w.created_at.isoformat() if w.created_at else None,
    }


# ── Audit Log ─────────────────────────────────────────────────────────────────

@router.get("/audit-logs")
def list_audit_logs(
    limit: int = 200,
    offset: int = 0,
    db: Session = Depends(get_db),
    u: User = Depends(_admin),
):
    rows = db.scalars(
        select(AuditLog)
        .where(AuditLog.organization_id == u.organization_id)
        .order_by(desc(AuditLog.created_at))
        .offset(offset)
        .limit(limit)
    ).all()
    return [
        {
            "id": r.id,
            "user_email": r.user_email,
            "method": r.method,
            "path": r.path,
            "status_code": r.status_code,
            "ip_address": r.ip_address,
            "created_at": r.created_at,
        }
        for r in rows
    ]


# ── API Key management ────────────────────────────────────────────────────────

def _key_out(k: ApiKey, raw: str | None = None) -> dict:
    out = {
        "id": k.id,
        "name": k.name,
        "prefix": k.prefix,
        "created_by": k.created_by,
        "expires_at": k.expires_at,
        "last_used_at": k.last_used_at,
        "is_active": k.is_active,
        "created_at": k.created_at,
    }
    if raw:
        out["key"] = raw
    return out


@router.get("/api-keys")
def list_api_keys(db: Session = Depends(get_db), u: User = Depends(_admin)):
    keys = db.scalars(select(ApiKey).where(ApiKey.organization_id == u.organization_id).order_by(desc(ApiKey.created_at))).all()
    return [_key_out(k) for k in keys]


@router.post("/api-keys", status_code=201)
def create_api_key(payload: dict, db: Session = Depends(get_db), u: User = Depends(_admin)):
    raw = "sk_" + secrets.token_urlsafe(32)
    key_hash = hashlib.sha256(raw.encode()).hexdigest()
    k = ApiKey(
        organization_id=u.organization_id,
        name=payload.get("name", "API Key"),
        key_hash=key_hash,
        prefix=raw[:12],
        created_by=u.email,
        is_active=True,
    )
    db.add(k)
    db.commit()
    db.refresh(k)
    return _key_out(k, raw=raw)


@router.delete("/api-keys/{key_id}", status_code=204)
def revoke_api_key(key_id: int, db: Session = Depends(get_db), u: User = Depends(_admin)):
    k = db.get(ApiKey, key_id)
    if not k or k.organization_id != u.organization_id:
        raise HTTPException(404)
    k.is_active = False
    db.commit()
    return Response(status_code=204)


# ── OIDC / SSO config ─────────────────────────────────────────────────────────

def _oidc_out(cfg: OidcConfig) -> dict:
    return {
        "id": cfg.id,
        "enabled": cfg.enabled,
        "provider_name": cfg.provider_name,
        "issuer_url": cfg.issuer_url,
        "client_id": cfg.client_id,
        "redirect_uri": cfg.redirect_uri,
        "scopes": cfg.scopes,
        "default_role": cfg.default_role,
        "group_claim": cfg.group_claim,
        "group_role_map_json": cfg.group_role_map_json,
        "updated_at": cfg.updated_at,
    }


@router.get("/oidc")
def get_oidc(db: Session = Depends(get_db), u: User = Depends(_admin)):
    cfg = db.scalar(select(OidcConfig).where(OidcConfig.organization_id == u.organization_id))
    return _oidc_out(cfg) if cfg else None


@router.put("/oidc")
def save_oidc(payload: dict, db: Session = Depends(get_db), u: User = Depends(_admin)):
    cfg = db.scalar(select(OidcConfig).where(OidcConfig.organization_id == u.organization_id))
    secret = payload.get("client_secret", "")
    if not cfg:
        if not secret:
            raise HTTPException(400, "client_secret required for new OIDC config")
        cfg = OidcConfig(
            organization_id=u.organization_id,
            enabled=payload.get("enabled", False),
            provider_name=payload.get("provider_name", "Generic OIDC"),
            issuer_url=payload["issuer_url"],
            client_id=payload["client_id"],
            client_secret_encrypted=encrypt(secret),
            redirect_uri=payload.get("redirect_uri", ""),
            scopes=payload.get("scopes", "openid email profile"),
            default_role=payload.get("default_role", "Analyst"),
            group_claim=payload.get("group_claim"),
            group_role_map_json=payload.get("group_role_map_json"),
        )
        db.add(cfg)
    else:
        for field in ("enabled", "provider_name", "issuer_url", "client_id", "redirect_uri", "scopes",
                      "default_role", "group_claim", "group_role_map_json"):
            if field in payload:
                setattr(cfg, field, payload[field])
        if secret:
            cfg.client_secret_encrypted = encrypt(secret)
    db.commit()
    db.refresh(cfg)
    return _oidc_out(cfg)


# ── Superadmin: multi-org management ─────────────────────────────────────────

@router.get("/superadmin/organizations")
def list_organizations(db: Session = Depends(get_db), _u: User = Depends(_superadmin)) -> list[dict]:
    from sqlalchemy import func as sqlfunc
    orgs = db.scalars(select(Organization)).all()
    result = []
    for org in orgs:
        user_count = db.scalar(select(sqlfunc.count(User.id)).where(User.organization_id == org.id)) or 0
        result.append({
            "id": org.id, "name": org.name, "slug": org.slug,
            "user_count": user_count,
            "created_at": org.created_at.isoformat(),
        })
    return result


@router.post("/superadmin/organizations", status_code=201)
def create_organization(payload: dict, db: Session = Depends(get_db), _u: User = Depends(_superadmin)) -> dict:
    name = (payload.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "name required")
    slug = name.lower().replace(" ", "-").replace("_", "-")
    if db.scalar(select(Organization).where(Organization.name == name)):
        raise HTTPException(409, "Organization name already exists")
    org = Organization(name=name, slug=slug)
    db.add(org)
    db.commit()
    db.refresh(org)
    return {"id": org.id, "name": org.name, "slug": org.slug, "user_count": 0, "created_at": org.created_at.isoformat()}


@router.get("/superadmin/organizations/{org_id}/users")
def list_org_users(org_id: int, db: Session = Depends(get_db), _u: User = Depends(_superadmin)) -> list[dict]:
    users = db.scalars(select(User).where(User.organization_id == org_id)).all()
    return [{"id": u.id, "email": u.email, "full_name": u.full_name, "role": u.role, "is_active": u.is_active, "created_at": u.created_at.isoformat()} for u in users]


@router.patch("/superadmin/users/{user_id}")
def superadmin_update_user(user_id: int, payload: dict, db: Session = Depends(get_db), _u: User = Depends(_superadmin)) -> dict:
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found")
    if "organization_id" in payload:
        org = db.get(Organization, payload["organization_id"])
        if not org:
            raise HTTPException(400, "Organization not found")
        u.organization_id = payload["organization_id"]
    if "role" in payload:
        valid_roles = {"Admin", "Analyst", "Superadmin"}
        if payload["role"] not in valid_roles:
            raise HTTPException(400, f"role must be one of {valid_roles}")
        u.role = payload["role"]
    if "is_active" in payload:
        u.is_active = bool(payload["is_active"])
    db.commit()
    db.refresh(u)
    return {"id": u.id, "email": u.email, "full_name": u.full_name, "role": u.role, "organization_id": u.organization_id, "is_active": u.is_active}


@router.delete("/superadmin/organizations/{org_id}", status_code=204)
def delete_organization(org_id: int, db: Session = Depends(get_db), _u: User = Depends(_superadmin)):
    org = db.get(Organization, org_id)
    if not org:
        raise HTTPException(404)
    if org.id == 1:
        raise HTTPException(400, "Cannot delete the primary organization")
    db.delete(org)
    db.commit()


# ── Self service (any logged-in user) ────────────────────────────────────────

@router.post("/change-password")
def change_password(payload: dict, db: Session = Depends(get_db), user: User = Depends(current_user)):
    current_pw = payload.get("current_password", "")
    new_pw = payload.get("new_password", "")
    if not current_pw or not new_pw:
        raise HTTPException(400, "current_password and new_password required")
    if len(new_pw) < 8:
        raise HTTPException(400, "New password must be at least 8 characters")
    if not verify_password(current_pw, user.password_hash):
        raise HTTPException(401, "Current password is incorrect")
    user.password_hash = hash_password(new_pw)
    db.commit()
    return {"status": "changed"}
