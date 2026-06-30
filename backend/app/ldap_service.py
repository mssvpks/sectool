"""LDAP/LDAPS bind-search-bind authentication and config testing."""
import logging
import ssl
from typing import Optional, Tuple

from app.crypto_utils import decrypt
from app.models import LdapConfig

logger = logging.getLogger(__name__)


def _server_from_config(cfg: LdapConfig):
    from ldap3 import Server, Tls, ALL
    uri = cfg.server_uri.strip()
    use_ssl = cfg.use_ssl or uri.lower().startswith("ldaps://")
    tls = None
    if use_ssl or cfg.use_start_tls:
        tls = Tls(
            validate=ssl.CERT_REQUIRED if cfg.verify_cert else ssl.CERT_NONE,
            version=ssl.PROTOCOL_TLS_CLIENT,
        )
    return Server(uri, use_ssl=use_ssl, get_info=ALL, tls=tls, connect_timeout=10)


def _bind_service(cfg: LdapConfig):
    from ldap3 import Connection, SIMPLE
    from ldap3.core.exceptions import LDAPBindError
    server = _server_from_config(cfg)
    bind_pw = decrypt(cfg.bind_password_encrypted)
    conn = Connection(server, user=cfg.bind_dn, password=bind_pw, authentication=SIMPLE, auto_bind=False, receive_timeout=10)
    if cfg.use_start_tls and not (cfg.use_ssl or cfg.server_uri.lower().startswith("ldaps://")):
        conn.open()
        conn.start_tls()
    if not conn.bind():
        raise LDAPBindError(f"Service bind failed: {conn.result}")
    return conn


def _find_user(conn, cfg: LdapConfig, username: str) -> Optional[dict]:
    from ldap3 import SUBTREE
    search_filter = cfg.user_search_filter.replace("{username}", _escape_ldap_filter(username))
    attrs = [cfg.user_attr_email, cfg.user_attr_display_name]
    conn.search(search_base=cfg.base_dn, search_filter=search_filter, search_scope=SUBTREE, attributes=attrs, size_limit=2)
    if not conn.entries:
        return None
    if len(conn.entries) > 1:
        logger.warning(f"Multiple LDAP entries for '{username}'; using first.")
    entry = conn.entries[0]
    return {
        "dn": entry.entry_dn,
        "email": _attr_value(entry, cfg.user_attr_email),
        "display_name": _attr_value(entry, cfg.user_attr_display_name),
    }


def _attr_value(entry, attr_name: str):
    try:
        v = entry[attr_name].value
        return v[0] if isinstance(v, list) else v
    except Exception:
        return None


def _escape_ldap_filter(value: str) -> str:
    if value is None:
        return ""
    replacements = {"\\": r"\5c", "*": r"\2a", "(": r"\28", ")": r"\29", "\0": r"\00"}
    return "".join(replacements.get(c, c) for c in value)


def test_service_bind(cfg: LdapConfig) -> Tuple[bool, str]:
    try:
        from ldap3.core.exceptions import LDAPException
        conn = _bind_service(cfg)
        info = conn.server.info.naming_contexts if conn.server.info else "(no info)"
        conn.unbind()
        return True, f"Bound successfully. Naming contexts: {info}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def test_user_lookup(cfg: LdapConfig, username: str) -> Tuple[bool, str, Optional[dict]]:
    try:
        conn = _bind_service(cfg)
    except Exception as exc:
        return False, f"Service bind failed: {exc}", None
    try:
        user = _find_user(conn, cfg, username)
    finally:
        conn.unbind()
    if not user:
        return False, f"No user found for '{username}'", None
    return True, f"Found: {user['dn']}", user


def authenticate_ldap(cfg: LdapConfig, username: str, password: str) -> Tuple[bool, str, Optional[dict]]:
    if not password:
        return False, "Empty password not allowed", None
    try:
        conn = _bind_service(cfg)
    except Exception as exc:
        return False, f"Service bind failed: {exc}", None
    try:
        user = _find_user(conn, cfg, username)
    finally:
        conn.unbind()
    if not user:
        return False, "User not found in directory", None

    from ldap3 import Connection, SIMPLE
    from ldap3.core.exceptions import LDAPBindError, LDAPException
    server = _server_from_config(cfg)
    user_conn = Connection(server, user=user["dn"], password=password, authentication=SIMPLE, auto_bind=False, receive_timeout=10)
    try:
        if cfg.use_start_tls and not (cfg.use_ssl or cfg.server_uri.lower().startswith("ldaps://")):
            user_conn.open()
            user_conn.start_tls()
        if not user_conn.bind():
            return False, "Invalid credentials", None
        user_conn.unbind()
        return True, "Authenticated", user
    except LDAPBindError:
        return False, "Invalid credentials", None
    except LDAPException as exc:
        return False, f"LDAP error: {exc}", None
