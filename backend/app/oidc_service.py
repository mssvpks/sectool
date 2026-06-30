"""OIDC / OAuth2 authorization-code flow helpers."""
import hashlib
import json
import logging
import secrets
import urllib.parse

import httpx

from app.crypto_utils import decrypt

logger = logging.getLogger(__name__)

_STATE_STORE: dict[str, dict] = {}   # state -> {org_id, redirect_back}


def _discover(issuer_url: str) -> dict:
    url = issuer_url.rstrip("/") + "/.well-known/openid-configuration"
    resp = httpx.get(url, timeout=10)
    resp.raise_for_status()
    return resp.json()


def build_auth_url(cfg, redirect_back: str = "/") -> str:
    """Return the provider's authorization URL and stash state."""
    discovery = _discover(cfg.issuer_url)
    auth_ep = discovery["authorization_endpoint"]
    state = secrets.token_urlsafe(24)
    _STATE_STORE[state] = {"org_id": cfg.organization_id, "redirect_back": redirect_back}
    params = {
        "response_type": "code",
        "client_id": cfg.client_id,
        "redirect_uri": cfg.redirect_uri,
        "scope": cfg.scopes,
        "state": state,
    }
    return auth_ep + "?" + urllib.parse.urlencode(params)


def exchange_code(cfg, code: str, state: str) -> dict | None:
    """Exchange authorization code for tokens, return user info dict or None."""
    if state not in _STATE_STORE:
        logger.warning("OIDC: unknown state=%s", state)
        return None
    _STATE_STORE.pop(state, None)

    try:
        discovery = _discover(cfg.issuer_url)
        token_ep = discovery["token_endpoint"]
        userinfo_ep = discovery.get("userinfo_endpoint")
        client_secret = decrypt(cfg.client_secret_encrypted)

        token_resp = httpx.post(token_ep, data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": cfg.redirect_uri,
            "client_id": cfg.client_id,
            "client_secret": client_secret,
        }, timeout=10)
        token_resp.raise_for_status()
        tokens = token_resp.json()
        access_token = tokens.get("access_token")

        if userinfo_ep and access_token:
            ui_resp = httpx.get(userinfo_ep, headers={"Authorization": f"Bearer {access_token}"}, timeout=10)
            ui_resp.raise_for_status()
            return ui_resp.json()

        # Fallback: decode id_token claims (unsigned peek)
        id_token = tokens.get("id_token", "")
        parts = id_token.split(".")
        if len(parts) >= 2:
            import base64
            pad = "=" * (-len(parts[1]) % 4)
            return json.loads(base64.urlsafe_b64decode(parts[1] + pad))
    except Exception as exc:
        logger.error("OIDC code exchange failed: %s", exc)
    return None
