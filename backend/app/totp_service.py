"""TOTP / MFA service using pyotp."""
import json
import secrets

import pyotp

from app.crypto_utils import decrypt, encrypt


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def get_provisioning_uri(secret: str, email: str, issuer: str = "SecTool") -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def verify_totp(secret: str, code: str) -> bool:
    try:
        return pyotp.TOTP(secret).verify(code, valid_window=1)
    except Exception:
        return False


def generate_backup_codes(n: int = 8) -> list[str]:
    return [secrets.token_hex(4).upper() for _ in range(n)]


def hash_backup_code(code: str) -> str:
    import hashlib
    return hashlib.sha256(code.encode()).hexdigest()


def check_backup_code(raw_code: str, hashed_codes_json: str) -> tuple[bool, str]:
    """Returns (valid, updated_json_with_code_removed)."""
    try:
        codes = json.loads(hashed_codes_json)
    except Exception:
        return False, hashed_codes_json
    h = hash_backup_code(raw_code.upper())
    if h in codes:
        codes.remove(h)
        return True, json.dumps(codes)
    return False, hashed_codes_json
