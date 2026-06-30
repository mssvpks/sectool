"""Symmetric encryption helper using Fernet (AES-128 CBC + HMAC-SHA256)."""
import base64
import logging

from app.config import get_settings

logger = logging.getLogger(__name__)


def _get_cipher():
    try:
        from cryptography.fernet import Fernet
        key = get_settings().encryption_key
        if not key:
            return None
        return Fernet(key.encode())
    except Exception as exc:
        logger.warning(f"Encryption key invalid: {exc}")
        return None


def encrypt(plaintext: str) -> str:
    if not plaintext:
        return ""
    cipher = _get_cipher()
    if cipher is None:
        return f"b64:{base64.b64encode(plaintext.encode()).decode()}"
    return cipher.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    if ciphertext.startswith("b64:"):
        return base64.b64decode(ciphertext[4:].encode()).decode()
    cipher = _get_cipher()
    if cipher is None:
        raise RuntimeError("ENCRYPTION_KEY not set — cannot decrypt stored credentials.")
    try:
        from cryptography.fernet import InvalidToken
        return cipher.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except Exception as exc:
        raise RuntimeError(f"Decryption failed — the ENCRYPTION_KEY may have changed: {exc}") from exc
