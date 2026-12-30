"""Core cryptographic and security primitives.

Features:
- Password hashing: bcrypt with SHA-256 pre-hashing (eliminates 72-byte truncation
  and guarantees constant-time verification).
- Server-side opaque session tokens: 256-bit random tokens, stored only as SHA-256 digests.
- CSRF tokens: per-session 256-bit random tokens verified with constant-time compare.
- Field-level encryption at rest: Fernet (AES-128-CBC + HMAC-SHA256 authenticated encryption)
  bound to optional per-user key derivation via HKDF-SHA256.
- HMAC-SHA256 signing & verification for ML artifacts and tamper-evident audit chains.
- Password policy enforcement & CSV formula-injection neutralization.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from typing import Any

import bcrypt
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from backend.config import Settings

COMMON_WEAK_PASSWORDS = frozenset(
    {
        "password",
        "password1",
        "password123",
        "password123!",
        "1234567890",
        "123456789012",
        "qwerty123456",
        "admin123456!",
        "heartguard",
        "heartguard123",
        "welcome12345",
        "letmein12345",
        "changeme123!",
    }
)


def _prehash_password(password: str) -> bytes:
    """SHA-256 pre-hash encoded as base64 ASCII (44 bytes < bcrypt's 72-byte limit)."""
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.b64encode(digest)


def hash_password(password: str, rounds: int = 12) -> str:
    """Hash a password using bcrypt (with SHA-256 pre-hashing)."""
    salt = bcrypt.gensalt(rounds=rounds)
    return bcrypt.hashpw(_prehash_password(password), salt).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against its stored bcrypt hash in constant time."""
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(_prehash_password(password), password_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


def validate_password_strength(password: str, username: str = "", email: str = "") -> list[str]:
    """Return a list of password policy violations (empty list means valid)."""
    errors: list[str] = []
    if len(password) < 10:
        errors.append("Password must be at least 10 characters long.")
    if len(password) > 128:
        errors.append("Password must be at most 128 characters long.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must include at least one lowercase letter.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must include at least one uppercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must include at least one digit.")
    if not re.search(r"[^A-Za-z0-9\s]", password):
        errors.append("Password must include at least one special character.")
    lower = password.lower()
    if lower in COMMON_WEAK_PASSWORDS:
        errors.append("Password is too common. Choose a stronger passphrase.")
    if username and len(username) >= 3 and username.lower() in lower:
        errors.append("Password must not contain your username.")
    if email and "@" in email:
        local = email.split("@", 1)[0].lower()
        if len(local) >= 3 and local in lower:
            errors.append("Password must not contain your email address.")
    return errors


def generate_token(nbytes: int = 32) -> str:
    """Generate a URL-safe cryptographically secure opaque token."""
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """Return SHA-256 hex digest of an opaque token for safe DB storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Constant-time string comparison."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def compute_hmac_sha256(payload: bytes, key: str) -> str:
    """Compute hex-encoded HMAC-SHA256."""
    return hmac.new(key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def verify_hmac_sha256(payload: bytes, signature_hex: str, key: str) -> bool:
    """Verify hex-encoded HMAC-SHA256 in constant time."""
    if not signature_hex:
        return False
    expected = compute_hmac_sha256(payload, key)
    return hmac.compare_digest(expected, signature_hex.strip().lower())


def derive_user_fernet(master_key: str, user_id: int) -> Fernet:
    """Derive a unique per-user Fernet key using HKDF-SHA256.

    Ensures one user's encrypted clinical payload cannot be decrypted with
    another user's derived key even if ciphertext were moved between rows.
    """
    raw_master = master_key.encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"heartguard-v2-user-clinical-encryption",
        info=f"user:{user_id}".encode("ascii"),
    )
    derived = base64.urlsafe_b64encode(hkdf.derive(raw_master))
    return Fernet(derived)


def encrypt_clinical_payload(payload: dict[str, Any], user_id: int, settings: Settings) -> str:
    """Authenticate and encrypt a user's clinical input dictionary."""
    fernet = derive_user_fernet(settings.field_encryption_key, user_id)
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return fernet.encrypt(serialized).decode("ascii")


def decrypt_clinical_payload(token: str, user_id: int, settings: Settings) -> dict[str, Any]:
    """Decrypt and verify a user's clinical payload; raises ValueError on tampering."""
    fernet = derive_user_fernet(settings.field_encryption_key, user_id)
    try:
        raw = fernet.decrypt(token.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Decrypted payload is not an object")
        return data
    except (InvalidToken, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Encrypted clinical record failed integrity check") from exc


def compute_record_mac(
    user_id: int,
    encrypted_payload: str,
    risk_percentage: float,
    risk_level: str,
    model_version: str,
    settings: Settings,
) -> str:
    """Bind ciphertext + prediction metadata with an HMAC-SHA256 tag."""
    canonical = f"{user_id}|{encrypted_payload}|{risk_percentage:.4f}|{risk_level}|{model_version}"
    return compute_hmac_sha256(canonical.encode("utf-8"), settings.secret_key)


def verify_record_mac(
    user_id: int,
    encrypted_payload: str,
    risk_percentage: float,
    risk_level: str,
    model_version: str,
    mac_hex: str,
    settings: Settings,
) -> bool:
    canonical = f"{user_id}|{encrypted_payload}|{risk_percentage:.4f}|{risk_level}|{model_version}"
    return verify_hmac_sha256(canonical.encode("utf-8"), mac_hex, settings.secret_key)


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236)."""
    text = str(value) if value is not None else ""
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def get_client_ip(request_headers: Any, client_host: str | None, trust_proxy: bool) -> str:
    """Resolve client IP safely without trusting spoofed headers unless configured."""
    if trust_proxy:
        xff = request_headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[0].strip()[:64]
    return (client_host or "unknown")[:64]
