"""
security.py -- Confidentiality layer.

Implements:
  * Salted PBKDF2-HMAC-SHA256 password hashing (hashlib) -> authentication
  * Fernet symmetric encryption (cryptography) -> REVERSIBLE anonymisation (bonus)
  * Irreversible data masking / pseudonymisation for display (hashlib)

GDPR links: Art. 32 (security of processing), Art. 5(1)(c) (data minimisation),
Art. 4(5) (pseudonymisation), Recital 26 (anonymisation).
"""

import hashlib
import hmac
import os

from cryptography.fernet import Fernet

HERE = os.path.dirname(os.path.abspath(__file__))
KEY_FILE = os.path.join(HERE, "secret.key")
PBKDF2_ITERATIONS = 200_000  # OWASP-style work factor


# ---------------------------------------------------------------------------
# 1. Password protection (hashlib)
# ---------------------------------------------------------------------------
def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    """Return (hex hash, hex salt). Never store a plaintext password."""
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return digest.hex(), salt.hex()


def verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    """Constant-time verification of a supplied password against stored hash."""
    try:
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex),
            PBKDF2_ITERATIONS,
        )
        return hmac.compare_digest(digest.hex(), stored_hash)
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# 2. Fernet reversible encryption (bonus feature)
# ---------------------------------------------------------------------------
def get_fernet() -> Fernet:
    """Create/load the local Fernet key. In production this belongs in a KMS."""
    try:
        if os.path.exists(KEY_FILE):
            with open(KEY_FILE, "rb") as fh:
                key = fh.read().strip()
        else:
            key = Fernet.generate_key()
            with open(KEY_FILE, "wb") as fh:
                fh.write(key)
            os.chmod(KEY_FILE, 0o600)  # best effort; Windows ignores this
        return Fernet(key)
    except OSError as exc:
        raise RuntimeError(f"Fernet key initialisation failed: {exc}") from exc


def encrypt_value(plaintext: str) -> str:
    """Encrypt a sensitive field; returns a URL-safe Fernet token."""
    return get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_value(token: str) -> str:
    """Reverse a Fernet token. Admin-only; every call must be audited."""
    return get_fernet().decrypt(token.encode("utf-8")).decode("utf-8")


# ---------------------------------------------------------------------------
# 3. Irreversible masking / pseudonymisation for everyday views
# ---------------------------------------------------------------------------
def mask_name(patient_id: int) -> str:
    """e.g. 1021 -> ANON_1021 (matches the assignment's example)."""
    return f"ANON_{patient_id}"


def mask_contact(contact: str) -> str:
    """Keep only last 4 digits: 0300-123-4592 -> XXX-XXX-4592."""
    digits = "".join(ch for ch in contact if ch.isdigit())
    tail = digits[-4:] if len(digits) >= 4 else "XXXX"
    return f"XXX-XXX-{tail}"


def mask_diagnosis(diagnosis: str) -> str:
    """Stable pseudonym: same diagnosis -> same COND-xxxx code."""
    code = hashlib.sha256(diagnosis.strip().lower().encode("utf-8")).hexdigest()[:6]
    return f"COND-{code.upper()}"


def anonymize_record(
    patient_id: int, name: str, contact: str, diagnosis: str
) -> dict[str, str]:
    """Produce both masked (safe to display) and encrypted (recoverable) forms."""
    return {
        "anonymized_name": mask_name(patient_id),
        "anonymized_contact": mask_contact(contact),
        "anonymized_diagnosis": mask_diagnosis(diagnosis),
        "encrypted_name": encrypt_value(name),
        "encrypted_contact": encrypt_value(contact),
        "encrypted_diagnosis": encrypt_value(diagnosis),
    }
