"""
Argon2id password hashing and constant-time verification for GuardAxis operators.
"""
from __future__ import annotations

from pwdlib import PasswordHash
from pwdlib.exceptions import UnknownHashError
from pwdlib.hashers.argon2 import Argon2Hasher

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 256

_PASSWORD_HASHER = PasswordHash((Argon2Hasher(),))
# Precomputed dummy Argon2id hash used to equalize login timing when a user does not exist.
_DUMMY_ARGON2_HASH = _PASSWORD_HASHER.hash("guardaxis-timing-equalizer-placeholder")


def hash_password(plain_password: str) -> str:
    """Hash a human operator password using Argon2id."""
    if not isinstance(plain_password, str):
        raise ValueError("Password must be a string.")
    if not plain_password or not plain_password.strip():
        raise ValueError("Password must not be empty.")
    if len(plain_password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if len(plain_password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password must not exceed {MAX_PASSWORD_LENGTH} characters.")
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(plain_password: str | None, password_hash: str | None) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    if not isinstance(plain_password, str) or not plain_password:
        return False
    if len(plain_password) > MAX_PASSWORD_LENGTH:
        return False
    if not isinstance(password_hash, str) or not password_hash.startswith("$argon2id$"):
        # Perform a dummy verify to avoid leaking hash presence/format via timing.
        _PASSWORD_HASHER.verify(plain_password, _DUMMY_ARGON2_HASH)
        return False
    try:
        return bool(_PASSWORD_HASHER.verify(plain_password, password_hash))
    except (UnknownHashError, ValueError, TypeError):
        return False


def verify_dummy_password(plain_password: str | None) -> None:
    """Run constant-work dummy verification for nonexistent/unconfigured accounts."""
    candidate = plain_password if isinstance(plain_password, str) and plain_password else "invalid"
    if len(candidate) > MAX_PASSWORD_LENGTH:
        candidate = candidate[:MAX_PASSWORD_LENGTH]
    try:
        _PASSWORD_HASHER.verify(candidate, _DUMMY_ARGON2_HASH)
    except (UnknownHashError, ValueError, TypeError):
        return None
