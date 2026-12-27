"""Operator-side Ed25519 keygen, canonical bundle signing, and durable registration helpers."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.services.failure_policy_registry import (
    BASELINE_RULES,
    ActivationResult,
    DurableFailurePolicyRegistry,
    FailurePolicyError,
    RecoveryResult,
    _KEY_ID_RE,
    _decode_public_key,
    TrustedPolicyKey,
    canonical_failure_policy_payload,
)


def parse_trusted_keys_env(raw: str) -> dict[str, bytes | TrustedPolicyKey]:
    """Parse public trust entries, optionally with explicit validity windows.

    The established ``key_id=base64url_32byte_pubkey`` form remains unchanged.
    A configuration adapter may append ``;not_before=<RFC3339>`` and/or
    ``;expires_at=<RFC3339>`` to bound a trust entry without ever carrying a
    private key.
    """
    trusted: dict[str, bytes | TrustedPolicyKey] = {}
    for entry in raw.split(","):
        item = entry.strip()
        if not item:
            continue
        key_id, sep, encoded = item.partition("=")
        clean_id = key_id.strip()
        clean_encoded, *metadata_parts = encoded.strip().split(";")
        if not sep or not clean_id or not clean_encoded:
            raise FailurePolicyError("invalid_trusted_keys_format")
        if not _KEY_ID_RE.fullmatch(clean_id):
            raise FailurePolicyError("invalid_key_id")
        if clean_id in trusted:
            raise FailurePolicyError("duplicate_key_id")
        public_key = _decode_public_key(clean_encoded)
        metadata: dict[str, datetime] = {}
        for metadata_part in metadata_parts:
            name, metadata_separator, value = metadata_part.partition("=")
            if not metadata_separator or name not in {"not_before", "expires_at"} or not value:
                raise FailurePolicyError("invalid_trusted_keys_format")
            try:
                parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            except ValueError as exc:
                raise FailurePolicyError("invalid_trust_key_window") from exc
            if parsed.tzinfo is None:
                raise FailurePolicyError("invalid_trust_key_window")
            metadata[name] = parsed.astimezone(timezone.utc)
        trusted[clean_id] = (
            TrustedPolicyKey(public_key, **metadata) if metadata else public_key
        )
    return trusted


def generate_ed25519_keypair(
    *,
    key_id: str,
    private_key_path: Path,
    force: bool = False,
) -> tuple[str, str]:
    """Generate an Ed25519 keypair, writing the private key to disk and returning ``(key_id, public_b64)``."""
    if not _KEY_ID_RE.fullmatch(key_id):
        raise FailurePolicyError("invalid_key_id")
    if private_key_path.exists() and not force:
        raise FileExistsError(f"Refusing to overwrite existing private key: {private_key_path}")

    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    private_key_path.parent.mkdir(parents=True, exist_ok=True)
    private_key_path.write_bytes(private_pem)
    try:
        os.chmod(private_key_path, 0o600)
    except OSError:
        pass

    raw_pub = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_b64 = base64.urlsafe_b64encode(raw_pub).rstrip(b"=").decode("ascii")
    return key_id, public_b64


def load_ed25519_private_key(private_key_path: Path) -> Ed25519PrivateKey:
    """Load an unencrypted PKCS8/PEM Ed25519 private key from disk."""
    key = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise FailurePolicyError("unsupported_private_key_type")
    return key


def default_policy_rules() -> dict[str, dict[str, Any]]:
    """Return a mutable copy of the compiled fail-closed baseline rules."""
    return {dep: dict(rule) for dep, rule in BASELINE_RULES.items()}


def build_and_sign_policy_bundle(
    *,
    private_key: Ed25519PrivateKey,
    key_id: str,
    version: int,
    expires_at: datetime | None = None,
    expires_in_days: int = 90,
    bundle_id: str | None = None,
    rules: Mapping[str, Mapping[str, Any]] | None = None,
    tenant_id: str | None = None,
    application_id: str | None = None,
    now: datetime | None = None,
) -> bytes:
    """Create, canonicalize, digest, and Ed25519-sign a FailurePolicyBundle."""
    if not _KEY_ID_RE.fullmatch(key_id):
        raise FailurePolicyError("invalid_key_id")
    if (tenant_id is None) != (application_id is None):
        raise FailurePolicyError("invalid_scope")
    if tenant_id is not None and (
        not isinstance(tenant_id, str)
        or not isinstance(application_id, str)
        or not 1 <= len(tenant_id) <= 128
        or not 1 <= len(application_id) <= 128
    ):
        raise FailurePolicyError("invalid_scope")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise FailurePolicyError("invalid_version")

    current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if expires_at is None:
        if expires_in_days <= 0:
            raise FailurePolicyError("invalid_expiry")
        expiry = current_time + timedelta(days=expires_in_days)
    else:
        expiry = expires_at.astimezone(timezone.utc)
        if expiry <= current_time:
            raise FailurePolicyError("expired")

    resolved_bundle_id = bundle_id or f"policy-v{version}-{current_time.strftime('%Y%m%dT%H%M%SZ')}"
    if not _KEY_ID_RE.fullmatch(resolved_bundle_id):
        raise FailurePolicyError("invalid_bundle_id")

    resolved_rules = {str(k): dict(v) for k, v in (rules or default_policy_rules()).items()}
    bundle: dict[str, Any] = {
        "bundle_id": resolved_bundle_id,
        "schema_version": "1.0",
        "failure_policy_version": version,
        "issued_at": current_time.isoformat(),
        "expires_at": expiry.isoformat(),
        "key_id": key_id,
        "signature_alg": "Ed25519",
        "rules": resolved_rules,
    }
    if tenant_id is not None and application_id is not None:
        bundle["tenant_id"] = tenant_id
        bundle["application_id"] = application_id
    payload = canonical_failure_policy_payload(bundle)
    bundle["canonical_sha256"] = hashlib.sha256(payload).hexdigest()
    signature = private_key.sign(payload)
    bundle["signature_b64"] = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")

    return json.dumps(
        bundle,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _to_asyncpg_dsn(dsn: str) -> str:
    cleaned = dsn.strip()
    if cleaned.startswith("postgresql+psycopg://"):
        return cleaned.replace("postgresql+psycopg://", "postgresql+asyncpg://", 1)
    if cleaned.startswith("postgresql://"):
        return cleaned.replace("postgresql://", "postgresql+asyncpg://", 1)
    return cleaned


def _validate_postgres_registration_target(db_url: str) -> tuple[bool, str]:
    normalized = _to_asyncpg_dsn(db_url)
    url = make_url(normalized)
    is_pg = url.drivername.startswith("postgresql")
    if is_pg:
        host = (url.host or "").strip().lower()
        if host not in {"localhost", "127.0.0.1", "::1"}:
            sslmode = str(url.query.get("sslmode", "")).strip().lower()
            ssl_val = str(url.query.get("ssl", "")).strip().lower()
            if sslmode not in {"require", "verify-ca", "verify-full"} and ssl_val not in {
                "require",
                "verify-ca",
                "verify-full",
                "true",
            }:
                raise FailurePolicyError("postgres_tls_required")
    return is_pg, normalized


async def register_signed_bundle(
    *,
    db_url: str,
    signed_bytes: bytes,
    trusted_keys_raw: str,
    revoked_keys_raw: str = "",
    source: str = "operator_cli",
    expected_database: str | None = None,
) -> ActivationResult:
    """Verify and register a signed bundle using the control-plane database connection."""
    trusted = parse_trusted_keys_env(trusted_keys_raw)
    if not trusted:
        raise FailurePolicyError("missing_trusted_keys")
    revoked = {item.strip() for item in revoked_keys_raw.split(",") if item.strip()}

    is_pg, async_dsn = _validate_postgres_registration_target(db_url)
    engine = create_async_engine(async_dsn, pool_pre_ping=True)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        if is_pg:
            async with engine.connect() as conn:
                row = (
                    await conn.execute(text("SELECT current_user, current_database()"))
                ).one()
                current_role, current_db = str(row[0]), str(row[1])
                if current_role != "guardaxis_control_plane":
                    raise FailurePolicyError("unauthorized_registration_role")
                if expected_database and current_db != expected_database:
                    raise FailurePolicyError("unexpected_database")
        registry = DurableFailurePolicyRegistry(
            factory,
            trusted,
            revoked_keys=revoked,
            read_only=False,
            audit_events=True,
        )
        return await registry.receive(signed_bytes, source=source)
    finally:
        await engine.dispose()


async def inspect_registry_status(
    *,
    db_url: str,
    trusted_keys_raw: str = "",
    revoked_keys_raw: str = "",
) -> tuple[dict[str, Any], RecoveryResult | None]:
    """Read durable policy state and optionally verify read-only recovery."""
    trusted = parse_trusted_keys_env(trusted_keys_raw) if trusted_keys_raw.strip() else {}
    revoked = {item.strip() for item in revoked_keys_raw.split(",") if item.strip()}

    engine = create_async_engine(_to_asyncpg_dsn(db_url), pool_pre_ping=True)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        registry = DurableFailurePolicyRegistry(
            factory,
            trusted,
            revoked_keys=revoked,
            read_only=True,
            audit_events=False,
        )
        state = await registry.state()
        recovery = await registry.recover() if trusted else None
        return state, recovery
    finally:
        await engine.dispose()
