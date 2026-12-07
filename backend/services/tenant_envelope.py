"""
Version 3 tenant-aware DEK-wrapping cryptographic envelope (Q2.1.3.5 Loop 2.1).

Design:
- Generates a fresh 256-bit DEK per export via os.urandom(32).
- Encrypts payload bytes with AES-256-GCM (12-byte random nonce) using canonical AAD
  binding envelope version, AAD version, algorithm, tenant_id, cluster_id,
  binding_id, transit_key_name, purpose, and caller AAD metadata.
- Wraps/unwraps the DEK exclusively via OpenBaoTransitClient.encrypt_bytes / decrypt_bytes.
- Never falls back to global static secrets for v3 envelopes.
- Legacy v1/v2 envelopes are routed explicitly by version to SecurityEnvelope.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import uuid
from typing import Any

from backend.core.security_envelope import (
    AESGCM,
    CryptoDependencyError,
    DecryptionError,
    InvalidTag,
    KeyMismatchError,
    MalformedEnvelopeError,
    SecurityEnvelope,
    UnsupportedAlgorithmError,
    UnsupportedVersionError,
)
from backend.services.openbao_binding_resolver import ResolvedTenantBinding
from backend.services.openbao_client import (
    AuthenticatedTenantContext,
    OpenBaoTransitClient,
    build_transit_key_name,
)

V3_ENVELOPE_VERSION = 3
V3_AAD_VERSION = 1
V3_ALGORITHM = "AES-256-GCM+OPENBAO-TRANSIT-DEK"
_DEK_LEN = 32
_NONCE_LEN = 12
_GCM_TAG_MIN_LEN = 16
_MAX_ENVELOPE_FIELD_LEN = 65536
_VAULT_CIPHERTEXT_RE = re.compile(r"^vault:v([1-9][0-9]*):[A-Za-z0-9+/=_-]+$")
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def _zero_bytearray(buf: bytearray) -> None:
    """Best-effort overwrite of mutable DEK buffer (Python bytes remain immutable)."""
    for idx in range(len(buf)):
        buf[idx] = 0


def _parse_vault_key_version(wrapped_dek: str) -> int:
    if not isinstance(wrapped_dek, str) or not wrapped_dek or len(wrapped_dek) > _MAX_ENVELOPE_FIELD_LEN:
        raise MalformedEnvelopeError("Envelope missing valid wrapped_dek.")
    match = _VAULT_CIPHERTEXT_RE.match(wrapped_dek)
    if not match:
        raise MalformedEnvelopeError("wrapped_dek is not a valid OpenBao Transit ciphertext.")
    return int(match.group(1))


def canonical_v3_aad(
    *,
    version: int,
    aad_version: int,
    algorithm: str,
    export_id: str,
    tenant_id: str,
    cluster_id: str,
    binding_id: str,
    transit_key_name: str,
    purpose: str,
    aad: dict[str, Any],
) -> bytes:
    """Construct canonical, deterministic UTF-8 JSON AAD bytes for v3 envelopes."""
    return json.dumps(
        {
            "aad": aad,
            "aad_version": aad_version,
            "algorithm": algorithm,
            "binding_id": binding_id,
            "cluster_id": cluster_id,
            "export_id": export_id,
            "purpose": purpose,
            "tenant_id": tenant_id,
            "transit_key_name": transit_key_name,
            "version": version,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


class TenantEnvelopeService:
    """Seal and open v3 OpenBao-wrapped DEK envelopes with explicit legacy v1/v2 routing."""

    def seal_bytes(
        self,
        payload: bytes,
        *,
        context: AuthenticatedTenantContext,
        binding: ResolvedTenantBinding,
        transit_client: OpenBaoTransitClient,
        export_id: str | None = None,
        purpose: str = "compliance-export",
        aad: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if AESGCM is None:
            raise CryptoDependencyError("Required AES-256-GCM cryptography dependency is unavailable.")
        if not isinstance(payload, (bytes, bytearray)):
            raise MalformedEnvelopeError("Payload must be bytes.")
        if not isinstance(context, AuthenticatedTenantContext):
            raise MalformedEnvelopeError("AuthenticatedTenantContext is required.")
        if not isinstance(binding, ResolvedTenantBinding):
            raise MalformedEnvelopeError("ResolvedTenantBinding is required.")
        if binding.tenant_id != context.tenant_id or binding.environment != context.environment:
            raise KeyMismatchError("Resolved binding does not match authenticated tenant context.")
        expected_key = build_transit_key_name(context)
        if binding.transit_key_name != expected_key:
            raise KeyMismatchError("Resolved binding transit_key_name does not match tenant context.")
        if not isinstance(purpose, str) or not purpose.strip():
            raise MalformedEnvelopeError("Envelope purpose must be non-empty.")
        if aad is not None and not isinstance(aad, dict):
            raise MalformedEnvelopeError("AAD must be a dictionary when provided.")

        resolved_export_id = export_id.strip() if isinstance(export_id, str) and export_id.strip() else uuid.uuid4().hex
        if not _ID_RE.match(resolved_export_id):
            raise MalformedEnvelopeError("Invalid export_id for v3 envelope.")

        user_aad = dict(aad or {})
        purpose_clean = purpose.strip()
        aad_bytes = canonical_v3_aad(
            version=V3_ENVELOPE_VERSION,
            aad_version=V3_AAD_VERSION,
            algorithm=V3_ALGORITHM,
            export_id=resolved_export_id,
            tenant_id=context.tenant_id,
            cluster_id=binding.cluster_id,
            binding_id=binding.binding_id,
            transit_key_name=binding.transit_key_name,
            purpose=purpose_clean,
            aad=user_aad,
        )

        dek_buf = bytearray(os.urandom(_DEK_LEN))
        nonce = os.urandom(_NONCE_LEN)
        try:
            dek_bytes = bytes(dek_buf)
            ciphertext = AESGCM(dek_bytes).encrypt(nonce, bytes(payload), aad_bytes)
            wrapped_dek = transit_client.encrypt_bytes(context, dek_bytes)
        finally:
            _zero_bytearray(dek_buf)

        key_version = _parse_vault_key_version(wrapped_dek)
        return {
            "version": V3_ENVELOPE_VERSION,
            "aad_version": V3_AAD_VERSION,
            "algorithm": V3_ALGORITHM,
            "export_id": resolved_export_id,
            "tenant_id": context.tenant_id,
            "cluster_id": binding.cluster_id,
            "binding_id": binding.binding_id,
            "transit_key_name": binding.transit_key_name,
            "transit_key_version": key_version,
            "purpose": purpose_clean,
            "wrapped_dek": wrapped_dek,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "aad": user_aad,
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }

    def open_bytes(
        self,
        envelope: dict[str, Any],
        *,
        context: AuthenticatedTenantContext,
        binding: ResolvedTenantBinding,
        transit_client: OpenBaoTransitClient,
        expected_export_id: str | None = None,
        expected_purpose: str = "compliance-export",
    ) -> bytes:
        if AESGCM is None:
            raise CryptoDependencyError("Required AES-256-GCM cryptography dependency is unavailable.")
        if not isinstance(envelope, dict):
            raise MalformedEnvelopeError("Envelope must be a JSON object.")
        if not isinstance(context, AuthenticatedTenantContext):
            raise MalformedEnvelopeError("AuthenticatedTenantContext is required.")
        if not isinstance(binding, ResolvedTenantBinding):
            raise MalformedEnvelopeError("ResolvedTenantBinding is required.")

        version = envelope.get("version")
        if isinstance(version, bool) or not isinstance(version, int):
            raise MalformedEnvelopeError("Envelope version must be an integer.")
        if version != V3_ENVELOPE_VERSION:
            raise UnsupportedVersionError(f"Unsupported v3 envelope version: {version}.")

        aad_version = envelope.get("aad_version")
        if isinstance(aad_version, bool) or aad_version != V3_AAD_VERSION:
            raise MalformedEnvelopeError("Invalid or unsupported v3 aad_version.")

        algorithm = envelope.get("algorithm")
        if not isinstance(algorithm, str) or not algorithm:
            raise MalformedEnvelopeError("Envelope missing algorithm identifier.")
        if algorithm != V3_ALGORITHM:
            raise UnsupportedAlgorithmError(f"Unsupported envelope algorithm: {algorithm!r}.")

        for field_name in ("export_id", "tenant_id", "cluster_id", "binding_id"):
            val = envelope.get(field_name)
            if not isinstance(val, str) or not _ID_RE.match(val):
                raise MalformedEnvelopeError(f"Envelope has missing or invalid {field_name}.")
        tk = envelope.get("transit_key_name")
        if not isinstance(tk, str) or not _KEY_NAME_RE.match(tk):
            raise MalformedEnvelopeError("Envelope has missing or invalid transit_key_name.")

        purpose = envelope.get("purpose")
        if not isinstance(purpose, str) or not purpose.strip() or len(purpose) > 128:
            raise MalformedEnvelopeError("Envelope missing valid purpose.")
        if purpose != expected_purpose:
            raise KeyMismatchError("Envelope purpose mismatch.")

        wrapped_dek = envelope.get("wrapped_dek")
        parsed_kv = _parse_vault_key_version(wrapped_dek)
        declared_kv = envelope.get("transit_key_version")
        if isinstance(declared_kv, bool) or not isinstance(declared_kv, int) or declared_kv != parsed_kv:
            raise MalformedEnvelopeError("Envelope transit_key_version does not match wrapped_dek.")

        raw_nonce = envelope.get("nonce")
        raw_ciphertext = envelope.get("ciphertext")
        if not isinstance(raw_nonce, str) or not isinstance(raw_ciphertext, str):
            raise MalformedEnvelopeError("Envelope missing valid nonce or ciphertext.")
        try:
            nonce = base64.b64decode(raw_nonce, validate=True)
            ciphertext = base64.b64decode(raw_ciphertext, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise MalformedEnvelopeError("Envelope contains invalid base64 encoding.") from exc

        if len(nonce) != _NONCE_LEN:
            raise MalformedEnvelopeError("Invalid AES-256-GCM nonce length.")
        if len(ciphertext) < _GCM_TAG_MIN_LEN:
            raise MalformedEnvelopeError("Invalid AES-256-GCM ciphertext length.")

        aad_obj = envelope.get("aad")
        if not isinstance(aad_obj, dict):
            raise MalformedEnvelopeError("Envelope AAD must be a JSON object.")

        # Authoritative tenant/binding/key/export checks before calling OpenBao
        if expected_export_id is not None and envelope["export_id"] != expected_export_id:
            raise KeyMismatchError("Envelope export_id does not match registered manifest.")
        if envelope["tenant_id"] != context.tenant_id:
            raise KeyMismatchError("Envelope tenant_id does not match authenticated tenant.")
        if envelope["cluster_id"] != binding.cluster_id:
            raise KeyMismatchError("Envelope cluster_id does not match active binding.")
        if envelope["binding_id"] != binding.binding_id:
            raise KeyMismatchError("Envelope binding_id does not match active binding.")
        expected_key = build_transit_key_name(context)
        if envelope["transit_key_name"] != expected_key or binding.transit_key_name != expected_key:
            raise KeyMismatchError("Envelope transit_key_name does not match authenticated tenant key.")

        aad_bytes = canonical_v3_aad(
            version=version,
            aad_version=aad_version,
            algorithm=algorithm,
            export_id=envelope["export_id"],
            tenant_id=context.tenant_id,
            cluster_id=binding.cluster_id,
            binding_id=binding.binding_id,
            transit_key_name=expected_key,
            purpose=purpose,
            aad=dict(aad_obj),
        )

        unwrapped_dek = transit_client.decrypt_bytes(context, wrapped_dek)
        dek_buf = bytearray(unwrapped_dek)
        try:
            if len(dek_buf) != _DEK_LEN:
                raise MalformedEnvelopeError("Unwrapped DEK has invalid length.")
            try:
                return AESGCM(bytes(dek_buf)).decrypt(nonce, ciphertext, aad_bytes)
            except InvalidTag as exc:
                raise DecryptionError("Envelope authentication or decryption failed.") from exc
        finally:
            _zero_bytearray(dek_buf)

    def open_any_version(
        self,
        envelope: dict[str, Any],
        *,
        legacy_envelope: SecurityEnvelope,
        context: AuthenticatedTenantContext | None = None,
        binding: ResolvedTenantBinding | None = None,
        transit_client: OpenBaoTransitClient | None = None,
        expected_export_id: str | None = None,
        expected_purpose: str = "compliance-export",
    ) -> bytes:
        """Explicitly route v1/v2 to SecurityEnvelope and v3 to OpenBao DEK unwrap."""
        if not isinstance(envelope, dict):
            raise MalformedEnvelopeError("Envelope must be a JSON object.")
        if "version" not in envelope:
            return legacy_envelope.open_bytes(envelope)
        version = envelope.get("version")
        if isinstance(version, bool) or not isinstance(version, int):
            raise MalformedEnvelopeError("Envelope version must be an integer.")
        if version == SecurityEnvelope.ENVELOPE_VERSION:
            return legacy_envelope.open_bytes(envelope)
        if version == V3_ENVELOPE_VERSION:
            if context is None or binding is None or transit_client is None:
                raise MalformedEnvelopeError(
                    "OpenBao tenant context, binding, and transit client are required for v3 envelopes."
                )
            return self.open_bytes(
                envelope,
                context=context,
                binding=binding,
                transit_client=transit_client,
                expected_export_id=expected_export_id,
                expected_purpose=expected_purpose,
            )
        raise UnsupportedVersionError(f"Unsupported envelope version: {version}.")
