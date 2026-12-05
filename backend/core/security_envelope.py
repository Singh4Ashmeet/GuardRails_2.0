"""
Authenticated encryption envelopes for GuardAxis exports and operator payloads.

Q1 remediation:
- AES-256-GCM is the sole encryption algorithm for new envelopes.
- Fail closed if cryptography AESGCM/HKDF primitives are unavailable.
- HKDF-SHA-256 derives domain-separated 256-bit keys from a high-entropy master secret.
- Versioned envelopes (version=2) authenticate version, algorithm, key_id, and AAD.
- Unversioned v1 AES-256-GCM envelopes remain decryptable via a controlled legacy path.
- No custom XOR/SHA-256 stream fallback or silent downgrade.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from typing import Any

try:
    from cryptography.exceptions import InvalidTag  # type: ignore[import-not-found]
    from cryptography.hazmat.primitives import hashes  # type: ignore[import-not-found]
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-not-found]
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - fail closed when cryptography is unavailable
    InvalidTag = Exception  # type: ignore[misc, assignment]
    hashes = None  # type: ignore[assignment]
    AESGCM = None  # type: ignore[assignment]
    HKDF = None  # type: ignore[assignment]


class SecurityEnvelopeError(ValueError):
    """Base error for envelope validation and decryption failures."""


class CryptoDependencyError(RuntimeError):
    """Raised when required AES-256-GCM / HKDF cryptography primitives are unavailable."""


class UnsupportedAlgorithmError(SecurityEnvelopeError):
    """Raised when an envelope specifies an unsupported or disallowed algorithm."""


class UnsupportedVersionError(SecurityEnvelopeError):
    """Raised when an envelope specifies an unsupported version."""


class MalformedEnvelopeError(SecurityEnvelopeError):
    """Raised when an envelope is structurally invalid or has contradictory metadata."""


class KeyMismatchError(SecurityEnvelopeError):
    """Raised when an envelope key_id does not match the configured key."""


class DecryptionError(SecurityEnvelopeError):
    """Raised when authenticated decryption fails."""


def derive_key_id(secret: str, *, purpose: str = "default") -> str:
    """Derive a non-secret, deterministic key identifier from a master secret."""
    material = f"guardaxis:key-id:v2:{purpose}:".encode("utf-8") + secret.encode("utf-8")
    return f"k2-{hashlib.sha256(material).hexdigest()[:16]}"


class SecurityEnvelope:
    """Seal and open payloads using versioned AES-256-GCM envelopes."""

    ENVELOPE_VERSION = 2
    aes_algorithm = "AES-256-GCM"
    _NONCE_LEN = 12
    _GCM_TAG_MIN_LEN = 16

    def __init__(
        self,
        secret: str,
        *,
        key_id: str | None = None,
        purpose: str = "default",
        allow_legacy_v1_decrypt: bool = True,
    ) -> None:
        if not isinstance(secret, str) or not secret.strip():
            raise ValueError("Encryption secret must be a non-empty string.")
        if not isinstance(purpose, str) or not purpose.strip():
            raise ValueError("Derivation purpose must be a non-empty string.")
        if AESGCM is None or HKDF is None or hashes is None:
            raise CryptoDependencyError("Required AES-256-GCM cryptography dependency is unavailable.")

        self.purpose = purpose.strip()
        self.allow_legacy_v1_decrypt = bool(allow_legacy_v1_decrypt)
        self.key_id = key_id.strip() if isinstance(key_id, str) and key_id.strip() else derive_key_id(
            secret, purpose=self.purpose
        )

        master_bytes = secret.encode("utf-8")
        salt = hashlib.sha256(f"guardaxis:hkdf-salt:v2:{self.purpose}".encode("utf-8")).digest()
        info = f"guardaxis:envelope:v2:{self.aes_algorithm}:{self.purpose}:{self.key_id}".encode("utf-8")
        self._aes_key: bytes = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=info,
        ).derive(master_bytes)
        # Controlled read-only key for unversioned v1 AES-256-GCM envelopes only.
        self._legacy_v1_key: bytes = hashlib.sha256(master_bytes).digest()

    @staticmethod
    def _canonical_v2_aad(
        *,
        version: int,
        algorithm: str,
        key_id: str,
        aad: dict[str, Any],
    ) -> bytes:
        return json.dumps(
            {
                "version": version,
                "algorithm": algorithm,
                "key_id": key_id,
                "aad": aad,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def seal_bytes(self, payload: bytes, *, aad: dict[str, Any] | None = None) -> dict[str, Any]:
        """Seal bytes into a versioned AES-256-GCM JSON envelope."""
        if AESGCM is None:
            raise CryptoDependencyError("Required AES-256-GCM cryptography dependency is unavailable.")
        if not isinstance(payload, (bytes, bytearray)):
            raise MalformedEnvelopeError("Payload must be bytes.")
        if aad is not None and not isinstance(aad, dict):
            raise MalformedEnvelopeError("AAD must be a dictionary when provided.")

        user_aad = dict(aad or {})
        nonce = os.urandom(self._NONCE_LEN)
        aad_bytes = self._canonical_v2_aad(
            version=self.ENVELOPE_VERSION,
            algorithm=self.aes_algorithm,
            key_id=self.key_id,
            aad=user_aad,
        )
        ciphertext = AESGCM(self._aes_key).encrypt(nonce, bytes(payload), aad_bytes)
        return {
            "version": self.ENVELOPE_VERSION,
            "algorithm": self.aes_algorithm,
            "key_id": self.key_id,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "aad": user_aad,
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }

    def open_bytes(self, envelope: dict[str, Any]) -> bytes:
        """Strictly validate metadata and decrypt an AES-256-GCM envelope."""
        if AESGCM is None:
            raise CryptoDependencyError("Required AES-256-GCM cryptography dependency is unavailable.")
        if not isinstance(envelope, dict):
            raise MalformedEnvelopeError("Envelope must be a JSON object.")

        algorithm = envelope.get("algorithm")
        if not isinstance(algorithm, str) or not algorithm:
            raise MalformedEnvelopeError("Envelope missing algorithm identifier.")
        if algorithm != self.aes_algorithm:
            raise UnsupportedAlgorithmError(f"Unsupported envelope algorithm: {algorithm!r}.")

        raw_nonce = envelope.get("nonce")
        raw_ciphertext = envelope.get("ciphertext")
        if not isinstance(raw_nonce, str) or not isinstance(raw_ciphertext, str):
            raise MalformedEnvelopeError("Envelope missing valid nonce or ciphertext.")

        try:
            nonce = base64.b64decode(raw_nonce, validate=True)
            ciphertext = base64.b64decode(raw_ciphertext, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise MalformedEnvelopeError("Envelope contains invalid base64 encoding.") from exc

        if len(nonce) != self._NONCE_LEN:
            raise MalformedEnvelopeError("Invalid AES-256-GCM nonce length.")
        if len(ciphertext) < self._GCM_TAG_MIN_LEN:
            raise MalformedEnvelopeError("Invalid AES-256-GCM ciphertext length.")

        aad = envelope.get("aad")
        if aad is None:
            user_aad: dict[str, Any] = {}
        elif isinstance(aad, dict):
            user_aad = dict(aad)
        else:
            raise MalformedEnvelopeError("Envelope AAD must be a JSON object.")

        if "version" in envelope:
            version = envelope["version"]
            if isinstance(version, bool) or not isinstance(version, int):
                raise MalformedEnvelopeError("Envelope version must be an integer.")
            if version != self.ENVELOPE_VERSION:
                raise UnsupportedVersionError(f"Unsupported envelope version: {version}.")

            env_key_id = envelope.get("key_id")
            if not isinstance(env_key_id, str) or not env_key_id.strip():
                raise MalformedEnvelopeError("Versioned envelope missing key_id.")
            if env_key_id != self.key_id:
                raise KeyMismatchError(f"Envelope key_id {env_key_id!r} does not match configured key.")

            aad_bytes = self._canonical_v2_aad(
                version=version,
                algorithm=algorithm,
                key_id=env_key_id,
                aad=user_aad,
            )
            try:
                return AESGCM(self._aes_key).decrypt(nonce, ciphertext, aad_bytes)
            except InvalidTag as exc:
                raise DecryptionError("Envelope authentication or decryption failed.") from exc

        # Controlled legacy v1 AES-256-GCM compatibility path (no version/key_id fields).
        if "key_id" in envelope or "mac" in envelope:
            raise MalformedEnvelopeError("Unversioned envelope contains contradictory metadata.")
        if not self.allow_legacy_v1_decrypt:
            raise UnsupportedVersionError("Legacy unversioned envelopes are disabled.")

        legacy_aad_bytes = json.dumps(user_aad, sort_keys=True).encode("utf-8")
        try:
            return AESGCM(self._legacy_v1_key).decrypt(nonce, ciphertext, legacy_aad_bytes)
        except InvalidTag as exc:
            raise DecryptionError("Legacy envelope authentication or decryption failed.") from exc
