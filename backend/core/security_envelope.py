"""
Lightweight sealed payload utilities for Day 3 sensitive exports and responses.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - optional until dependencies are installed
    AESGCM = None


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    """Return the XOR of two byte strings."""
    return bytes(a ^ b for a, b in zip(left, right))


class SecurityEnvelope:
    """Seal and open payloads using a keyed stream derived from SHA-256."""

    fallback_algorithm = "GUARDAXIS-SHA256-STREAM-V1"
    aes_algorithm = "AES-256-GCM"

    def __init__(self, secret: str) -> None:
        self.secret = secret.encode("utf-8")
        self.aes_key = hashlib.sha256(self.secret).digest()

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        chunks: list[bytes] = []
        counter = 0
        total = 0
        while total < length:
            counter_bytes = counter.to_bytes(4, "big")
            chunk = hashlib.sha256(self.secret + nonce + counter_bytes).digest()
            chunks.append(chunk)
            total += len(chunk)
            counter += 1
        return b"".join(chunks)[:length]

    def seal_bytes(self, payload: bytes, *, aad: dict[str, Any] | None = None) -> dict[str, Any]:
        """Seal bytes into a JSON-safe envelope."""
        aad_bytes = json.dumps(aad or {}, sort_keys=True).encode("utf-8")
        if AESGCM is not None:
            nonce = os.urandom(12)
            ciphertext = AESGCM(self.aes_key).encrypt(nonce, payload, aad_bytes)
            return {
                "algorithm": self.aes_algorithm,
                "nonce": base64.b64encode(nonce).decode("ascii"),
                "aad": aad or {},
                "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            }

        nonce = os.urandom(16)
        keystream = self._keystream(nonce, len(payload))
        ciphertext = _xor_bytes(payload, keystream)
        mac = hmac.new(self.secret, nonce + aad_bytes + ciphertext, hashlib.sha256).hexdigest()
        return {
            "algorithm": self.fallback_algorithm,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "aad": aad or {},
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "mac": mac,
        }

    def open_bytes(self, envelope: dict[str, Any]) -> bytes:
        """Verify and decrypt an envelope."""
        nonce = base64.b64decode(str(envelope["nonce"]))
        ciphertext = base64.b64decode(str(envelope["ciphertext"]))
        aad = envelope.get("aad") or {}
        aad_bytes = json.dumps(aad, sort_keys=True).encode("utf-8")
        if envelope.get("algorithm") == self.aes_algorithm and AESGCM is not None:
            return AESGCM(self.aes_key).decrypt(nonce, ciphertext, aad_bytes)

        expected = hmac.new(self.secret, nonce + aad_bytes + ciphertext, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, str(envelope["mac"])):
            raise ValueError("Invalid sealed payload MAC.")
        keystream = self._keystream(nonce, len(ciphertext))
        return _xor_bytes(ciphertext, keystream)
