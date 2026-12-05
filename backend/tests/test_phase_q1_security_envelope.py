"""
Phase Q1: Classical cryptographic remediation tests for SecurityEnvelope,
EncryptionMiddleware, ComplianceExporter, and Settings secret validation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
import sys

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.core import security_envelope as se_module
from backend.core.security_envelope import (
    CryptoDependencyError,
    DecryptionError,
    KeyMismatchError,
    MalformedEnvelopeError,
    SecurityEnvelope,
    UnsupportedAlgorithmError,
    UnsupportedVersionError,
)
from backend.middleware.encryption import EncryptionMiddleware
from config.settings import settings


def _high_entropy_secret() -> str:
    return secrets.token_urlsafe(32)


def test_aes_256_gcm_round_trip_and_domain_separation():
    secret = _high_entropy_secret()
    env_a = SecurityEnvelope(secret, purpose="compliance-export")
    env_b = SecurityEnvelope(secret, purpose="http-middleware")

    assert env_a.key_id != env_b.key_id
    sealed = env_a.seal_bytes(b"sensitive-evidence-bytes", aad={"tenant_id": "org_1", "conv_id": "c_1"})
    assert sealed["version"] == 2
    assert sealed["algorithm"] == "AES-256-GCM"
    assert sealed["key_id"] == env_a.key_id
    assert sealed["aad"] == {"tenant_id": "org_1", "conv_id": "c_1"}

    assert env_a.open_bytes(sealed) == b"sensitive-evidence-bytes"
    with pytest.raises(KeyMismatchError):
        env_b.open_bytes(sealed)


def test_wrong_key_and_key_id_mismatch_rejection():
    env1 = SecurityEnvelope(_high_entropy_secret(), purpose="compliance-export")
    env2 = SecurityEnvelope(_high_entropy_secret(), purpose="compliance-export")
    sealed = env1.seal_bytes(b"secret-data")

    with pytest.raises(KeyMismatchError):
        env2.open_bytes(sealed)

    # Even if key_id is forged to match env2, GCM tag verification fails.
    forged = dict(sealed, key_id=env2.key_id)
    with pytest.raises(DecryptionError):
        env2.open_bytes(forged)


def test_auth_tag_and_aad_tampering_rejection():
    env = SecurityEnvelope(_high_entropy_secret())
    sealed = env.seal_bytes(b"payload-integrity", aad={"conversation_id": "conv_a"})

    ct = bytearray(base64.b64decode(sealed["ciphertext"]))
    ct[-1] ^= 0xFF
    tampered_tag = dict(sealed, ciphertext=base64.b64encode(bytes(ct)).decode("ascii"))
    with pytest.raises(DecryptionError):
        env.open_bytes(tampered_tag)

    tampered_aad = dict(sealed, aad={"conversation_id": "conv_b"})
    with pytest.raises(DecryptionError):
        env.open_bytes(tampered_aad)


def test_missing_aesgcm_dependency_fails_closed(monkeypatch):
    monkeypatch.setattr(se_module, "AESGCM", None)
    with pytest.raises(CryptoDependencyError):
        SecurityEnvelope(_high_entropy_secret())

    monkeypatch.undo()
    env = SecurityEnvelope(_high_entropy_secret())
    sealed = env.seal_bytes(b"hello")

    monkeypatch.setattr(se_module, "AESGCM", None)
    with pytest.raises(CryptoDependencyError):
        env.seal_bytes(b"hello")
    with pytest.raises(CryptoDependencyError):
        env.open_bytes(sealed)


def test_rejects_custom_fallback_unknown_algorithm_version_and_malformed():
    env = SecurityEnvelope(_high_entropy_secret())
    sealed = env.seal_bytes(b"hello")

    # Custom fallback algorithm / downgrade attempt must be rejected
    downgraded = {
        "algorithm": "GUARDAXIS-SHA256-STREAM-V1",
        "nonce": base64.b64encode(os.urandom(16)).decode("ascii"),
        "aad": {},
        "ciphertext": base64.b64encode(b"0" * 16).decode("ascii"),
        "mac": "0" * 64,
    }
    with pytest.raises(UnsupportedAlgorithmError):
        env.open_bytes(downgraded)

    with pytest.raises(UnsupportedAlgorithmError):
        env.open_bytes(dict(sealed, algorithm="RC4-MD5"))

    with pytest.raises(UnsupportedVersionError):
        env.open_bytes(dict(sealed, version=99))

    with pytest.raises(MalformedEnvelopeError):
        env.open_bytes(dict(sealed, version=True))

    with pytest.raises(MalformedEnvelopeError):
        env.open_bytes({"algorithm": "AES-256-GCM", "nonce": "not-base64!", "ciphertext": "abc"})

    with pytest.raises(MalformedEnvelopeError):
        env.open_bytes(dict(sealed, nonce=base64.b64encode(b"short").decode("ascii")))

    with pytest.raises(MalformedEnvelopeError):
        env.open_bytes(dict(sealed, aad=["not-a-dict"]))


def test_legacy_v1_aes_gcm_decryption_compatibility():
    secret = _high_entropy_secret()
    legacy_key = hashlib.sha256(secret.encode("utf-8")).digest()
    nonce = os.urandom(12)
    aad = {"conversation_id": "conv_legacy_1"}
    aad_bytes = json.dumps(aad, sort_keys=True).encode("utf-8")
    ct = AESGCM(legacy_key).encrypt(nonce, b"legacy-zip-bytes", aad_bytes)

    legacy_v1_envelope = {
        "algorithm": "AES-256-GCM",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "aad": aad,
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }

    env = SecurityEnvelope(secret, purpose="compliance-export")
    assert env.open_bytes(legacy_v1_envelope) == b"legacy-zip-bytes"

    strict_env = SecurityEnvelope(secret, purpose="compliance-export", allow_legacy_v1_decrypt=False)
    with pytest.raises(UnsupportedVersionError):
        strict_env.open_bytes(legacy_v1_envelope)

    # Contradictory metadata on unversioned envelope must fail closed
    with pytest.raises(MalformedEnvelopeError):
        env.open_bytes({**legacy_v1_envelope, "key_id": env.key_id})


def test_production_secret_validation_rejects_missing_or_short_secrets():
    base = {
        **settings.model_dump(),
        "ENVIRONMENT": "production",
        "REDIS_DSN": "rediss://:strong-redis-pass@redis.internal:6379/0",
    }

    with pytest.raises(ValueError, match="EXPORT_ENCRYPTION_SECRET"):
        type(settings).model_validate({**base, "EXPORT_ENCRYPTION_SECRET": ""})

    with pytest.raises(ValueError, match="high-entropy"):
        type(settings).model_validate({**base, "EXPORT_ENCRYPTION_SECRET": "too-short-secret"})

    valid_prod = type(settings).model_validate(
        {
            **base,
            "EXPORT_ENCRYPTION_SECRET": _high_entropy_secret(),
            "ENABLE_RESPONSE_ENCRYPTION": True,
            "ENCRYPTION_SECRET": _high_entropy_secret(),
        }
    )
    assert len(valid_prod.EXPORT_ENCRYPTION_SECRET) >= 32

    with pytest.raises(ValueError, match="high-entropy"):
        type(settings).model_validate(
            {
                **base,
                "EXPORT_ENCRYPTION_SECRET": _high_entropy_secret(),
                "ENABLE_RESPONSE_ENCRYPTION": True,
                "ENCRYPTION_SECRET": "short-secret",
            }
        )


def test_encryption_middleware_round_trip_and_no_secret_in_logs(monkeypatch, caplog):
    secret = _high_entropy_secret()
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_ENCRYPTION", True)
    monkeypatch.setattr(settings, "ENCRYPTION_SECRET", secret)

    mini_app = FastAPI()
    mini_app.add_middleware(EncryptionMiddleware)

    @mini_app.post("/echo")
    async def echo(payload: dict):
        return {"echo": payload}

    client = TestClient(mini_app)
    env = SecurityEnvelope(secret, purpose="http-middleware")
    sealed_req = env.seal_bytes(json.dumps({"msg": "hello-pqc"}).encode("utf-8"))

    with caplog.at_level(logging.INFO):
        resp = client.post(
            "/echo",
            json=sealed_req,
            headers={"x-encrypted-body": "true", settings.ENCRYPTION_HEADER_NAME: "true"},
        )
        assert resp.status_code == 200
        assert resp.headers.get("X-Encrypted") == "true"
        assert resp.headers.get("X-Encryption-Algorithm") == "AES-256-GCM"
        opened = json.loads(env.open_bytes(resp.json()).decode("utf-8"))
        assert opened == {"echo": {"msg": "hello-pqc"}}

        # Tampered/downgraded request envelope returns 400 and never leaks secret
        bad_resp = client.post(
            "/echo",
            json={"algorithm": "GUARDAXIS-SHA256-STREAM-V1", "nonce": "AA==", "ciphertext": "AA=="},
            headers={"x-encrypted-body": "true"},
        )
        assert bad_resp.status_code == 400

    assert secret not in caplog.text


def test_modified_valid_length_nonce_rejected():
    env = SecurityEnvelope(_high_entropy_secret(), purpose="compliance-export")
    sealed = env.seal_bytes(b"nonce-integrity-payload", aad={"tenant_id": "org_1"})

    nonce_bytes = bytearray(base64.b64decode(sealed["nonce"]))
    assert len(nonce_bytes) == 12
    nonce_bytes[0] ^= 0x01
    tampered = dict(sealed, nonce=base64.b64encode(bytes(nonce_bytes)).decode("ascii"))

    with pytest.raises(DecryptionError):
        env.open_bytes(tampered)


def test_truncated_ciphertext_rejected():
    env = SecurityEnvelope(_high_entropy_secret(), purpose="compliance-export")
    sealed = env.seal_bytes(b"truncated-ciphertext-payload")

    truncated = dict(sealed, ciphertext=base64.b64encode(b"too-short").decode("ascii"))
    with pytest.raises(MalformedEnvelopeError):
        env.open_bytes(truncated)


def test_missing_hkdf_dependency_fails_closed(monkeypatch):
    monkeypatch.setattr(se_module, "HKDF", None)
    with pytest.raises(CryptoDependencyError):
        SecurityEnvelope(_high_entropy_secret())
