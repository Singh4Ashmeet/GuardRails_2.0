"""PyO3 policy-envelope tests; run with the CPython used by maturin."""
from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import guardaxis_native
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.services.failure_policy_registry import canonical_failure_policy_payload


def _bundle(key: Ed25519PrivateKey) -> dict:
    bundle = {
        "bundle_id": "native-h2-v1",
        "tenant_id": "tenant-a",
        "application_id": "app-a",
        "schema_version": "1.0",
        "failure_policy_version": 1,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        "rules": {"redis_session_store": {"mode": "FAIL_CLOSED"}},
        "key_id": "native-h2-key",
        "signature_alg": "Ed25519",
    }
    bundle["canonical_sha256"] = __import__("hashlib").sha256(
        canonical_failure_policy_payload(bundle)
    ).hexdigest()
    bundle["signature_b64"] = base64.urlsafe_b64encode(
        key.sign(canonical_failure_policy_payload(bundle))
    ).rstrip(b"=").decode("ascii")
    return bundle


def test_pyo3_verifies_the_backend_signed_envelope():
    key = Ed25519PrivateKey.generate()
    public = base64.urlsafe_b64encode(key.public_key().public_bytes_raw()).rstrip(b"=").decode()
    core = guardaxis_native.Core("tenant-a", "app-a")
    core.add_trusted_policy_key("native-h2-key", public, "active")
    bundle = _bundle(key)
    digest = core.activate_failure_policy(json.dumps(bundle, separators=(",", ":")))
    assert digest == bundle["canonical_sha256"]
    assert json.loads(core.health())["policy_version"] == 1
    try:
        core.activate_failure_policy(json.dumps(dict(bundle, application_id="app-b")))
    except ValueError:
        pass
    else:
        raise AssertionError("scope-tampered policy was accepted")
