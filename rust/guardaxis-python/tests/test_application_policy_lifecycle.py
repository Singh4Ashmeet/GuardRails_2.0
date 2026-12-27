"""PyO3 application-policy lifecycle tests with deterministic inspection clocks."""
from __future__ import annotations

import base64
import json

import guardaxis_native
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _application_bundle(key: Ed25519PrivateKey, *, expires_at: str) -> dict[str, object]:
    bundle: dict[str, object] = {
        "bundle_id": "native-h3-lifecycle-v1",
        "policy_version": 1,
        "tenant_id": "tenant-a",
        "application_id": "app-a",
        "expires_at": expires_at,
        "key_id": "native-h3-key",
        "rules": [
            {
                "rule_id": "deny-lifecycle-secret",
                "scope": "INPUT",
                "action": "DENY",
                "reason_code": "LIFECYCLE_SECRET",
                "mandatory": True,
                "priority": 200,
                "contains": "lifecycle secret",
                "tool_name": None,
                "argument_key": None,
            }
        ],
        "signature": "",
    }
    signing_bytes = json.dumps(
        {key: value for key, value in bundle.items() if key != "signature"},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    bundle["signature"] = base64.urlsafe_b64encode(key.sign(signing_bytes)).rstrip(b"=").decode()
    return bundle


def test_pyo3_revalidates_expiry_revocation_and_key_windows_after_activation():
    key = Ed25519PrivateKey.generate()
    public = base64.urlsafe_b64encode(key.public_key().public_bytes_raw()).rstrip(b"=").decode()
    core = guardaxis_native.Core("tenant-a", "app-a")
    core.add_trusted_policy_key(
        "native-h3-key",
        public,
        "active",
        "2027-01-01T00:00:00Z",
        "2027-01-10T00:00:00Z",
    )
    bundle = _application_bundle(key, expires_at="2027-01-09T00:00:00Z")
    assert core.activate_signed_application_policy_at(
        json.dumps(bundle, separators=(",", ":")),
        "2027-01-01T00:00:00Z",
    )

    before = json.loads(core.inspect_input_at("lifecycle secret", "2027-01-02T00:00:00Z"))
    assert before["reason_code"] == "LIFECYCLE_SECRET"

    core.add_trusted_policy_key("native-h3-key", public, "revoked")
    revoked = json.loads(core.inspect_input_at("safe", "2027-01-02T00:00:00Z"))
    assert revoked["action"] == "DENY"
    assert revoked["reason_code"] == "ACTIVE_POLICY_SIGNING_KEY_REVOKED"
    assert json.loads(core.health())["active_policy_valid"] is False

    core.add_trusted_policy_key(
        "native-h3-key",
        public,
        "active",
        "2027-01-03T00:00:00Z",
        "2027-01-04T00:00:00Z",
    )
    not_yet_valid = json.loads(core.inspect_input_at("safe", "2027-01-02T00:00:00Z"))
    assert not_yet_valid["reason_code"] == "ACTIVE_POLICY_SIGNING_KEY_NOT_YET_VALID"
    key_expired = json.loads(core.inspect_input_at("safe", "2027-01-04T00:00:00Z"))
    assert key_expired["reason_code"] == "ACTIVE_POLICY_SIGNING_KEY_EXPIRED"


def test_pyo3_rejects_application_policy_at_expiry_boundary():
    key = Ed25519PrivateKey.generate()
    public = base64.urlsafe_b64encode(key.public_key().public_bytes_raw()).rstrip(b"=").decode()
    core = guardaxis_native.Core("tenant-a", "app-a")
    core.add_trusted_policy_key("native-h3-key", public, "active")
    bundle = _application_bundle(key, expires_at="2027-01-02T00:00:00Z")
    core.activate_signed_application_policy_at(
        json.dumps(bundle, separators=(",", ":")),
        "2027-01-01T00:00:00Z",
    )

    expired = json.loads(core.inspect_input_at("safe", "2027-01-02T00:00:00Z"))
    assert expired["action"] == "DENY"
    assert expired["reason_code"] == "ACTIVE_POLICY_EXPIRED"
