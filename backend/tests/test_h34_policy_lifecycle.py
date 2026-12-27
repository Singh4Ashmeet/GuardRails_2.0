"""H3.4 lifecycle tests for expiry, revocation, and fail-closed SDK gating."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.services.failure_policy_registry import (
    FailurePolicyRegistry,
    TrustedPolicyKey,
    canonical_failure_policy_payload,
)
from guardaxis import GuardAxis, GuardAxisConfig
import guardaxis.client as client_module


def _bundle(key: Ed25519PrivateKey, *, version: int, expires_at: datetime) -> dict[str, object]:
    bundle: dict[str, object] = {
        "bundle_id": f"h34-bundle-{version}",
        "schema_version": "1.0",
        "failure_policy_version": version,
        "issued_at": (expires_at - timedelta(days=1)).isoformat(),
        "expires_at": expires_at.isoformat(),
        "rules": {"redis_session_store": {"mode": "FAIL_CLOSED"}},
        "key_id": "h34-key",
        "signature_alg": "Ed25519",
    }
    payload = canonical_failure_policy_payload(bundle)
    import base64
    import hashlib

    bundle["canonical_sha256"] = hashlib.sha256(payload).hexdigest()
    bundle["signature_b64"] = base64.urlsafe_b64encode(key.sign(payload)).rstrip(b"=").decode()
    return bundle


def test_operational_policy_is_invalidated_at_expiry_boundary_and_after_revoke():
    key = Ed25519PrivateKey.generate()
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    expiry = now + timedelta(hours=1)
    registry = FailurePolicyRegistry({"h34-key": key.public_key().public_bytes_raw()})

    assert registry.activate(_bundle(key, version=1, expires_at=expiry), now=now).activated
    assert registry.snapshot(now=expiry - timedelta(seconds=1)).version == 1
    assert registry.snapshot(now=expiry).version == 0

    registry = FailurePolicyRegistry({"h34-key": key.public_key().public_bytes_raw()})
    assert registry.activate(_bundle(key, version=1, expires_at=expiry), now=now).activated
    registry.revoke_key("h34-key")
    assert registry.snapshot(now=now + timedelta(seconds=1)).version == 0


def test_trusted_key_window_is_rechecked_after_activation():
    key = Ed25519PrivateKey.generate()
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    key_end = now + timedelta(minutes=5)
    registry = FailurePolicyRegistry(
        {
            "h34-key": TrustedPolicyKey(
                key.public_key().public_bytes_raw(),
                not_before=now - timedelta(minutes=1),
                expires_at=key_end,
            )
        }
    )
    assert registry.activate(_bundle(key, version=1, expires_at=now + timedelta(days=1)), now=now).activated
    assert registry.snapshot(now=key_end).version == 0


def test_concurrent_snapshot_and_revocation_are_atomic():
    key = Ed25519PrivateKey.generate()
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    registry = FailurePolicyRegistry({"h34-key": key.public_key().public_bytes_raw()})
    assert registry.activate(_bundle(key, version=1, expires_at=now + timedelta(days=1)), now=now).activated

    with ThreadPoolExecutor(max_workers=2) as executor:
        read = executor.submit(lambda: registry.snapshot(now=now).version)
        revoke = executor.submit(registry.revoke_key, "h34-key")
        observed = read.result()
        revoke.result()

    assert observed in {0, 1}
    assert registry.snapshot(now=now).version == 0


def test_python_authoritative_sdk_blocks_when_signed_policy_lifecycle_is_invalid(monkeypatch):
    class InvalidNative:
        def __init__(self, *, application_id: str, tenant_id: str) -> None:
            self.application_id = application_id
            self.tenant_id = tenant_id

        def health(self):
            return {
                "status": "not_ready",
                "active_policy_valid": False,
                "active_policy_error": "policy bundle is expired",
            }

        def add_trusted_policy_key(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(client_module, "native_core_available", lambda: True)
    monkeypatch.setattr(client_module, "NativeCore", InvalidNative)
    guard = GuardAxis(GuardAxisConfig(use_native_core=True, emit_decisions=False))

    input_decision = guard.inspect_input("safe request")
    output_decision = guard.inspect_output("safe response")
    tool_decision = guard.inspect_tool_call("search", {"query": "weather"})

    for decision in (input_decision, output_decision, tool_decision):
        assert decision.action == "BLOCK"
        assert decision.allowed is False
        assert decision.metadata["error_classification"] == "INVALID_POLICY"
        assert decision.metadata["fail_closed"] is True
        assert decision.metadata["policy_invalid_reason"] == "policy bundle is expired"
    assert guard.health().ready is False
