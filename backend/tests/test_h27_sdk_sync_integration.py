"""H2.7 real-loopback HTTP verification of SDK policy synchronization."""
from __future__ import annotations

import base64
import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.services.failure_policy_registry import canonical_failure_policy_payload
from guardaxis import GuardAxis, GuardAxisConfig


def _make_bundle(private_key: Ed25519PrivateKey, version: int, bundle_id: str) -> dict[str, Any]:
    bundle: dict[str, Any] = {
        "bundle_id": bundle_id,
        "schema_version": "1.0",
        "failure_policy_version": version,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        "rules": {"redis_session_store": {"mode": "FAIL_CLOSED"}},
        "key_id": "h27-sdk-key",
        "signature_alg": "Ed25519",
    }
    payload = canonical_failure_policy_payload(bundle)
    bundle["canonical_sha256"] = hashlib.sha256(payload).hexdigest()
    bundle["signature_b64"] = base64.urlsafe_b64encode(
        private_key.sign(payload)
    ).rstrip(b"=").decode("ascii")
    return bundle


class _PolicyHandler(BaseHTTPRequestHandler):
    responses: list[tuple[int, object]] = []
    calls = 0
    lock = threading.Lock()

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        with self.lock:
            type(self).calls += 1
            status, payload = type(self).responses.pop(0) if type(self).responses else (503, {})
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        return


@pytest.fixture
def policy_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _PolicyHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, _PolicyHandler
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.asyncio
async def test_sdk_sync_update_idempotence_and_bounded_outage(policy_server):
    server, handler = policy_server
    private_key = Ed25519PrivateKey.generate()
    public = base64.urlsafe_b64encode(private_key.public_key().public_bytes_raw()).rstrip(b"=").decode()
    v1 = _make_bundle(private_key, 1, "h27-sdk-v1")
    v2 = _make_bundle(private_key, 2, "h27-sdk-v2")
    tampered = dict(v2, rules={"redis_session_store": {"mode": "REQUIRE_REVIEW"}})

    handler.responses = [(200, {"bundle": v1})]
    client = GuardAxis(
        GuardAxisConfig(
            application_id="h27-sdk-app",
            tenant_id="h27-sdk-tenant",
            trusted_policy_keys=(("h27-sdk-key", public),),
            policy_url=f"http://127.0.0.1:{server.server_port}/policy/current",
            policy_api_key="h27-api-key",
            policy_sync_retries=2,
        )
    )
    if client._native_core is None:
        pytest.skip("guardaxis_native is required for the signed-policy SDK integration slice")
    first = await client.sync_policy()
    assert first["failure_policy_version"] == 1
    assert client._native_core.health()["policy_version"] == 1

    handler.responses = [(200, {"bundle": v1}), (200, {"bundle": v2})]
    assert (await client.sync_policy())["failure_policy_version"] == 1
    assert (await client.sync_policy())["failure_policy_version"] == 2
    assert client._native_core.health()["policy_version"] == 2

    handler.calls = 0
    handler.responses = [(503, {}), (503, {}), (200, {"bundle": v2})]
    assert (await client.sync_policy())["failure_policy_version"] == 2
    assert handler.calls == 3

    handler.calls = 0
    handler.responses = [(200, {"bundle": tampered})]
    with pytest.raises(RuntimeError, match="synchronization failed"):
        await client.sync_policy()
    assert client._native_core.health()["policy_version"] == 2
    assert handler.calls == 3

    handler.calls = 0
    handler.responses = [(401, {"detail": "unauthorized"})] * 3
    with pytest.raises(RuntimeError, match="synchronization failed"):
        await client.sync_policy()
    assert handler.calls == 3
    assert client._native_core.health()["policy_version"] == 2

    handler.calls = 0
    handler.responses = [(200, {"unexpected": "shape"})]
    with pytest.raises(RuntimeError, match="synchronization failed"):
        await client.sync_policy()
    assert handler.calls == 3
    assert client._native_core.health()["policy_version"] == 2


@pytest.mark.asyncio
async def test_sdk_without_cached_policy_fails_closed_when_control_plane_is_unavailable(policy_server):
    server, handler = policy_server
    private_key = Ed25519PrivateKey.generate()
    public = base64.urlsafe_b64encode(private_key.public_key().public_bytes_raw()).rstrip(b"=").decode()
    client = GuardAxis(
        GuardAxisConfig(
            application_id="h27-sdk-no-cache",
            tenant_id="h27-sdk-tenant",
            trusted_policy_keys=(("h27-sdk-key", public),),
            policy_url=f"http://127.0.0.1:{server.server_port}/policy/current",
            policy_api_key="h27-api-key",
            policy_sync_retries=1,
        )
    )
    if client._native_core is None:
        pytest.skip("guardaxis_native is required for the signed-policy SDK integration slice")
    handler.calls = 0
    handler.responses = [(503, {}), (503, {})]
    with pytest.raises(RuntimeError, match="synchronization failed"):
        await client.sync_policy()
    assert handler.calls == 2
    assert client._native_core.health()["policy_version"] == 0
    # No remote artifact was accepted; the native core remains at its
    # compiled baseline and the synchronization call surfaced an error.
