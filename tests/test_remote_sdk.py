from __future__ import annotations

import httpx
import pytest

from guardaxis import (
    AsyncGuardAxisClient,
    GuardAxisAuthError,
    GuardAxisClient,
    GuardAxisError,
    GuardAxisServerError,
    GuardAxisTimeoutError,
)


def _client(handler):
    client = GuardAxisClient(
        api_key="gx_test_key",
        application_id="app_test",
        base_url="https://guardrails-2-0.onrender.com",
    )
    client._client.close()
    client._client = httpx.Client(transport=httpx.MockTransport(handler), headers=client._headers())
    return client


def test_remote_inspection_maps_real_api_contract_and_auth_header():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/analyze"
        assert request.headers["x-api-key"] == "gx_test_key"
        assert request.read()
        return httpx.Response(
            200,
            json={
                "verdict": "PASS",
                "score": 4,
                "confidence": 0.9,
                "rationale": "safe",
                "audit_id": "audit-1",
                "request_id": "request-1",
                "policy_version": "v2",
            },
        )

    with _client(handler) as client:
        result = client.inspect(user_id="user-1", input="What are your hours?")

    assert result.decision == "ALLOW"
    assert result.allowed is True
    assert result.audit_id == "audit-1"


def test_remote_client_does_not_leak_credentials_in_auth_errors():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "do not expose this"})

    with _client(handler) as client:
        with pytest.raises(GuardAxisAuthError, match="rejected") as error:
            client.inspect(user_id="user-1", input="hello")
    assert "gx_test_key" not in str(error.value)


def test_remote_health_and_policy_gets_are_supported():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok", "version": "0.5.0", "build_commit": "abc"})
        return httpx.Response(200, json={"bundle_id": "bundle-1", "failure_policy_version": 3, "bundle_digest": "d" * 64, "source": "control-plane"})

    with _client(handler) as client:
        assert client.health().build_commit == "abc"
        assert client.sync_policy().failure_policy_version == 3


@pytest.mark.asyncio
async def test_async_remote_inspection_and_cleanup():
    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/analyze"
        return httpx.Response(200, json={"verdict": "BLOCK", "audit_id": "a", "request_id": "r"})

    client = AsyncGuardAxisClient(api_key="gx_test_key", application_id="app_test", base_url="https://example.test")
    await client._client.aclose()
    client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler), headers=client._headers())
    async with client:
        result = await client.inspect(user_id="user-1", input="unsafe")
    assert result.blocked is True
    assert result.decision == "BLOCK"


@pytest.mark.parametrize(
    ("status", "error_type"),
    [(422, GuardAxisError), (500, GuardAxisServerError), (403, GuardAxisAuthError)],
)
def test_remote_client_maps_failure_classes_without_response_leaks(status, error_type):
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json={"detail": "internal credential-shaped detail"})

    with _client(handler) as client:
        with pytest.raises(error_type) as error:
            client.inspect(user_id="user-1", input="hello")
    assert "internal credential-shaped detail" not in str(error.value)
    assert "gx_test_key" not in str(error.value)


def test_remote_inspection_timeout_is_fail_closed_and_not_retried():
    calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ReadTimeout("upstream timeout")

    with _client(handler) as client:
        with pytest.raises(GuardAxisTimeoutError):
            client.inspect(user_id="user-1", input="hello")
    assert calls == 1
