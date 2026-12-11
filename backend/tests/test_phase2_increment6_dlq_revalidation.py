"""Increment 6 policy and failure-path replay guards."""
from __future__ import annotations

import pytest
from types import SimpleNamespace
from unittest.mock import AsyncMock

from backend.services.failure_policy_registry import FailurePolicyRegistry
from backend.services.siem_forwarder import ReplayRejectedError, SIEMForwarder
from backend.middleware.rbac import RoleContext
from backend.routers.admin import replay_siem_dead_letter_event


@pytest.mark.asyncio
async def test_replay_requires_current_buffer_and_retry_policy():
    forwarder = SIEMForwarder()
    registry = FailurePolicyRegistry({})
    registry._active = None
    forwarder.configure_failure_policy(registry)
    # The compiled baseline explicitly permits bounded SIEM buffering.
    await forwarder._revalidate_replay_policy()

    class DenyRegistry:
        def rule(self, dependency):
            return {"mode": "FAIL_CLOSED"}

    forwarder.configure_failure_policy(DenyRegistry())
    with pytest.raises(ReplayRejectedError, match="not_permitted"):
        await forwarder._revalidate_replay_policy()


@pytest.mark.asyncio
async def test_replay_storage_failure_fails_closed():
    class BrokenRegistry:
        async def recover(self):
            return type("Recovery", (), {"reason": "storage_unavailable"})()

        def rule(self, dependency):
            return {"mode": "BUFFER_AND_RETRY"}

    forwarder = SIEMForwarder()
    forwarder.configure_failure_policy(BrokenRegistry())
    with pytest.raises(ReplayRejectedError, match="failure_policy_unavailable"):
        await forwarder._revalidate_replay_policy()


@pytest.mark.asyncio
async def test_actual_replay_path_revalidates_before_requeue(monkeypatch):
    forwarder = SIEMForwarder()
    forwarder.configure_failure_policy(FailurePolicyRegistry({}))
    row = SimpleNamespace(
        event_id="evt_live_replay",
        tenant_id="tenant_replay",
        payload=forwarder._seal_payload(
            {"event_id": "evt_live_replay", "tenant_id": "tenant_replay"},
            tenant_id="tenant_replay",
            event_id="evt_live_replay",
        ),
        delivery_metadata={},
        attempt_count=1,
        conversation_id=None,
        status="dead_letter",
        next_attempt_at=None,
        lease_owner="worker",
        lease_expires_at=None,
        last_error="failed",
        updated_at=None,
    )

    class Result:
        def scalar_one_or_none(self):
            return row

    class FakeDB:
        async def execute(self, statement):
            return Result()

    checked = AsyncMock()
    monkeypatch.setattr(forwarder, "_revalidate_replay_policy", checked)
    monkeypatch.setattr(forwarder, "_ensure_queue_capacity", AsyncMock())
    monkeypatch.setattr("backend.services.siem_forwarder.append_tenant_audit_event", AsyncMock())
    replayed = await forwarder.replay_dead_letter_event(
        FakeDB(), tenant_id="tenant_replay", event_id="evt_live_replay", actor_id="analyst"
    )
    assert replayed is row
    checked.assert_awaited_once()


@pytest.mark.asyncio
async def test_admin_replay_endpoint_uses_the_revalidated_service_path(monkeypatch):
    service_call = AsyncMock(return_value=SimpleNamespace(event_id="evt_endpoint", status="pending"))
    rate_call = AsyncMock(return_value=SimpleNamespace(allowed=True, reason="allowed"))
    monkeypatch.setattr("backend.routers.admin.siem_forwarder.replay_dead_letter_event", service_call)
    monkeypatch.setattr("backend.routers.admin.redis_manager.rate_limit_decision", rate_call)
    identity = RoleContext(
        analyst_id="admin_a",
        email="admin@example.test",
        roles=["ADMIN"],
        permissions={"*"},
        tenant_id="tenant_replay",
    )
    class FakeDB:
        async def commit(self):
            return None

    result = await replay_siem_dead_letter_event(
        "evt_endpoint", identity=identity, db=FakeDB()
    )
    assert result == {"success": True, "event_id": "evt_endpoint", "status": "pending"}
    service_call.assert_awaited_once()


def test_new_outbox_payload_is_authenticated_and_not_plaintext():
    forwarder = SIEMForwarder()
    payload = {"event_id": "evt_encrypted", "tenant_id": "tenant_replay", "secret": "must-not-be-stored"}
    envelope = forwarder._seal_payload(payload, tenant_id="tenant_replay", event_id="evt_encrypted")
    assert envelope["algorithm"] == "AES-256-GCM"
    assert "must-not-be-stored" not in repr(envelope)
    assert forwarder._open_payload(
        envelope, tenant_id="tenant_replay", event_id="evt_encrypted"
    ) == payload
