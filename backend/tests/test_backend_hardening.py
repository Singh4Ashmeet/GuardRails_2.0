"""Regression coverage for backend hardening repairs."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

from backend.db.analytics import collect_metrics_payload
from backend.routers.admin import _parse_export_datetime, _validate_export_window
from backend.services.assignment_queue import assignment_queue
from backend.services.redis_manager import RedisManager, SessionStoreUnavailableError


class _ScalarResult:
    def __init__(self, value):
        self.value = value

    def scalar_one_or_none(self):
        return self.value


class _DB:
    def __init__(self, *values):
        self.values = list(values)
        self.executed = []

    async def execute(self, statement):
        self.executed.append(statement)
        return _ScalarResult(self.values.pop(0))


def test_reassign_rejects_target_outside_active_tenant_membership():
    db = _DB(None)

    result = asyncio.run(
        assignment_queue.reassign(
            db,
            assignment_id="assignment-a",
            new_analyst_id="analyst-from-another-tenant",
            tenant_id="tenant-a",
        )
    )

    assert result is None
    # The assignment lookup and mutation must not run after target validation.
    assert len(db.executed) == 1


def test_non_local_redis_manager_never_falls_back_to_process_memory():
    manager = RedisManager("", local_environment=False)

    with pytest.raises(SessionStoreUnavailableError):
        asyncio.run(
            manager.create_session(
                analyst_id="analyst-1",
                email="analyst@example.test",
                roles=["ADMIN"],
                ttl_seconds=60,
            )
        )

    assert manager._memory_sessions == {}


def test_export_inputs_are_rejected_before_unbounded_work():
    with pytest.raises(HTTPException) as invalid:
        _parse_export_datetime("not-a-date", field_name="start_date", default=datetime.now(timezone.utc))
    assert invalid.value.status_code == 422

    now = datetime.now(timezone.utc)
    with pytest.raises(HTTPException) as reversed_window:
        _validate_export_window(now, now.replace(year=now.year - 1))
    assert reversed_window.value.status_code == 422


def test_metrics_failure_response_does_not_expose_driver_details():
    class BrokenSessionContext:
        async def __aenter__(self):
            raise RuntimeError("database password=should-not-escape host=internal")

        async def __aexit__(self, *_args):
            return False

    def broken_factory():
        return BrokenSessionContext()

    payload = asyncio.run(collect_metrics_payload(broken_factory))

    assert payload["error"] == "metrics_unavailable"
    assert "password" not in str(payload)
    assert "internal" not in str(payload)
