"""Phase 2 Increment 3 readiness and dependency-health tests."""
from __future__ import annotations

import asyncio
import pytest

from backend.services.failure_policy_registry import FailurePolicyRegistry
from backend.services.readiness import (
    DependencyHealthManager,
    DependencySpec,
    DependencyState,
    public_report,
)


async def _ok() -> None:
    return None


async def _fail() -> None:
    raise ConnectionError("secret-host.example should never be exposed")


@pytest.mark.asyncio
async def test_mandatory_and_optional_dependency_results_are_separate():
    manager = DependencyHealthManager(local_environment=False)
    manager.configure_policy(FailurePolicyRegistry({}), state="recovered")
    await manager.refresh(
        (
            DependencySpec("postgresql", "postgresql", True, _ok),
            DependencySpec("redis", "redis_session_store", False, _fail),
        ),
        force=True,
    )
    manager.mark_startup_complete()
    report = manager.report()
    assert report.ready is True
    assert {item.name: item.state for item in report.dependencies}["redis"] == DependencyState.UNAVAILABLE

    manager = DependencyHealthManager(local_environment=False)
    manager.configure_policy(FailurePolicyRegistry({}), state="recovered")
    await manager.refresh(
        (DependencySpec("postgresql", "postgresql", True, _fail),),
        force=True,
    )
    manager.mark_startup_complete()
    assert manager.report().ready is False


@pytest.mark.asyncio
async def test_policy_unavailable_and_startup_incomplete_fail_closed():
    manager = DependencyHealthManager(local_environment=False)
    await manager.refresh((DependencySpec("postgresql", "postgresql", True, _ok),), force=True)
    assert manager.report().reason == "startup_incomplete"
    manager.mark_startup_complete()
    assert manager.report().reason == "policy_registry_unavailable"


@pytest.mark.asyncio
async def test_timeout_and_stale_results_cannot_appear_healthy():
    async def slow() -> None:
        await asyncio.sleep(0.05)

    manager = DependencyHealthManager(timeout_seconds=0.01, max_age_seconds=0.01)
    manager.configure_policy(FailurePolicyRegistry({}), state="recovered")
    await manager.refresh((DependencySpec("postgresql", "postgresql", True, slow),), force=True)
    manager.mark_startup_complete()
    assert manager.report().dependencies[0].state == DependencyState.UNAVAILABLE

    await manager.refresh((DependencySpec("postgresql", "postgresql", True, _ok),), force=True)
    await asyncio.sleep(0.02)
    assert manager.report().dependencies[0].state == DependencyState.UNKNOWN
    assert manager.report().reason == "mandatory_dependency_unavailable"


@pytest.mark.asyncio
async def test_refresh_is_single_flight_and_shutdown_withdraws_readiness():
    calls = 0
    gate = asyncio.Event()

    async def check() -> None:
        nonlocal calls
        calls += 1
        await gate.wait()

    manager = DependencyHealthManager()
    manager.configure_policy(FailurePolicyRegistry({}), state="recovered")
    first = asyncio.create_task(
        manager.refresh((DependencySpec("postgresql", "postgresql", True, check),), force=True)
    )
    for _ in range(20):
        await asyncio.sleep(0)
        if calls == 1:
            break
    assert calls == 1
    second = asyncio.create_task(
        manager.refresh((DependencySpec("postgresql", "postgresql", True, check),), force=True)
    )
    await asyncio.sleep(0)
    assert calls == 1
    gate.set()
    await asyncio.gather(first, second)
    manager.mark_startup_complete()
    assert manager.report().ready is True
    manager.begin_shutdown()
    assert manager.report().ready is False
    assert manager.report().reason == "shutting_down"


@pytest.mark.asyncio
async def test_public_report_contains_no_raw_exception_or_topology():
    manager = DependencyHealthManager()
    manager.configure_policy(FailurePolicyRegistry({}), state="recovered")
    await manager.refresh((DependencySpec("postgresql", "postgresql", True, _fail),), force=True)
    manager.mark_startup_complete()
    payload = public_report(manager.report())
    serialized = repr(payload)
    assert "secret-host" not in serialized
    assert "ConnectionError" not in serialized
    assert "postgresql" in serialized
    assert "DSN" not in serialized


@pytest.mark.asyncio
async def test_wal_warning_is_degraded_but_wal_critical_is_not_ready():
    from backend.services.readiness import DependencyDegraded

    async def warning() -> None:
        raise DependencyDegraded("wal_capacity_warning")

    manager = DependencyHealthManager()
    manager.configure_policy(FailurePolicyRegistry({}), state="recovered")
    await manager.refresh((DependencySpec("postgresql_wal", "postgresql", True, warning),), force=True)
    manager.mark_startup_complete()
    assert manager.report().ready is True
    assert manager.report().dependencies[0].state == DependencyState.DEGRADED

    async def critical() -> None:
        raise RuntimeError("wal_capacity_critical")

    await manager.refresh((DependencySpec("postgresql_wal", "postgresql", True, critical),), force=True)
    assert manager.report().ready is False


@pytest.mark.asyncio
async def test_initialize_readiness_configures_siem_forwarder(monkeypatch):
    import backend.main as main_mod
    from backend.services.siem_forwarder import siem_forwarder

    configured: list[object | None] = []
    monkeypatch.setattr(main_mod, "_policy_trust_configuration", lambda: ({}, set()))
    monkeypatch.setattr(main_mod.settings, "ENVIRONMENT", "test")
    monkeypatch.setattr(main_mod, "_dependency_specs", lambda: ())
    monkeypatch.setattr(main_mod.redis_manager, "configure_failure_policy", lambda reg: None)
    monkeypatch.setattr(siem_forwarder, "configure_failure_policy", lambda reg: configured.append(reg))

    await main_mod.initialize_readiness()
    assert len(configured) == 1
    assert isinstance(configured[0], FailurePolicyRegistry)
    assert main_mod.siem_forwarder is siem_forwarder
