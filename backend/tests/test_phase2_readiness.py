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


class _FakeResult:
    def __init__(self, row):
        self._row = row

    def one(self):
        return self._row


class _FakeSession:
    def __init__(self, outcomes):
        self._outcomes = list(outcomes)
        self.rolled_back = False

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def rollback(self):
        self.rolled_back = True

    async def execute(self, _stmt):
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return _FakeResult(outcome)


@pytest.mark.asyncio
async def test_check_postgresql_wal_thresholds_and_success():
    from backend.services.readiness import DependencyDegraded, check_postgresql_wal

    # Healthy below warn threshold (50%)
    await check_postgresql_wal(lambda: _FakeSession([(500, 1000)]))

    # Warning threshold (85%) raises DependencyDegraded
    with pytest.raises(DependencyDegraded, match="wal_capacity_warning"):
        await check_postgresql_wal(lambda: _FakeSession([(850, 1000)]))

    # Critical threshold (96%) raises RuntimeError
    with pytest.raises(RuntimeError, match="wal_capacity_critical"):
        await check_postgresql_wal(lambda: _FakeSession([(960, 1000)]))


@pytest.mark.asyncio
async def test_check_postgresql_wal_invalid_settings_fail_closed(monkeypatch):
    from types import SimpleNamespace
    import backend.services.readiness as readiness_mod

    monkeypatch.setattr(readiness_mod, "settings", SimpleNamespace(WAL_CAPACITY_WARN_PERCENT=0, WAL_CAPACITY_CRITICAL_PERCENT=95))
    with pytest.raises(RuntimeError, match="wal_capacity_settings_invalid"):
        await readiness_mod.check_postgresql_wal(lambda: _FakeSession([(100, 1000)]))

    monkeypatch.setattr(readiness_mod, "settings", SimpleNamespace(WAL_CAPACITY_WARN_PERCENT=95, WAL_CAPACITY_CRITICAL_PERCENT=80))
    with pytest.raises(RuntimeError, match="wal_capacity_settings_invalid"):
        await readiness_mod.check_postgresql_wal(lambda: _FakeSession([(100, 1000)]))

    monkeypatch.setattr(readiness_mod, "settings", SimpleNamespace())
    with pytest.raises(RuntimeError, match="wal_capacity_settings_invalid"):
        await readiness_mod.check_postgresql_wal(lambda: _FakeSession([(100, 1000)]))


@pytest.mark.asyncio
async def test_check_postgresql_wal_permission_denied_supabase_fallback_and_logging(monkeypatch):
    import logging
    import backend.services.readiness as readiness_mod
    from backend.services.readiness import DependencyDegraded, check_postgresql_wal

    class _InsufficientPrivilegeError(Exception):
        sqlstate = "42501"

    events: list[tuple[int, str, dict]] = []
    monkeypatch.setattr(
        readiness_mod,
        "log_event",
        lambda _logger, level, event, **fields: events.append((level, event, fields)),
    )

    session = _FakeSession(
        [
            _InsufficientPrivilegeError("permission denied for function pg_ls_waldir"),
            (False, "0/194AAD0", 1073741824, 25279, 9666414),
        ]
    )
    with pytest.raises(DependencyDegraded, match="wal_capacity_unverified_operational_only"):
        await check_postgresql_wal(lambda: session)
    assert session.rolled_back is True
    assert any(
        level == logging.WARNING
        and event == "postgresql_wal_directory_probe_denied"
        and fields.get("fallback") == "wal_lsn_stat_probe"
        and fields.get("capacity_verified") is False
        and fields.get("operational_verified") is True
        for level, event, fields in events
    )

    # Readiness report explicitly marks postgresql_wal degraded/unverified for capacity
    rep_session = _FakeSession(
        [
            _InsufficientPrivilegeError("permission denied for function pg_ls_waldir"),
            (False, "0/194AAD0", 1073741824, 25279, 9666414),
        ]
    )
    manager = DependencyHealthManager(local_environment=False)
    manager.configure_policy(FailurePolicyRegistry({}), state="recovered")
    await manager.refresh(
        (DependencySpec("postgresql_wal", "postgresql", True, lambda: check_postgresql_wal(lambda: rep_session)),),
        force=True,
    )
    manager.mark_startup_complete()
    pub = public_report(manager.report())
    assert pub["status"] == "ready"
    assert pub["dependencies"][0]["state"] == "degraded"
    assert pub["dependencies"][0]["reason"] == "wal_capacity_unverified_operational_only"

    # If fallback detects standby recovery, it fails closed (UNAVAILABLE)
    recovery_session = _FakeSession(
        [
            _InsufficientPrivilegeError("permission denied for function pg_ls_waldir"),
            (True, "0/194AAD0", 1073741824, 25279, 9666414),
        ]
    )
    with pytest.raises(RuntimeError, match="wal_primary_in_recovery"):
        await check_postgresql_wal(lambda: recovery_session)


@pytest.mark.asyncio
async def test_readiness_distinguishes_programming_error_in_internal_logs(monkeypatch):
    import logging
    import backend.services.readiness as readiness_mod

    events: list[tuple[int, str, dict]] = []
    monkeypatch.setattr(
        readiness_mod,
        "log_event",
        lambda _logger, level, event, **fields: events.append((level, event, fields)),
    )

    async def buggy_probe() -> None:
        raise NameError("settings")

    manager = DependencyHealthManager(local_environment=False)
    manager.configure_policy(FailurePolicyRegistry({}), state="recovered")
    await manager.refresh((DependencySpec("postgresql_wal", "postgresql", True, buggy_probe),), force=True)
    manager.mark_startup_complete()
    report = manager.report()
    assert report.ready is False
    assert public_report(report)["dependencies"][0]["reason"] == "check_failed"
    assert any(
        level == logging.ERROR
        and event == "dependency_check_failed"
        and fields.get("error_type") == "NameError"
        and fields.get("is_programming_error") is True
        for level, event, fields in events
    )
