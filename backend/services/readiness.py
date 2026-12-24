"""Bounded dependency health and policy-aware application readiness."""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from typing import Awaitable, Callable

from sqlalchemy import text
import httpx

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.services.failure_policy_registry import FailurePolicyRegistry
from config.settings import settings

logger = logging.getLogger(__name__)


class DependencyState(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class DependencyDegraded(RuntimeError):
    """A bounded health probe completed but crossed its warning threshold."""


@dataclass(frozen=True, slots=True)
class DependencySpec:
    name: str
    policy_name: str
    mandatory: bool
    check: Callable[[], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class DependencyResult:
    name: str
    state: DependencyState
    mandatory: bool
    policy_mode: str
    reason: str
    checked_at: str | None
    age_seconds: float | None
    duration_ms: int | None


@dataclass(frozen=True, slots=True)
class ReadinessReport:
    ready: bool
    reason: str
    policy_state: str
    dependencies: tuple[DependencyResult, ...]
    generated_at: str


class DependencyHealthManager:
    """Single-flight, bounded, process-local health state.

    Readiness is intentionally process-local. PostgreSQL-backed policy state is
    shared by the durable registry, but dependency observations are not claimed
    to represent another worker or node.
    """

    def __init__(
        self,
        *,
        timeout_seconds: float = 2.0,
        max_age_seconds: float = 5.0,
        refresh_interval_seconds: float = 1.0,
        local_environment: bool = True,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.max_age_seconds = max_age_seconds
        self.refresh_interval_seconds = refresh_interval_seconds
        self.local_environment = local_environment
        self._refresh_lock = asyncio.Lock()
        self._results: dict[str, DependencyResult] = {}
        self._last_refresh = 0.0
        self._startup_complete = False
        self._shutting_down = False
        self._policy_state = "uninitialized"
        self._policy_registry: object | None = None

    def configure_policy(
        self,
        registry: object | None,
        *,
        state: str,
    ) -> None:
        self._policy_registry = registry
        self._policy_state = state

    def mark_startup_complete(self) -> None:
        self._startup_complete = True

    def begin_shutdown(self) -> None:
        self._shutting_down = True
        self._startup_complete = False

    @property
    def startup_complete(self) -> bool:
        return self._startup_complete

    async def refresh(self, specs: tuple[DependencySpec, ...], *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and self._results and now - self._last_refresh < self.refresh_interval_seconds:
            return
        async with self._refresh_lock:
            now = time.monotonic()
            if not force and self._results and now - self._last_refresh < self.refresh_interval_seconds:
                return
            checks = [self._check(spec) for spec in specs]
            checked = await asyncio.gather(*checks)
            previous = self._results
            self._results = {item.name: item for item in checked}
            self._last_refresh = time.monotonic()
            for item in checked:
                old = previous.get(item.name)
                if old is None or old.state != item.state:
                    runtime_metrics.increment(f"dependency_{item.name}_{item.state.value}")
                    log_event(
                        logger,
                        logging.INFO if item.state == DependencyState.HEALTHY else logging.WARNING,
                        "dependency_state_changed",
                        dependency=item.name,
                        state=item.state.value,
                        reason=item.reason,
                    )

    async def _check(self, spec: DependencySpec) -> DependencyResult:
        started = time.perf_counter()
        checked_at = datetime.now(timezone.utc)
        try:
            await asyncio.wait_for(spec.check(), timeout=self.timeout_seconds)
            state = DependencyState.HEALTHY
            reason = "ok"
        except asyncio.TimeoutError:
            state = DependencyState.UNAVAILABLE
            reason = "timeout"
            runtime_metrics.increment("dependency_check_timeouts")
        except DependencyDegraded as exc:
            state = DependencyState.DEGRADED
            reason = str(exc) or "degraded"
        except Exception as exc:
            state = DependencyState.UNAVAILABLE
            reason = _safe_reason(exc)
            runtime_metrics.increment("dependency_check_failures")
            log_event(
                logger,
                logging.ERROR,
                "dependency_check_failed",
                dependency=spec.name,
                error_type=type(exc).__name__,
                reason=reason,
                is_programming_error=isinstance(exc, (NameError, AttributeError, TypeError, ImportError)),
            )
        duration_ms = int((time.perf_counter() - started) * 1000)
        policy_mode = self._policy_mode(spec.policy_name)
        return DependencyResult(
            name=spec.name,
            state=state,
            mandatory=spec.mandatory,
            policy_mode=policy_mode,
            reason=reason,
            checked_at=checked_at.isoformat(),
            age_seconds=0.0,
            duration_ms=duration_ms,
        )

    def _policy_mode(self, dependency: str) -> str:
        if self._policy_registry is None:
            return "FAIL_CLOSED"
        return str(getattr(self._policy_registry, "rule")(dependency).get("mode", "FAIL_CLOSED"))

    def report(self) -> ReadinessReport:
        now = time.monotonic()
        results: list[DependencyResult] = []
        for result in self._results.values():
            age = max(0.0, now - self._last_refresh)
            results.append(
                DependencyResult(
                    name=result.name,
                    state=result.state if age <= self.max_age_seconds else DependencyState.UNKNOWN,
                    mandatory=result.mandatory,
                    policy_mode=result.policy_mode,
                    reason=(result.reason if age <= self.max_age_seconds else "stale"),
                    checked_at=result.checked_at,
                    age_seconds=round(age, 3),
                    duration_ms=result.duration_ms,
                )
            )

        if self._shutting_down:
            reason = "shutting_down"
        elif not self._startup_complete:
            reason = "startup_incomplete"
        elif self._policy_state not in {"recovered", "baseline_local"}:
            reason = "policy_registry_unavailable"
        elif not results:
            reason = "dependency_checks_unavailable"
        elif any(
            item.mandatory and item.state in {
                DependencyState.UNAVAILABLE,
                DependencyState.UNKNOWN,
            }
            for item in results
        ):
            reason = "mandatory_dependency_unavailable"
        else:
            reason = "ok"
        return ReadinessReport(
            ready=reason == "ok",
            reason=reason,
            policy_state=self._policy_state,
            dependencies=tuple(sorted(results, key=lambda item: item.name)),
            generated_at=datetime.now(timezone.utc).isoformat(),
        )


def _safe_reason(exc: Exception) -> str:
    name = type(exc).__name__.lower()
    if "connect" in name:
        return "connection_error"
    if "timeout" in name:
        return "timeout"
    return "check_failed"


async def check_sqlalchemy(session_factory) -> None:
    async with session_factory() as session:
        await session.execute(text("SELECT 1"))


def _is_permission_denied(exc: Exception) -> bool:
    """Return True when a database probe failed due to missing SQL privileges."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        sqlstate = getattr(cur, "sqlstate", None) or getattr(cur, "pgcode", None)
        if sqlstate == "42501":
            return True
        name = type(cur).__name__.lower()
        msg = str(cur).lower()
        if "insufficientprivilege" in name or "permission denied" in msg:
            return True
        cur = getattr(cur, "orig", None) or cur.__cause__ or cur.__context__
    return False


def _validated_wal_thresholds() -> tuple[int, int]:
    """Validate WAL warning and critical thresholds from runtime settings."""
    warn = getattr(settings, "WAL_CAPACITY_WARN_PERCENT", None)
    critical = getattr(settings, "WAL_CAPACITY_CRITICAL_PERCENT", None)
    if (
        isinstance(warn, bool)
        or isinstance(critical, bool)
        or not isinstance(warn, int)
        or not isinstance(critical, int)
        or warn <= 0
        or critical >= 100
        or warn >= critical
    ):
        log_event(
            logger,
            logging.ERROR,
            "postgresql_wal_settings_invalid",
            warn_type=type(warn).__name__,
            critical_type=type(critical).__name__,
        )
        raise RuntimeError("wal_capacity_settings_invalid")
    return warn, critical


async def check_postgresql_wal(session_factory) -> None:
    """Read WAL directory usage, or fall back to non-superuser WAL LSN checks when denied."""
    warn_percent, critical_percent = _validated_wal_thresholds()
    async with session_factory() as session:
        try:
            result = await session.execute(
                text(
                    """
                    SELECT COALESCE(SUM(size), 0)::bigint AS wal_bytes,
                           pg_catalog.pg_size_bytes(current_setting('max_wal_size'))::bigint AS max_wal_bytes
                    FROM pg_catalog.pg_ls_waldir()
                    """
                )
            )
            wal_bytes, max_wal_bytes = result.one()
        except Exception as exc:
            if not _is_permission_denied(exc):
                raise
            log_event(
                logger,
                logging.WARNING,
                "postgresql_wal_directory_probe_denied",
                error_type=type(exc).__name__,
                fallback="wal_lsn_stat_probe",
                capacity_verified=False,
                operational_verified=True,
                monitoring_requirement="external_provider_wal_and_disk_metrics",
            )
            rollback = getattr(session, "rollback", None)
            if rollback is not None:
                await rollback()
            fb_result = await session.execute(
                text(
                    """
                    SELECT pg_catalog.pg_is_in_recovery() AS in_recovery,
                           pg_catalog.pg_current_wal_lsn()::text AS current_lsn,
                           pg_catalog.pg_size_bytes(current_setting('max_wal_size'))::bigint AS max_wal_bytes,
                           w.wal_records,
                           w.wal_bytes
                    FROM pg_catalog.pg_stat_wal AS w
                    """
                )
            )
            in_recovery, current_lsn, fb_max_wal_bytes, wal_records, fb_wal_bytes = fb_result.one()
            if in_recovery is not False:
                raise RuntimeError("wal_primary_in_recovery")
            if not current_lsn or not str(current_lsn).strip():
                raise RuntimeError("wal_lsn_unavailable")
            if not fb_max_wal_bytes or int(fb_max_wal_bytes) <= 0:
                raise RuntimeError("wal_capacity_unavailable")
            if wal_records is None or fb_wal_bytes is None:
                raise RuntimeError("wal_stat_unavailable")
            # Capacity on disk cannot be measured without pg_ls_waldir() privileges;
            # represent capacity monitoring explicitly as degraded/unverified while
            # confirming WAL is operational.
            raise DependencyDegraded("wal_capacity_unverified_operational_only")

    if not max_wal_bytes or int(max_wal_bytes) <= 0:
        raise RuntimeError("wal_capacity_unavailable")
    usage = (int(wal_bytes) * 100) / int(max_wal_bytes)
    if usage >= critical_percent:
        raise RuntimeError("wal_capacity_critical")
    if usage >= warn_percent:
        raise DependencyDegraded("wal_capacity_warning")


async def check_openbao(base_url: str, ca_cert_path: str | None) -> None:
    """Check OpenBao health over the configured TLS endpoint without credentials."""
    if not base_url.strip() or not ca_cert_path:
        raise RuntimeError("openbao_not_configured")
    async with httpx.AsyncClient(
        base_url=base_url.rstrip("/"),
        verify=ca_cert_path,
        timeout=1.5,
        trust_env=False,
    ) as client:
        response = await client.get("/v1/sys/health")
        if response.status_code not in {200, 429, 472, 473, 501, 503}:
            raise RuntimeError("openbao_unhealthy")
        payload = response.json()
        if not isinstance(payload, dict) or payload.get("sealed") is True:
            raise RuntimeError("openbao_sealed")


def public_report(report: ReadinessReport) -> dict[str, object]:
    """Serialize only safe operational fields for the public readiness endpoint."""
    return {
        "status": "ready" if report.ready else "not_ready",
        "reason": report.reason,
        "policy_state": report.policy_state,
        "generated_at": report.generated_at,
        "dependencies": [
            {
                "name": item.name,
                "state": item.state.value,
                "mandatory": item.mandatory,
                "policy_mode": item.policy_mode,
                "reason": item.reason,
                "age_seconds": item.age_seconds,
            }
            for item in report.dependencies
        ],
    }
