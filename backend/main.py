"""
GuardAxis API entry point.
"""
from __future__ import annotations

import asyncio
import inspect
import logging
import os
import re
import shlex
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from sqlalchemy import text
from sqlalchemy.engine import make_url

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.core.queue import alert_queue as shared_alert_queue
from backend.core.request_context import reset_request_context, set_request_context
from backend.db.analytics import collect_metrics_payload
from backend.db.database import async_session_factory, init_db
from backend.middleware.auth import require_human_operator_identity
from backend.middleware.encryption import EncryptionMiddleware
from backend.middleware.rbac import RoleContext, require_permission
from backend.pipeline.llm_classifier import LLMClassifier
from backend.routers.admin import router as admin_router
from backend.routers.alerts import router as alerts_router
from backend.routers.analyze import router as analyze_router
from backend.routers.analyze import SIGNAL_EXTRACTOR
from backend.routers.analyst import router as analyst_router
from backend.routers.auth import compat_router as auth_compat_router
from backend.routers.auth import router as auth_router
from backend.routers.control_plane import router as control_plane_router
from backend.routers.conversation import router as conversation_router
from backend.routers.events import router as events_router
from backend.routers.demo import router as demo_router
from backend.routers.applications import router as applications_router
from backend.routers.policy import router as policy_router
from backend.services.metric_collector import metric_collector
from backend.services.redis_manager import redis_manager
from backend.services.siem_forwarder import siem_forwarder
from backend.services.failure_policy_registry import DurableFailurePolicyRegistry, FailurePolicyRegistry
from backend.services.failure_policy_tooling import parse_trusted_keys_env
from backend.services.policy_runtime import policy_runtime
from backend.services.readiness import (
    DependencyHealthManager,
    DependencySpec,
    check_openbao,
    check_postgresql_wal,
    check_sqlalchemy,
    public_report,
)
from config.settings import settings

logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    handlers=[logging.StreamHandler()],
)

logger = logging.getLogger(__name__)
alert_queue: asyncio.Queue = shared_alert_queue
readiness_manager = DependencyHealthManager(
    timeout_seconds=settings.HEALTH_CHECK_TIMEOUT_SECONDS,
    max_age_seconds=settings.HEALTH_CACHE_MAX_AGE_SECONDS,
    refresh_interval_seconds=settings.HEALTH_REFRESH_INTERVAL_SECONDS,
    local_environment=settings.is_local_env,
)


def _policy_trust_configuration() -> tuple[dict[str, object], set[str]]:
    try:
        trusted = parse_trusted_keys_env(settings.FAILURE_POLICY_TRUSTED_KEYS)
    except Exception as exc:
        raise RuntimeError("Invalid failure-policy trusted-key configuration.") from exc
    revoked = {item.strip() for item in settings.FAILURE_POLICY_REVOKED_KEYS.split(",") if item.strip()}
    return trusted, revoked


def _dependency_specs() -> tuple[DependencySpec, ...]:
    async def check_enforcement_configuration() -> None:
        snapshot = policy_runtime.snapshot()
        if (
            not snapshot.enforcement_available
            or not snapshot.engine.available
            or not snapshot.engine.rules
            or not SIGNAL_EXTRACTOR.available
            or not SIGNAL_EXTRACTOR.signals
        ):
            raise RuntimeError("enforcement_configuration_unavailable")

    specs = [
        DependencySpec("enforcement_config", "enforcement", True, check_enforcement_configuration),
        DependencySpec("postgresql", "postgresql", True, lambda: check_sqlalchemy(async_session_factory)),
        DependencySpec("postgresql_wal", "postgresql", True, lambda: check_postgresql_wal(async_session_factory)),
    ]
    if settings.REDIS_DSN.strip():
        specs.append(DependencySpec("redis", "redis_session_store", not settings.is_local_env, redis_manager.health_check))
    if settings.OPENBAO_ENABLED:
        specs.append(
            DependencySpec(
                "openbao",
                "openbao_transit",
                True,
                lambda: check_openbao(settings.OPENBAO_BASE_URL, settings.OPENBAO_CA_CERT_PATH),
            )
        )
    return tuple(specs)


async def initialize_readiness() -> None:
    """Recover policy state and perform the first real dependency checks."""
    trusted, revoked = _policy_trust_configuration()
    policy_registry = None
    policy_state = "unavailable"
    if trusted and make_url(settings.DATABASE_URL).drivername.startswith("postgresql"):
        policy_registry = DurableFailurePolicyRegistry(
            async_session_factory,
            trusted,
            revoked_keys=revoked,
            read_only=True,
            audit_events=False,
        )
        recovery = await policy_registry.recover()
        policy_state = "recovered" if recovery.recovered else "baseline"
    elif settings.is_local_env and not trusted:
        policy_registry = FailurePolicyRegistry({}, revoked_keys=revoked)
        policy_state = "baseline_local"
    readiness_manager.configure_policy(policy_registry, state=policy_state)
    redis_manager.configure_failure_policy(policy_registry)
    siem_forwarder.configure_failure_policy(policy_registry)
    await readiness_manager.refresh(_dependency_specs(), force=True)
    readiness_manager.mark_startup_complete()


def _ensure_metrics_shape(payload: dict[str, object]) -> dict[str, object]:
    """Keep metrics payload shape stable for dashboards and tests."""
    runtime = payload.setdefault("runtime", runtime_metrics.snapshot())
    if not isinstance(runtime, dict):
        runtime = runtime_metrics.snapshot()
        payload["runtime"] = runtime
    payload.setdefault(
        "guardrails",
        {
            "output_redactions": runtime.get("output_redactions", 0),
            "output_replacements": runtime.get("output_replacements", 0),
            "feedback_candidates": runtime.get("feedback_candidates", 0),
            "llm_provider_calls": runtime.get("llm_provider_calls", {}),
        },
    )
    return payload


def _parse_positive_worker_count(raw_value: str, source_name: str) -> int:
    try:
        workers = int(raw_value)
    except ValueError as exc:
        raise RuntimeError(f"Invalid {source_name} value: {raw_value!r}.") from exc
    if workers <= 0:
        raise RuntimeError(f"Invalid {source_name} value: {workers}; worker count must be >= 1.")
    return workers


def _detect_configured_workers() -> int:
    """
    Inspect supported worker configuration environment variables.

    Limitation: process managers invoked with direct CLI flags (e.g. `uvicorn --workers 4`)
    without `WEB_CONCURRENCY`, `UVICORN_WORKERS`, or `GUNICORN_CMD_ARGS` do not expose
    worker count in `os.environ`; for file-backed SQLite, `lifespan` additionally acquires
    an exclusive OS process lock so a second worker fails closed at startup.
    """
    max_workers = 1
    for env_name in ("WEB_CONCURRENCY", "UVICORN_WORKERS"):
        raw = os.environ.get(env_name, "").strip()
        if raw:
            max_workers = max(max_workers, _parse_positive_worker_count(raw, env_name))

    gunicorn_args = os.environ.get("GUNICORN_CMD_ARGS", "").strip()
    if gunicorn_args:
        try:
            tokens = shlex.split(gunicorn_args)
        except ValueError as exc:
            raise RuntimeError("Invalid GUNICORN_CMD_ARGS value.") from exc
        idx = 0
        while idx < len(tokens):
            token = tokens[idx]
            if token in ("-w", "--workers") and idx + 1 < len(tokens):
                max_workers = max(
                    max_workers,
                    _parse_positive_worker_count(tokens[idx + 1], "GUNICORN_CMD_ARGS"),
                )
                idx += 2
                continue
            match = re.match(r"^(?:--workers=|-w)(\S+)$", token)
            if match:
                max_workers = max(
                    max_workers,
                    _parse_positive_worker_count(match.group(1), "GUNICORN_CMD_ARGS"),
                )
            idx += 1

    return max_workers


def _acquire_sqlite_process_lock(db_url) -> object | None:
    """Acquire a non-blocking exclusive OS lock for file-backed SQLite deployments."""
    db_path = db_url.database
    if not db_path or db_path == ":memory:":
        return None
    lock_path = Path(db_path).expanduser().resolve().with_suffix(".guardaxis.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "a+", encoding="utf-8")
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        handle.close()
        raise RuntimeError(
            "Multi-worker SQLite deployments are unsafe and prohibited; use PostgreSQL."
        ) from exc
    return handle


def _release_sqlite_process_lock(handle: object | None) -> None:
    if handle is None:
        return
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        handle.close()


def validate_runtime_safety() -> None:
    """Enforce Phase 1.2 startup security and concurrency guards."""
    db_url = make_url(settings.DATABASE_URL)
    workers = _detect_configured_workers()
    if db_url.drivername.startswith("sqlite"):
        if workers > 1:
            raise RuntimeError(
                "Multi-worker SQLite deployments are unsafe and prohibited; use PostgreSQL."
            )
        if not settings.is_local_env:
            raise RuntimeError(
                "SQLite is restricted to local/development/test environments; use PostgreSQL."
            )
    if not settings.is_local_env:
        if not settings.REDIS_DSN.strip() or not redis_manager.is_redis_available:
            raise RuntimeError(
                "Redis/Valkey session store must be configured and available in non-local environments."
            )


_RLS_REQUIRED_TABLES = (
    "applications",
    "application_api_keys",
    "organization_memberships",
    "user_roles",
    "analyst_sessions",
    "conversations",
    "messages",
    "audit_log",
    "analyst_actions",
    "conversation_assignments",
    "audit_events",
    "siem_outbox",
)


async def verify_postgres_rls_invariants(session_factory=async_session_factory) -> None:
    """Verify PostgreSQL runtime role restrictions, FORCE RLS, and SECURITY DEFINER invariants."""
    db_url = make_url(settings.DATABASE_URL)
    if not db_url.drivername.startswith("postgresql"):
        return

    async with session_factory() as session:
        role_row = (
            await session.execute(
                text("SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            )
        ).one()
        current_role, is_super, has_bypassrls = str(role_row[0]), bool(role_row[1]), bool(role_row[2])
        if is_super or has_bypassrls:
            raise RuntimeError(
                f"Runtime database role {current_role!r} must not be superuser or have BYPASSRLS."
            )

        owned_tables = (
            await session.execute(
                text(
                    "SELECT tablename FROM pg_tables "
                    "WHERE schemaname = 'public' AND tablename = ANY(:tables) AND tableowner = :role"
                ),
                {"tables": list(_RLS_REQUIRED_TABLES), "role": current_role},
            )
        ).scalars().all()
        if owned_tables:
            raise RuntimeError(
                f"Runtime role {current_role!r} must not own tenant tables: {list(owned_tables)}"
            )

        rls_rows = (
            await session.execute(
                text(
                    "SELECT relname, relrowsecurity, relforcerowsecurity "
                    "FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = 'public' AND relname = ANY(:tables)"
                ),
                {"tables": list(_RLS_REQUIRED_TABLES)},
            )
        ).fetchall()
        rls_map = {str(r[0]): (bool(r[1]), bool(r[2])) for r in rls_rows}
        for table in _RLS_REQUIRED_TABLES:
            if table == "siem_outbox" and table not in rls_map:
                continue
            enabled, forced = rls_map.get(table, (False, False))
            if not (enabled and forced):
                raise RuntimeError(f"RLS ENABLE + FORCE not active on public.{table}.")

        fn_rows = (
            await session.execute(
                text(
                    "SELECT p.proname, p.prosecdef, r.rolname, r.rolcanlogin, r.rolsuper, r.rolbypassrls, "
                    "has_function_privilege('public', p.oid, 'EXECUTE') "
                    "FROM pg_proc p "
                    "JOIN pg_namespace n ON n.oid = p.pronamespace "
                    "JOIN pg_roles r ON r.oid = p.proowner "
                    "WHERE n.nspname = 'public' "
                    "AND p.proname = ANY(ARRAY['fn_resolve_login_principal', 'fn_resolve_api_key_principal'])"
                )
            )
        ).fetchall()
        if len(fn_rows) != 2:
            raise RuntimeError("Required SECURITY DEFINER pre-auth lookup functions are missing.")
        for proname, prosecdef, owner, can_login, fn_super, fn_bypass, pub_exec in fn_rows:
            if not prosecdef or owner != "guardaxis_auth_fn_owner" or can_login or fn_super or fn_bypass or pub_exec:
                raise RuntimeError(
                    f"SECURITY DEFINER function {proname!r} failed ownership/privilege verification."
                )


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown hooks."""
    validate_runtime_safety()
    db_url = make_url(settings.DATABASE_URL)
    sqlite_lock = None
    if db_url.drivername.startswith("sqlite") and settings.ENVIRONMENT.strip().lower() != "test":
        sqlite_lock = _acquire_sqlite_process_lock(db_url)
    log_event(logger, logging.INFO, "app_starting", version=settings.APP_VERSION)
    try:
        startup_ok = True
        await init_db()
        log_event(logger, logging.INFO, "database_initialized")
    except Exception as exc:
        startup_ok = False
        runtime_metrics.increment("db_failures")
        log_event(
            logger,
            logging.ERROR,
            "database_initialization_failed",
            error=type(exc).__name__,
        )
    if startup_ok:
        try:
            if db_url.drivername.startswith("postgresql") and not settings.is_local_env:
                await verify_postgres_rls_invariants(async_session_factory)
            await initialize_readiness()
        except Exception as exc:
            startup_ok = False
            runtime_metrics.increment("readiness_startup_failures")
            log_event(
                logger,
                logging.ERROR,
                "readiness_initialization_failed",
                error=type(exc).__name__,
            )
    if not startup_ok:
        readiness_manager.configure_policy(None, state="unavailable")
    try:
        yield
    finally:
        readiness_manager.begin_shutdown()
        await LLMClassifier().close()
        _release_sqlite_process_lock(sqlite_lock)
        log_event(logger, logging.INFO, "app_shutting_down")


app = FastAPI(
    title="GuardAxis API",
    version=settings.APP_VERSION,
    description="AI-powered social engineering defense layer for banking chatbots",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(EncryptionMiddleware)

app.include_router(analyze_router)
app.include_router(alerts_router)
app.include_router(analyst_router)
app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(conversation_router)
app.include_router(control_plane_router)
app.include_router(events_router)
app.include_router(demo_router)
app.include_router(applications_router)
app.include_router(policy_router)

app.include_router(analyze_router, prefix="/api")
app.include_router(alerts_router, prefix="/api")
app.include_router(analyst_router, prefix="/api")
app.include_router(auth_router, prefix="/api")
app.include_router(auth_compat_router, prefix="/api")
app.include_router(admin_router, prefix="/api")
app.include_router(conversation_router, prefix="/api")
app.include_router(control_plane_router, prefix="/api")
app.include_router(events_router, prefix="/api")
app.include_router(demo_router, prefix="/api")
app.include_router(applications_router, prefix="/api")
app.include_router(policy_router, prefix="/api")


_FRONTEND_DIST = Path(__file__).resolve().parents[1] / "frontend" / "dist"
_FRONTEND_ASSETS = _FRONTEND_DIST / "assets"
_FRONTEND_ASSET_NAMES = (
    tuple(sorted(path.name for path in _FRONTEND_ASSETS.iterdir() if path.is_file()))
    if _FRONTEND_ASSETS.is_dir()
    else ()
)
if _FRONTEND_ASSETS.is_dir() and (_FRONTEND_DIST / "index.html").is_file():
    # The API service can serve the production console when Render builds the
    # frontend bundle in the same service. API routes remain registered above.
    app.mount("/assets", StaticFiles(directory=_FRONTEND_ASSETS), name="frontend-assets")


@app.get("/", include_in_schema=False)
async def frontend_index():
    """Serve the operator console when a production frontend bundle is present."""
    index_path = _FRONTEND_DIST / "index.html"
    if index_path.is_file():
        return FileResponse(index_path)
    return JSONResponse({"detail": "Not Found"}, status_code=404)


@app.middleware("http")
async def request_context_middleware(request: Request, call_next):
    """Bind a request ID and emit structured request logs."""
    request_id = request.headers.get(settings.REQUEST_ID_HEADER) or uuid.uuid4().hex[:16]
    tokens = set_request_context(request_id=request_id, route=request.url.path)
    request.state.request_id = request_id
    runtime_metrics.increment("requests_total")
    start = time.perf_counter()

    try:
        response = await call_next(request)
    except Exception as exc:
        latency_ms = int((time.perf_counter() - start) * 1000)
        runtime_metrics.observe_latency(latency_ms)
        log_event(
            logger,
            logging.ERROR,
            "request_failed",
            method=request.method,
            path=request.url.path,
            latency_ms=latency_ms,
            error=type(exc).__name__,
        )
        reset_request_context(tokens)
        raise

    latency_ms = int((time.perf_counter() - start) * 1000)
    runtime_metrics.observe_latency(latency_ms)
    response.headers["X-Request-ID"] = request_id
    log_event(
        logger,
        logging.INFO,
        "request_completed",
        method=request.method,
        path=request.url.path,
        status_code=response.status_code,
        latency_ms=latency_ms,
    )
    reset_request_context(tokens)
    return response


@app.get("/health")
async def health_check():
    """Public health check endpoint."""
    return {
        "status": "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": settings.APP_VERSION,
        "build_commit": settings.build_commit,
        "frontend_assets": list(_FRONTEND_ASSET_NAMES),
    }


@app.get("/health/ready")
async def readiness_check():
    """Policy-aware readiness; safe details only and no credentials/topology."""
    await readiness_manager.refresh(_dependency_specs())
    report = readiness_manager.report()
    payload = public_report(report)
    return JSONResponse(status_code=200 if report.ready else 503, content=payload)


@app.get("/api/health")
async def api_health_check():
    """Public health check endpoint under the /api namespace."""
    return await health_check()


@app.get("/api/health/ready")
async def api_readiness_check():
    return await readiness_check()


@app.get("/metrics")
async def metrics(identity: RoleContext = Depends(require_permission("metrics:read"))):
    """Return the richer Day 2 metrics payload scoped to the caller's tenant/application."""
    if (identity.tenant_id or identity.application_id) and "tenant_id" in inspect.signature(collect_metrics_payload).parameters:
        raw = await collect_metrics_payload(
            async_session_factory,
            tenant_id=identity.tenant_id,
            application_id=identity.application_id,
        )
    else:
        raw = await collect_metrics_payload(async_session_factory)
    return _ensure_metrics_shape(raw)


@app.get("/api/metrics")
async def api_metrics(identity: RoleContext = Depends(require_permission("metrics:read"))):
    """Return metrics under the /api namespace."""
    return await metrics(identity=identity)


@app.get("/metrics/dashboard")
async def metrics_dashboard(identity: RoleContext = Depends(require_permission("metrics:read"))):
    """Return dashboard-shaped metrics for the operator console."""
    payload = await metrics(identity=identity)
    return {
        "time_range": "24h",
        **payload,
        "dashboard": metric_collector.snapshot_dashboard(tenant_id=identity.tenant_id),
    }


@app.get("/api/metrics/dashboard")
async def api_metrics_dashboard(identity: RoleContext = Depends(require_permission("metrics:read"))):
    """Return dashboard-shaped metrics under the /api namespace."""
    return await metrics_dashboard(identity=identity)


@app.get("/metrics/prometheus")
async def prometheus_metrics(identity: RoleContext = Depends(require_permission("metrics:read"))):
    """Return Prometheus-style metrics for operators."""
    return PlainTextResponse(metric_collector.render_prometheus_text(tenant_id=identity.tenant_id))


@app.get("/api/metrics/prometheus")
async def api_prometheus_metrics(identity: RoleContext = Depends(require_permission("metrics:read"))):
    """Return Prometheus-style metrics under the /api namespace."""
    return await prometheus_metrics(identity=identity)


@app.get("/internal/analytics/summary")
async def internal_analytics_summary(
    identity: RoleContext = Depends(require_human_operator_identity),
):
    """Internal analytics alias used by future operator tooling."""
    payload = await metrics(identity=identity)
    payload["mode"] = "internal"
    return payload


@app.get("/api/internal/analytics/summary")
async def api_internal_analytics_summary(
    identity: RoleContext = Depends(require_human_operator_identity),
):
    """Internal analytics alias under the /api namespace."""
    return await internal_analytics_summary(identity=identity)


@app.get("/{frontend_path:path}", include_in_schema=False)
async def frontend_spa_fallback(frontend_path: str):
    """Serve the frontend shell for client-side routes such as /sign-in and /workspace."""
    index_path = _FRONTEND_DIST / "index.html"
    if frontend_path.startswith("api/"):
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    if index_path.is_file():
        return FileResponse(index_path)
    return JSONResponse({"detail": "Not Found"}, status_code=404)
