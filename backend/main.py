"""
GuardAxis API entry point.
"""
from __future__ import annotations

import asyncio
import logging
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.core.queue import alert_queue as shared_alert_queue
from backend.core.request_context import reset_request_context, set_request_context
from backend.db.analytics import collect_metrics_payload
from backend.db.database import async_session_factory, init_db
from backend.middleware.auth import require_operator_identity
from backend.middleware.encryption import EncryptionMiddleware
from backend.pipeline.llm_classifier import LLMClassifier
from backend.routers.admin import router as admin_router
from backend.routers.alerts import router as alerts_router
from backend.routers.analyze import router as analyze_router
from backend.routers.analyst import router as analyst_router
from backend.routers.auth import compat_router as auth_compat_router
from backend.routers.auth import router as auth_router
from backend.routers.conversation import router as conversation_router
from backend.services.metric_collector import metric_collector
from config.settings import settings

logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    handlers=[logging.StreamHandler()],
)

logger = logging.getLogger(__name__)
alert_queue: asyncio.Queue = shared_alert_queue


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


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown hooks."""
    log_event(logger, logging.INFO, "app_starting", version=settings.APP_VERSION)
    try:
        await init_db()
        log_event(logger, logging.INFO, "database_initialized")
    except Exception as exc:
        runtime_metrics.increment("db_failures")
        log_event(
            logger,
            logging.ERROR,
            "database_initialization_failed",
            error=type(exc).__name__,
        )
    yield
    await LLMClassifier().close()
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

app.include_router(analyze_router, prefix="/api")
app.include_router(alerts_router, prefix="/api")
app.include_router(analyst_router, prefix="/api")
app.include_router(auth_router, prefix="/api")
app.include_router(auth_compat_router, prefix="/api")
app.include_router(admin_router, prefix="/api")
app.include_router(conversation_router, prefix="/api")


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
    }


@app.get("/api/health")
async def api_health_check():
    """Public health check endpoint under the /api namespace."""
    return await health_check()


@app.get("/metrics", dependencies=[Depends(require_operator_identity)])
async def metrics():
    """Return the richer Day 2 metrics payload."""
    return _ensure_metrics_shape(await collect_metrics_payload(async_session_factory))


@app.get("/api/metrics", dependencies=[Depends(require_operator_identity)])
async def api_metrics():
    """Return metrics under the /api namespace."""
    return await metrics()


@app.get("/metrics/dashboard", dependencies=[Depends(require_operator_identity)])
async def metrics_dashboard():
    """Return dashboard-shaped metrics for the operator console."""
    payload = _ensure_metrics_shape(await collect_metrics_payload(async_session_factory))
    return {
        "time_range": "24h",
        **payload,
        "dashboard": metric_collector.snapshot_dashboard(),
    }


@app.get("/api/metrics/dashboard", dependencies=[Depends(require_operator_identity)])
async def api_metrics_dashboard():
    """Return dashboard-shaped metrics under the /api namespace."""
    return await metrics_dashboard()


@app.get("/metrics/prometheus", dependencies=[Depends(require_operator_identity)])
async def prometheus_metrics():
    """Return Prometheus-style metrics for operators."""
    return PlainTextResponse(metric_collector.render_prometheus_text())


@app.get("/api/metrics/prometheus", dependencies=[Depends(require_operator_identity)])
async def api_prometheus_metrics():
    """Return Prometheus-style metrics under the /api namespace."""
    return await prometheus_metrics()


@app.get("/internal/analytics/summary", dependencies=[Depends(require_operator_identity)])
async def internal_analytics_summary():
    """Internal analytics alias used by future operator tooling."""
    payload = _ensure_metrics_shape(await collect_metrics_payload(async_session_factory))
    payload["mode"] = "internal"
    return payload


@app.get("/api/internal/analytics/summary", dependencies=[Depends(require_operator_identity)])
async def api_internal_analytics_summary():
    """Internal analytics alias under the /api namespace."""
    return await internal_analytics_summary()
