import os
import sys
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.core.cache import analysis_cache
from backend.core.metrics import runtime_metrics
from backend.core.queue import alert_queue
from backend.main import app
from backend.security.rate_limiter import rate_limiter
from backend.services.circuit_breaker import llm_circuit_breaker
from backend.services.metric_collector import metric_collector
from backend.services.redis_manager import redis_manager
from config.settings import settings


def _drain_alert_queue() -> None:
    while True:
        try:
            alert_queue.get_nowait()
        except Exception:
            break


@pytest.fixture(autouse=True)
def reset_day2_state(monkeypatch: pytest.MonkeyPatch) -> Generator[None, None, None]:
    original_settings = {
        "API_KEYS": settings.API_KEYS,
        "ENVIRONMENT": settings.ENVIRONMENT,
        "ALLOW_LOCAL_TEST_BYPASS": settings.ALLOW_LOCAL_TEST_BYPASS,
        "RATE_LIMIT_MAX_REQUESTS": settings.RATE_LIMIT_MAX_REQUESTS,
        "RATE_LIMIT_WINDOW_SECONDS": settings.RATE_LIMIT_WINDOW_SECONDS,
    }

    settings.API_KEYS = "test-api-key"
    settings.ENVIRONMENT = "test"
    settings.ALLOW_LOCAL_TEST_BYPASS = False
    settings.RATE_LIMIT_MAX_REQUESTS = 10
    settings.RATE_LIMIT_WINDOW_SECONDS = 10

    analysis_cache.clear()
    rate_limiter.reset()
    runtime_metrics.reset()
    metric_collector.reset()
    llm_circuit_breaker.reset()
    redis_manager.reset_memory()
    monkeypatch.setattr(redis_manager, "_client", None)
    _drain_alert_queue()

    async def noop_init_db() -> None:
        return None

    monkeypatch.setattr("backend.main.init_db", noop_init_db)
    yield

    analysis_cache.clear()
    rate_limiter.reset()
    runtime_metrics.reset()
    metric_collector.reset()
    llm_circuit_breaker.reset()
    redis_manager.reset_memory()
    monkeypatch.setattr(redis_manager, "_client", None)
    _drain_alert_queue()

    for key, value in original_settings.items():
        setattr(settings, key, value)


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    app.dependency_overrides.clear()
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
