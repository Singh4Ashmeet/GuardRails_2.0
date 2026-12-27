"""
Graceful LLM circuit breaker with deterministic fallbacks.
"""
from __future__ import annotations

import logging
import inspect
import time
from threading import Lock

from backend.core.logging_utils import log_event
from backend.core.metrics import runtime_metrics
from backend.pipeline.llm_classifier import LLMClassifier, LLMResult
from backend.pipeline.preprocessor import ProcessedMessage
from backend.pipeline.signal_extractor import SignalResult
from backend.services.metric_collector import metric_collector
from config.settings import settings

logger = logging.getLogger(__name__)


class LLMCircuitBreaker:
    """Fail safe when the LLM transport becomes unhealthy."""

    def __init__(self) -> None:
        self._lock = Lock()
        self.state = "CLOSED"
        self.failure_count = 0
        self.consecutive_slow = 0
        self.opened_at = 0.0

    def reset(self) -> None:
        with self._lock:
            self.state = "CLOSED"
            self.failure_count = 0
            self.consecutive_slow = 0
            self.opened_at = 0.0

    def _fallback(self, error_code: str) -> LLMResult:
        runtime_metrics.record_llm_status(error_code)
        metric_collector.record_llm_fallback()
        return LLMResult(
            score=50,
            verdict="ESCALATE",
            confidence=0.0,
            latency_ms=0,
            parse_error=error_code,
            rationale="LLM circuit breaker is open; deterministic fallback engaged.",
        )

    def _record_success(self) -> None:
        with self._lock:
            self.state = "CLOSED"
            self.failure_count = 0
            self.consecutive_slow = 0

    def _record_failure(self, *, slow: bool = False) -> None:
        with self._lock:
            self.failure_count += 1
            self.consecutive_slow = self.consecutive_slow + 1 if slow else 0
            if (
                self.failure_count >= settings.CIRCUIT_BREAKER_FAILURE_THRESHOLD
                or self.consecutive_slow >= 3
            ):
                self.state = "OPEN"
                self.opened_at = time.monotonic()
                runtime_metrics.increment("llm_circuit_open_count")

    def _should_short_circuit(self) -> bool:
        if not settings.CIRCUIT_BREAKER_ENABLED:
            return False
        with self._lock:
            if self.state != "OPEN":
                return False
            if time.monotonic() - self.opened_at >= settings.CIRCUIT_BREAKER_RECOVERY_SECONDS:
                self.state = "HALF_OPEN"
                return False
            return True

    async def classify(
        self,
        classifier: LLMClassifier,
        processed: ProcessedMessage,
        signals: SignalResult,
        *,
        runtime_config: object | None = None,
    ) -> LLMResult:
        """Call the LLM if healthy, otherwise return a safe fallback."""
        if self._should_short_circuit():
            log_event(logger, logging.WARNING, "llm_circuit_short_circuit", state="OPEN")
            return self._fallback("LLM_CIRCUIT_OPEN")

        start = time.perf_counter()
        classifier_kwargs: dict[str, object] = {}
        try:
            if "runtime_config" in inspect.signature(classifier.classify).parameters:
                classifier_kwargs["runtime_config"] = runtime_config
        except (TypeError, ValueError):
            pass
        result = await classifier.classify(processed, signals, **classifier_kwargs)
        latency_ms = int((time.perf_counter() - start) * 1000)
        result.latency_ms = max(result.latency_ms, latency_ms)

        if result.parse_error:
            self._record_failure(slow=False)
            log_event(
                logger,
                logging.WARNING,
                "llm_circuit_failure",
                state=self.state,
                error=result.parse_error,
            )
            return result

        if latency_ms >= settings.CIRCUIT_BREAKER_LATENCY_THRESHOLD_MS:
            self._record_failure(slow=True)
            log_event(
                logger,
                logging.WARNING,
                "llm_circuit_slow_call",
                state=self.state,
                latency_ms=latency_ms,
            )
        else:
            self._record_success()

        if self.state == "HALF_OPEN" and result.parse_error is None:
            self._record_success()
        return result


llm_circuit_breaker = LLMCircuitBreaker()
