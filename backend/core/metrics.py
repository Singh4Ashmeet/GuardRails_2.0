"""
In-memory runtime metrics for Day 2 observability.
"""
from __future__ import annotations

from collections import Counter, deque
from datetime import datetime, timezone
from threading import Lock


class RuntimeMetrics:
    """Thread-safe in-memory counters and lightweight latency sampling."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._counters: Counter[str] = Counter()
        self._latencies: deque[int] = deque(maxlen=2048)
        self.started_at = datetime.now(timezone.utc)

    def increment(self, metric_name: str, amount: int = 1) -> None:
        """Increment a named counter."""
        with self._lock:
            self._counters[metric_name] += amount

    def observe_latency(self, latency_ms: int) -> None:
        """Store a bounded latency sample for runtime inspection."""
        with self._lock:
            self._latencies.append(int(latency_ms))

    def record_llm_status(self, status: str) -> None:
        """Track high-level LLM failure modes."""
        status_key = status.lower().replace(" ", "_")
        self.increment(f"llm_status_{status_key}")

    def snapshot(self) -> dict[str, object]:
        """Return runtime counters and derived rates."""
        with self._lock:
            counters = dict(self._counters)
            latencies = list(self._latencies)

        cache_hits = counters.get("cache_hits", 0)
        cache_misses = counters.get("cache_misses", 0)
        cache_total = cache_hits + cache_misses

        return {
            "started_at": self.started_at.isoformat(),
            "uptime_seconds": int(
                (datetime.now(timezone.utc) - self.started_at).total_seconds()
            ),
            "requests_total": counters.get("requests_total", 0),
            "analysis_requests_total": counters.get("analysis_requests_total", 0),
            "cache_hits": cache_hits,
            "cache_misses": cache_misses,
            "cache_hit_rate": round(cache_hits / cache_total, 4) if cache_total else 0.0,
            "api_key_failures": counters.get("api_key_failures", 0),
            "session_validations": counters.get("session_validations", 0),
            "session_failures": counters.get("session_failures", 0),
            "rate_limit_hits": counters.get("rate_limit_hits", 0),
            "db_failures": counters.get("db_failures", 0),
            "audit_failures": counters.get("audit_failures", 0),
            "siem_forwarded": counters.get("siem_forwarded", 0),
            "siem_failed": counters.get("siem_failed", 0),
            "llm_circuit_open_count": counters.get("llm_circuit_open_count", 0),
            "llm_timeouts": counters.get("llm_status_llm_timeout", 0),
            "llm_unavailable": counters.get("llm_status_ollama_unavailable", 0),
            "llm_invalid_responses": counters.get("llm_status_llm_invalid_json", 0)
            + counters.get("llm_status_llm_malformed_verdict", 0)
            + counters.get("llm_status_llm_empty_response", 0),
            "output_redactions": counters.get("output_redactions", 0),
            "output_replacements": counters.get("output_replacements", 0),
            "feedback_candidates": counters.get("feedback_candidates", 0),
            "llm_provider_calls": {
                key.removeprefix("llm_provider_").removesuffix("_calls"): value
                for key, value in counters.items()
                if key.startswith("llm_provider_") and key.endswith("_calls")
            },
            "recent_latency_ms_samples": latencies[-10:],
        }

    def reset(self) -> None:
        """Reset metrics for isolated tests."""
        with self._lock:
            self._counters.clear()
            self._latencies.clear()
            self.started_at = datetime.now(timezone.utc)


runtime_metrics = RuntimeMetrics()
