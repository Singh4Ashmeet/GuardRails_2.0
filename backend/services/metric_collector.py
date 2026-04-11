"""
Day 3 operator metrics collector with dashboard and Prometheus-style output.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock


class MetricCollector:
    """In-memory metrics for the operator console."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._counters: Counter[str] = Counter()
        self._verdict_events: deque[tuple[datetime, str, int]] = deque(maxlen=10000)
        self._resolution_events: deque[tuple[datetime, str, int, bool, bool]] = deque(maxlen=5000)
        self._queue_depth: dict[str, int] = defaultdict(int)

    def record_verdict(self, verdict: str, latency_ms: int) -> None:
        with self._lock:
            self._counters[f"verdict_{verdict.upper()}"] += 1
            self._verdict_events.append((datetime.now(timezone.utc), verdict.upper(), int(latency_ms)))

    def record_llm_fallback(self) -> None:
        with self._lock:
            self._counters["llm_fallbacks"] += 1

    def record_assignment(self, analyst_id: str, *, status: str) -> None:
        with self._lock:
            if status in {"pending", "in_progress"}:
                self._queue_depth[analyst_id] += 1
            elif status == "completed":
                self._queue_depth[analyst_id] = max(0, self._queue_depth.get(analyst_id, 0) - 1)

    def record_resolution(
        self,
        analyst_id: str,
        *,
        resolution_ms: int,
        is_false_positive: bool,
        is_override: bool,
    ) -> None:
        with self._lock:
            self._counters["analyst_decisions"] += 1
            if is_false_positive:
                self._counters["false_positives"] += 1
            if is_override:
                self._counters["analyst_overrides"] += 1
            self._resolution_events.append(
                (
                    datetime.now(timezone.utc),
                    analyst_id,
                    int(resolution_ms),
                    bool(is_false_positive),
                    bool(is_override),
                )
            )

    def snapshot_dashboard(self) -> dict[str, object]:
        now = datetime.now(timezone.utc)
        start = now - timedelta(hours=24)
        bins: dict[str, dict[str, int]] = {}
        latency_values: list[int] = []

        with self._lock:
            verdict_events = list(self._verdict_events)
            resolution_events = list(self._resolution_events)
            counters = dict(self._counters)
            queue_depth = dict(self._queue_depth)

        current = start.replace(minute=(start.minute // 15) * 15, second=0, microsecond=0)
        while current <= now:
            bins[current.isoformat()] = {"PASS": 0, "ESCALATE": 0, "BLOCK": 0}
            current += timedelta(minutes=15)

        for timestamp, verdict, latency_ms in verdict_events:
            if timestamp < start:
                continue
            bucket = timestamp.replace(minute=(timestamp.minute // 15) * 15, second=0, microsecond=0).isoformat()
            bins.setdefault(bucket, {"PASS": 0, "ESCALATE": 0, "BLOCK": 0})
            bins[bucket][verdict] = bins[bucket].get(verdict, 0) + 1
            latency_values.append(latency_ms)

        if latency_values:
            ordered = sorted(latency_values)
            p50 = ordered[int(max(0, len(ordered) * 0.50) - 1)]
            p95 = ordered[int(max(0, len(ordered) * 0.95) - 1)]
            p99 = ordered[int(max(0, len(ordered) * 0.99) - 1)]
            avg_latency = round(sum(ordered) / len(ordered), 1)
        else:
            p50 = p95 = p99 = 0
            avg_latency = 0.0

        total_resolutions = len(resolution_events)
        false_positives = sum(1 for _, _, _, flag, _ in resolution_events if flag)
        overrides = sum(1 for _, _, _, _, override in resolution_events if override)
        analyst_performance: dict[str, dict[str, float]] = defaultdict(
            lambda: {"decisions": 0, "avg_resolution_ms": 0.0, "override_rate": 0.0}
        )
        grouped_resolutions: dict[str, list[tuple[int, bool]]] = defaultdict(list)
        for _, analyst_id, resolution_ms, _, is_override in resolution_events:
            grouped_resolutions[analyst_id].append((resolution_ms, is_override))
        for analyst_id, items in grouped_resolutions.items():
            analyst_performance[analyst_id] = {
                "decisions": len(items),
                "avg_resolution_ms": round(sum(ms for ms, _ in items) / len(items), 1),
                "override_rate": round(sum(1 for _, override in items if override) / len(items), 4),
            }

        return {
            "cards": {
                "pass_count": counters.get("verdict_PASS", 0),
                "escalate_count": counters.get("verdict_ESCALATE", 0),
                "block_count": counters.get("verdict_BLOCK", 0),
                "avg_latency_ms": avg_latency,
            },
            "latency": {
                "p50_ms": p50,
                "p95_ms": p95,
                "p99_ms": p99,
            },
            "timeline_15m": [{"bucket": bucket, **counts} for bucket, counts in sorted(bins.items())],
            "false_positive_rate": round(false_positives / total_resolutions, 4) if total_resolutions else 0.0,
            "override_rate": round(overrides / total_resolutions, 4) if total_resolutions else 0.0,
            "queue_depth": queue_depth,
            "analyst_performance": analyst_performance,
            "llm_fallbacks": counters.get("llm_fallbacks", 0),
        }

    def render_prometheus_text(self) -> str:
        dashboard = self.snapshot_dashboard()
        cards = dashboard["cards"]
        latency = dashboard["latency"]
        lines = [
            "# HELP guardaxis_verdicts_total Total verdicts by type",
            "# TYPE guardaxis_verdicts_total counter",
            f"guardaxis_verdicts_total{{verdict_type=\"PASS\"}} {cards['pass_count']}",
            f"guardaxis_verdicts_total{{verdict_type=\"ESCALATE\"}} {cards['escalate_count']}",
            f"guardaxis_verdicts_total{{verdict_type=\"BLOCK\"}} {cards['block_count']}",
            "# HELP guardaxis_analysis_latency_ms Analysis latency summary",
            "# TYPE guardaxis_analysis_latency_ms gauge",
            f"guardaxis_analysis_latency_ms{{quantile=\"0.50\"}} {latency['p50_ms']}",
            f"guardaxis_analysis_latency_ms{{quantile=\"0.95\"}} {latency['p95_ms']}",
            f"guardaxis_analysis_latency_ms{{quantile=\"0.99\"}} {latency['p99_ms']}",
            "# HELP guardaxis_false_positive_rate False positive rate",
            "# TYPE guardaxis_false_positive_rate gauge",
            f"guardaxis_false_positive_rate {dashboard['false_positive_rate']}",
            "# HELP guardaxis_llm_fallbacks_total LLM fallback count",
            "# TYPE guardaxis_llm_fallbacks_total counter",
            f"guardaxis_llm_fallbacks_total {dashboard['llm_fallbacks']}",
        ]
        for analyst_id, depth in dashboard["queue_depth"].items():
            lines.append(f"guardaxis_analyst_queue_depth{{analyst_id=\"{analyst_id}\"}} {depth}")
        return "\n".join(lines) + "\n"

    def reset(self) -> None:
        with self._lock:
            self._counters.clear()
            self._verdict_events.clear()
            self._resolution_events.clear()
            self._queue_depth.clear()


metric_collector = MetricCollector()
