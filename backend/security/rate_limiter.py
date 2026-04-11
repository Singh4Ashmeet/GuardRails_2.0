"""
Lightweight in-memory rate limiting for Day 2 abuse controls.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from threading import Lock

from config.settings import settings


@dataclass
class RateLimitDecision:
    """Decision returned by the in-memory rate limiter."""

    allowed: bool
    retry_after_seconds: float = 0.0
    scope: str = "ok"


class InMemoryRateLimiter:
    """Per-key sliding-window limiter that can later be swapped for Redis."""

    def __init__(self, max_tracked_keys: int):
        self.max_tracked_keys = max_tracked_keys
        self._buckets: dict[str, deque[float]] = {}
        self._lock = Lock()

    def check(
        self,
        *,
        user_id: str,
        conv_id: str,
        limit: int,
        window_seconds: int,
    ) -> RateLimitDecision:
        """Evaluate both user_id and conv_id against the configured burst limit."""
        now = time.monotonic()
        keys = {
            f"user:{user_id}": "user_id",
            f"conv:{conv_id}": "conv_id",
        }

        with self._lock:
            self._evict_empty(now, window_seconds)
            for bucket_key, scope in keys.items():
                bucket = self._buckets.setdefault(bucket_key, deque())
                while bucket and now - bucket[0] > window_seconds:
                    bucket.popleft()
                if len(bucket) >= limit:
                    retry_after = max(0.0, window_seconds - (now - bucket[0]))
                    return RateLimitDecision(
                        allowed=False,
                        retry_after_seconds=retry_after,
                        scope=scope,
                    )

            for bucket_key in keys:
                bucket = self._buckets.setdefault(bucket_key, deque())
                bucket.append(now)

            while len(self._buckets) > self.max_tracked_keys:
                oldest_key = next(iter(self._buckets))
                self._buckets.pop(oldest_key, None)

        return RateLimitDecision(allowed=True)

    def reset(self) -> None:
        """Reset state for tests."""
        with self._lock:
            self._buckets.clear()

    def _evict_empty(self, now: float, window_seconds: int) -> None:
        """Prune expired buckets during normal checks."""
        empty_keys: list[str] = []
        for key, bucket in self._buckets.items():
            while bucket and now - bucket[0] > window_seconds:
                bucket.popleft()
            if not bucket:
                empty_keys.append(key)

        for key in empty_keys:
            self._buckets.pop(key, None)


rate_limiter = InMemoryRateLimiter(settings.RATE_LIMIT_MAX_TRACKED_KEYS)
