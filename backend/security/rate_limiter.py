"""
Lightweight in-memory rate limiting for Day 2 abuse controls.
"""
from __future__ import annotations

import time
import hashlib
import re
import uuid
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
    limit: int | None = None
    remaining: int | None = None
    reset_after_seconds: float = 0.0
    reason: str = "ok"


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
                        limit=limit,
                        remaining=0,
                        reset_after_seconds=retry_after,
                        reason="limit_exhausted",
                    )

            for bucket_key in keys:
                bucket = self._buckets.setdefault(bucket_key, deque())
                bucket.append(now)

            while len(self._buckets) > self.max_tracked_keys:
                oldest_key = next(iter(self._buckets))
                self._buckets.pop(oldest_key, None)

        return RateLimitDecision(
            allowed=True,
            limit=limit,
            remaining=max(0, limit - max(len(self._buckets[key]) for key in keys)),
            reset_after_seconds=float(window_seconds),
        )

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


class DistributedRateLimiter:
    """Atomic Redis sliding-window limiter used by non-local deployments."""

    _ACTION_RE = re.compile(r"^[a-z][a-z0-9_.:-]{0,31}$")
    _SCRIPT = """
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
local count = tonumber(redis.call('ZCARD', KEYS[1]))
if count >= limit then
  local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')[2]
  local retry = window
  if oldest then retry = math.max(1, window - (now - tonumber(oldest))) end
  redis.call('EXPIRE', KEYS[1], math.ceil(window / 1000) + 1)
  return {0, count, retry}
end
redis.call('ZADD', KEYS[1], now, member)
redis.call('EXPIRE', KEYS[1], math.ceil(window / 1000) + 1)
return {1, count + 1, window}
"""

    def __init__(self, redis_manager) -> None:
        self._redis_manager = redis_manager

    @staticmethod
    def _key(identifier: str, action: str) -> str:
        if not isinstance(identifier, str) or not identifier or len(identifier) > 256:
            raise ValueError("invalid_rate_limit_identifier")
        if not isinstance(action, str) or not DistributedRateLimiter._ACTION_RE.fullmatch(action):
            raise ValueError("invalid_rate_limit_action")
        digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
        return f"guardaxis:ratelimit:v1:{action}:{digest}"

    async def check(
        self,
        *,
        identifier: str,
        action: str,
        limit: int,
        window_seconds: int,
    ) -> RateLimitDecision:
        if limit <= 0 or window_seconds <= 0:
            raise ValueError("rate_limit_parameters_must_be_positive")
        key = self._key(identifier, action)
        client = self._redis_manager._client
        if client is None:
            return RateLimitDecision(
                allowed=False,
                scope="dependency",
                limit=limit,
                remaining=0,
                reason="redis_unavailable",
            )
        now_ms = int(time.time() * 1000)
        try:
            raw = await client.eval(
                self._SCRIPT,
                1,
                key,
                now_ms,
                int(window_seconds * 1000),
                int(limit),
                uuid.uuid4().hex,
            )
            allowed, count, reset_ms = (int(value) for value in raw)
            return RateLimitDecision(
                allowed=bool(allowed),
                retry_after_seconds=(reset_ms / 1000.0 if not allowed else 0.0),
                scope=action,
                limit=limit,
                remaining=max(0, limit - count),
                reset_after_seconds=reset_ms / 1000.0,
                reason="ok" if allowed else "limit_exhausted",
            )
        except Exception as exc:
            from backend.core.logging_utils import log_event
            import logging

            log_event(
                logging.getLogger(__name__),
                logging.WARNING,
                "redis_distributed_rate_limit_failed",
                error=type(exc).__name__,
            )
            return RateLimitDecision(
                allowed=False,
                scope="dependency",
                limit=limit,
                remaining=0,
                reason="redis_unavailable",
            )
