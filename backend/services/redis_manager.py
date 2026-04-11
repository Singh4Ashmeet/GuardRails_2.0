"""
Redis-backed session and queue helpers with in-memory fallback.
"""
from __future__ import annotations

import json
import logging
import secrets
import time
from collections import deque
from threading import Lock
from typing import Any

from backend.core.logging_utils import log_event
from config.settings import settings

logger = logging.getLogger(__name__)

try:
    import redis.asyncio as redis_asyncio  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - optional dependency
    redis_asyncio = None


class RedisManager:
    """Use Redis when available and silently degrade to in-memory storage."""

    def __init__(self, redis_dsn: str) -> None:
        self.redis_dsn = redis_dsn
        self._lock = Lock()
        self._memory_sessions: dict[str, tuple[float, dict[str, Any]]] = {}
        self._memory_rate_limits: dict[str, tuple[int, int]] = {}
        self._memory_queue: deque[dict[str, Any]] = deque(maxlen=10000)
        self._memory_kv: dict[str, tuple[float, Any]] = {}
        self._client = None
        if redis_asyncio is not None:
            try:
                self._client = redis_asyncio.from_url(redis_dsn, decode_responses=True)
            except Exception:
                self._client = None

    @property
    def is_redis_available(self) -> bool:
        return self._client is not None

    def _cleanup_memory(self) -> None:
        now = time.time()
        for token in [
            token for token, (expires_at, _) in self._memory_sessions.items() if expires_at <= now
        ]:
            self._memory_sessions.pop(token, None)

        for key in [key for key, (expires_at, _) in self._memory_kv.items() if expires_at <= now]:
            self._memory_kv.pop(key, None)

        for key in [
            key for key, (_, window_end) in self._memory_rate_limits.items() if window_end <= int(now)
        ]:
            self._memory_rate_limits.pop(key, None)

    async def create_session(
        self,
        *,
        analyst_id: str,
        email: str,
        roles: list[str],
        ttl_seconds: int | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> str:
        token = secrets.token_urlsafe(32)
        ttl = ttl_seconds or settings.SESSION_TTL_SECONDS
        payload = {
            "analyst_id": analyst_id,
            "email": email,
            "roles": roles,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "created_at": int(time.time()),
        }
        if self._client is not None:
            try:
                await self._client.setex(f"session:{token}", ttl, json.dumps(payload))
                return token
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_session_create_failed", error=type(exc).__name__)

        with self._lock:
            self._cleanup_memory()
            self._memory_sessions[token] = (time.time() + ttl, payload)
        return token

    async def validate_session(self, token: str) -> dict[str, Any] | None:
        ttl = settings.SESSION_REFRESH_SECONDS
        if self._client is not None:
            try:
                value = await self._client.get(f"session:{token}")
                if not value:
                    return None
                await self._client.expire(f"session:{token}", ttl)
                return json.loads(value)
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_session_validate_failed", error=type(exc).__name__)

        with self._lock:
            self._cleanup_memory()
            item = self._memory_sessions.get(token)
            if item is None:
                return None
            _, payload = item
            self._memory_sessions[token] = (time.time() + ttl, payload)
            return dict(payload)

    async def revoke_session(self, token: str) -> None:
        if self._client is not None:
            try:
                await self._client.delete(f"session:{token}")
                return
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_session_revoke_failed", error=type(exc).__name__)

        with self._lock:
            self._memory_sessions.pop(token, None)

    async def rate_limit(self, identifier: str, action: str, max_per_minute: int) -> bool:
        window_key = f"ratelimit:{identifier}:{action}:{int(time.time() // 60)}"
        if self._client is not None:
            try:
                count = await self._client.incr(window_key)
                if count == 1:
                    await self._client.expire(window_key, 60)
                return int(count) <= max_per_minute
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_rate_limit_failed", error=type(exc).__name__)

        with self._lock:
            self._cleanup_memory()
            count, window_end = self._memory_rate_limits.get(window_key, (0, int(time.time()) + 60))
            count += 1
            self._memory_rate_limits[window_key] = (count, window_end)
            return count <= max_per_minute

    async def enqueue_siem_event(self, event: dict[str, Any]) -> None:
        if self._client is not None:
            try:
                await self._client.rpush("siem:events", json.dumps(event))
                return
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_siem_enqueue_failed", error=type(exc).__name__)

        with self._lock:
            self._memory_queue.append(event)

    async def drain_siem_events(self, batch_size: int) -> list[dict[str, Any]]:
        if self._client is not None:
            try:
                events: list[dict[str, Any]] = []
                for _ in range(batch_size):
                    value = await self._client.lpop("siem:events")
                    if value is None:
                        break
                    events.append(json.loads(value))
                return events
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_siem_drain_failed", error=type(exc).__name__)

        with self._lock:
            events: list[dict[str, Any]] = []
            while self._memory_queue and len(events) < batch_size:
                events.append(self._memory_queue.popleft())
            return events

    async def set_json(self, key: str, value: dict[str, Any], ttl_seconds: int) -> None:
        if self._client is not None:
            try:
                await self._client.setex(key, ttl_seconds, json.dumps(value))
                return
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_set_json_failed", error=type(exc).__name__)

        with self._lock:
            self._cleanup_memory()
            self._memory_kv[key] = (time.time() + ttl_seconds, value)

    async def get_json(self, key: str) -> dict[str, Any] | None:
        if self._client is not None:
            try:
                value = await self._client.get(key)
                return json.loads(value) if value else None
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_get_json_failed", error=type(exc).__name__)

        with self._lock:
            self._cleanup_memory()
            item = self._memory_kv.get(key)
            if item is None:
                return None
            return dict(item[1])

    def reset_memory(self) -> None:
        """Reset local fallback state for isolated tests."""
        with self._lock:
            self._memory_sessions.clear()
            self._memory_rate_limits.clear()
            self._memory_queue.clear()
            self._memory_kv.clear()


redis_manager = RedisManager(settings.REDIS_DSN)
