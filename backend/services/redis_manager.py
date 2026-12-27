"""
Redis-backed session and queue helpers with in-memory fallback.
"""
from __future__ import annotations

import hashlib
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


def _hash_session_token(token: str) -> str:
    """Return a SHA-256 hex digest so raw session tokens are never stored."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

try:
    import redis.asyncio as redis_asyncio  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - optional dependency
    redis_asyncio = None


class SessionStoreUnavailableError(RuntimeError):
    """Raised when a configured Redis session store is unreachable or fails."""


class RedisManager:
    """Use Redis when configured, failing closed on runtime errors."""

    def __init__(self, redis_dsn: str, *, local_environment: bool | None = None) -> None:
        self.redis_dsn = redis_dsn
        # A default manager follows the live application environment (some
        # startup/test paths change settings after construction). Explicit
        # injection remains authoritative for isolated callers and tests.
        self._local_environment_override = local_environment
        self._lock = Lock()
        self._memory_sessions: dict[str, tuple[float, dict[str, Any]]] = {}
        self._memory_rate_limits: dict[str, tuple[int, int]] = {}
        self._memory_queue: deque[dict[str, Any]] = deque(maxlen=10000)
        self._memory_siem_queues: dict[str, deque[dict[str, Any]]] = {}
        self._memory_kv: dict[str, tuple[float, Any]] = {}
        self._client = None
        self._failure_policy_registry = None
        if redis_asyncio is not None and redis_dsn and redis_dsn.strip():
            try:
                self._client = redis_asyncio.from_url(
                    redis_dsn,
                    decode_responses=True,
                    socket_connect_timeout=2.0,
                    socket_timeout=2.0,
                )
            except Exception:
                self._client = None

    @property
    def _local_environment(self) -> bool:
        return (
            settings.is_local_env
            if self._local_environment_override is None
            else self._local_environment_override
        )

    @property
    def is_redis_available(self) -> bool:
        return self._client is not None

    async def health_check(self) -> None:
        """Perform a bounded real Redis operation without using the local fallback."""
        if self._client is None:
            raise SessionStoreUnavailableError("Redis client is not configured.")
        try:
            if await self._client.ping() is not True:
                raise SessionStoreUnavailableError("Redis ping failed.")
        except SessionStoreUnavailableError:
            raise
        except Exception as exc:
            raise SessionStoreUnavailableError("Redis health check failed.") from exc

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
        tenant_id: str | None = None,
        ttl_seconds: int | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> str:
        token = secrets.token_urlsafe(32)
        token_hash = _hash_session_token(token)
        ttl = ttl_seconds or settings.SESSION_TTL_SECONDS
        now = time.time()
        payload = {
            "analyst_id": analyst_id,
            "tenant_id": tenant_id,
            "email": email,
            "roles": roles,
            "principal_type": "human",
            "ip_address": ip_address,
            "user_agent": user_agent,
            "created_at": now,
            "expires_at": now + ttl,
        }
        if self._client is not None:
            try:
                await self._client.setex(f"session:{token_hash}", ttl, json.dumps(payload))
                await self._client.sadd(f"user_sessions:{analyst_id}", token_hash)
                await self._client.expire(f"user_sessions:{analyst_id}", ttl)
                if tenant_id:
                    tenant_key = f"user_tenant_sessions:{analyst_id}:{tenant_id}"
                    await self._client.sadd(tenant_key, token_hash)
                    await self._client.expire(tenant_key, ttl)
                return token
            except Exception as exc:
                log_event(logger, logging.ERROR, "redis_session_create_failed", error=type(exc).__name__)
                raise SessionStoreUnavailableError("Session store unavailable.") from exc

        if not self._local_environment:
            raise SessionStoreUnavailableError("Session store unavailable.")

        with self._lock:
            self._cleanup_memory()
            self._memory_sessions[token_hash] = (now + ttl, payload)
        return token

    async def validate_session(self, token: str) -> dict[str, Any] | None:
        if not token or not token.strip():
            return None
        token_hash = _hash_session_token(token.strip())
        ttl = settings.SESSION_REFRESH_SECONDS
        now = time.time()
        if self._client is not None:
            try:
                value = await self._client.get(f"session:{token_hash}")
                if not value:
                    return None
                payload = json.loads(value)
                expires_at = payload.get("expires_at")
                if expires_at is not None and float(expires_at) <= now:
                    await self._client.delete(f"session:{token_hash}")
                    return None
                remaining = int(float(expires_at) - now) if expires_at is not None else ttl
                await self._client.expire(f"session:{token_hash}", max(1, min(ttl, remaining)))
                return payload
            except Exception as exc:
                log_event(logger, logging.ERROR, "redis_session_validate_failed", error=type(exc).__name__)
                raise SessionStoreUnavailableError("Session store unavailable.") from exc

        if not self._local_environment:
            raise SessionStoreUnavailableError("Session store unavailable.")

        with self._lock:
            self._cleanup_memory()
            item = self._memory_sessions.get(token_hash)
            if item is None:
                return None
            _, payload = item
            expires_at = payload.get("expires_at")
            if expires_at is not None and float(expires_at) <= now:
                self._memory_sessions.pop(token_hash, None)
                return None
            remaining = float(expires_at) - now if expires_at is not None else float(ttl)
            self._memory_sessions[token_hash] = (now + max(1.0, min(float(ttl), remaining)), payload)
            return dict(payload)

    async def revoke_session(self, token: str) -> None:
        if not token or not token.strip():
            return
        token_hash = _hash_session_token(token.strip())
        if self._client is not None:
            try:
                existing = await self._client.get(f"session:{token_hash}")
                if existing:
                    try:
                        parsed = json.loads(existing)
                        analyst_id = parsed.get("analyst_id")
                        tenant_id = parsed.get("tenant_id")
                        if analyst_id:
                            await self._client.srem(f"user_sessions:{analyst_id}", token_hash)
                            if tenant_id:
                                await self._client.srem(
                                    f"user_tenant_sessions:{analyst_id}:{tenant_id}",
                                    token_hash,
                                )
                    except Exception:
                        pass
                await self._client.delete(f"session:{token_hash}")
                return
            except Exception as exc:
                log_event(logger, logging.ERROR, "redis_session_revoke_failed", error=type(exc).__name__)
                raise SessionStoreUnavailableError("Session store unavailable.") from exc

        if not self._local_environment:
            raise SessionStoreUnavailableError("Session store unavailable.")

        with self._lock:
            self._memory_sessions.pop(token_hash, None)

    async def revoke_user_tenant_sessions(self, analyst_id: str, tenant_id: str) -> None:
        """Invalidate all active sessions for an operator within a specific organization."""
        if not analyst_id or not tenant_id:
            return
        if self._client is not None:
            try:
                tenant_key = f"user_tenant_sessions:{analyst_id}:{tenant_id}"
                user_key = f"user_sessions:{analyst_id}"
                token_hashes = await self._client.smembers(tenant_key)
                for token_hash in token_hashes or ():
                    await self._client.delete(f"session:{token_hash}")
                    await self._client.srem(user_key, token_hash)
                await self._client.delete(tenant_key)
                return
            except Exception as exc:
                log_event(
                    logger,
                    logging.ERROR,
                    "redis_user_tenant_sessions_revoke_failed",
                    error=type(exc).__name__,
                )
                raise SessionStoreUnavailableError("Session store unavailable.") from exc

        if not self._local_environment:
            raise SessionStoreUnavailableError("Session store unavailable.")

        with self._lock:
            to_delete = [
                token_hash
                for token_hash, (_, payload) in self._memory_sessions.items()
                if payload.get("analyst_id") == analyst_id and payload.get("tenant_id") == tenant_id
            ]
            for token_hash in to_delete:
                self._memory_sessions.pop(token_hash, None)

    async def revoke_user_sessions(self, analyst_id: str) -> None:
        """Invalidate all active sessions belonging to a specific operator across all organizations."""
        if not analyst_id:
            return
        if self._client is not None:
            try:
                user_key = f"user_sessions:{analyst_id}"
                token_hashes = await self._client.smembers(user_key)
                tenant_ids: set[str] = set()
                for token_hash in token_hashes or ():
                    existing = await self._client.get(f"session:{token_hash}")
                    if existing:
                        try:
                            tid = json.loads(existing).get("tenant_id")
                            if tid:
                                tenant_ids.add(str(tid))
                        except Exception:
                            pass
                    await self._client.delete(f"session:{token_hash}")
                for tid in tenant_ids:
                    await self._client.delete(f"user_tenant_sessions:{analyst_id}:{tid}")
                await self._client.delete(user_key)
                return
            except Exception as exc:
                log_event(logger, logging.ERROR, "redis_user_sessions_revoke_failed", error=type(exc).__name__)
                raise SessionStoreUnavailableError("Session store unavailable.") from exc

        if not self._local_environment:
            raise SessionStoreUnavailableError("Session store unavailable.")

        with self._lock:
            to_delete = [
                token_hash
                for token_hash, (_, payload) in self._memory_sessions.items()
                if payload.get("analyst_id") == analyst_id
            ]
            for token_hash in to_delete:
                self._memory_sessions.pop(token_hash, None)

    async def rate_limit(self, identifier: str, action: str, max_per_minute: int) -> bool:
        decision = await self.rate_limit_decision(
            identifier=identifier,
            action=action,
            max_per_minute=max_per_minute,
            window_seconds=60,
        )
        return decision.allowed

    def configure_failure_policy(self, registry: object | None) -> None:
        self._failure_policy_registry = registry

    def _rate_limit_policy_mode(self) -> str:
        registry = self._failure_policy_registry
        if registry is None:
            return "FAIL_CLOSED"
        try:
            rule = registry.rule("redis_rate_limiter")
            mode = str(rule.get("mode", "FAIL_CLOSED"))
            return mode if mode in {"FAIL_CLOSED", "REQUIRE_REVIEW"} else "FAIL_CLOSED"
        except Exception:
            return "FAIL_CLOSED"

    async def rate_limit_decision(
        self,
        *,
        identifier: str,
        action: str,
        max_per_minute: int,
        window_seconds: int = 60,
    ):
        from backend.security.rate_limiter import DistributedRateLimiter, RateLimitDecision

        if not self._local_environment and self._failure_policy_registry is None:
            return RateLimitDecision(
                allowed=False,
                scope="dependency",
                limit=max_per_minute,
                remaining=0,
                reason="policy_unavailable",
            )
        if self._client is not None:
            try:
                return await DistributedRateLimiter(self).check(
                    identifier=identifier,
                    action=action,
                    limit=max_per_minute,
                    window_seconds=window_seconds,
                )
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_rate_limit_failed", error=type(exc).__name__)

        if not self._local_environment:
            return RateLimitDecision(
                allowed=False,
                scope="dependency",
                limit=max_per_minute,
                remaining=0,
                reason="redis_unavailable",
            )

        window_key = f"ratelimit:{identifier}:{action}:{int(time.time() // window_seconds)}"
        with self._lock:
            self._cleanup_memory()
            count, window_end = self._memory_rate_limits.get(
                window_key,
                (0, int(time.time()) + window_seconds),
            )
            count += 1
            self._memory_rate_limits[window_key] = (count, window_end)
            allowed = count <= max_per_minute
            retry_after = max(0, window_end - int(time.time()))
            return RateLimitDecision(
                allowed=allowed,
                retry_after_seconds=float(retry_after if not allowed else 0),
                scope=action,
                limit=max_per_minute,
                remaining=max(0, max_per_minute - count),
                reset_after_seconds=float(retry_after),
                reason="ok" if allowed else "limit_exhausted",
            )

    async def enqueue_siem_event(
        self,
        event: dict[str, Any],
        *,
        tenant_id: str | None = None,
    ) -> None:
        effective_tenant = tenant_id or (event.get("tenant_id") if isinstance(event, dict) else None)
        redis_key = f"siem:events:{effective_tenant}" if effective_tenant else "siem:events"
        if self._client is not None:
            try:
                await self._client.rpush(redis_key, json.dumps(event))
                return
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_siem_enqueue_failed", error=type(exc).__name__)

        if not self._local_environment:
            raise SessionStoreUnavailableError("Redis SIEM queue unavailable.")

        with self._lock:
            if effective_tenant:
                queue = self._memory_siem_queues.setdefault(
                    str(effective_tenant),
                    deque(maxlen=10000),
                )
                queue.append(event)
            else:
                self._memory_queue.append(event)

    async def drain_siem_events(
        self,
        batch_size: int,
        *,
        tenant_id: str | None = None,
    ) -> list[dict[str, Any]]:
        redis_key = f"siem:events:{tenant_id}" if tenant_id else "siem:events"
        if self._client is not None:
            try:
                events: list[dict[str, Any]] = []
                for _ in range(batch_size):
                    value = await self._client.lpop(redis_key)
                    if value is None:
                        break
                    events.append(json.loads(value))
                return events
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_siem_drain_failed", error=type(exc).__name__)

        if not self._local_environment:
            raise SessionStoreUnavailableError("Redis SIEM queue unavailable.")

        with self._lock:
            events: list[dict[str, Any]] = []
            target_queue = (
                self._memory_siem_queues.get(tenant_id)
                if tenant_id
                else self._memory_queue
            )
            if target_queue is None:
                return events
            while target_queue and len(events) < batch_size:
                events.append(target_queue.popleft())
            return events

    async def set_json(self, key: str, value: dict[str, Any], ttl_seconds: int) -> None:
        if self._client is not None:
            try:
                await self._client.setex(key, ttl_seconds, json.dumps(value))
                return
            except Exception as exc:
                log_event(logger, logging.WARNING, "redis_set_json_failed", error=type(exc).__name__)

        if not self._local_environment:
            raise SessionStoreUnavailableError("Redis key-value store unavailable.")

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

        if not self._local_environment:
            raise SessionStoreUnavailableError("Redis key-value store unavailable.")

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
            self._memory_siem_queues.clear()
            self._memory_kv.clear()


redis_manager = RedisManager(settings.REDIS_DSN)
