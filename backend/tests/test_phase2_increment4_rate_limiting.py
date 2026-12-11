"""Increment 4 distributed rate-limit verification."""
from __future__ import annotations

import asyncio
import os
from concurrent.futures import ProcessPoolExecutor

import pytest

from backend.services.redis_manager import RedisManager


def _redis_dsn() -> str:
    return os.environ.get("GUARDAXIS_TEST_REDIS_DSN", os.environ.get("REDIS_DSN", "redis://127.0.0.1:6379/15"))


async def _live_manager() -> RedisManager:
    manager = RedisManager(_redis_dsn())
    try:
        await manager.health_check()
    except Exception as exc:
        pytest.skip(f"Disposable Redis is required for Increment 4 tests: {type(exc).__name__}")
    assert manager._client is not None
    await manager._client.flushdb()
    return manager


def _process_burst(args: tuple[str, str]) -> int:
    dsn, identifier = args

    async def run() -> int:
        manager = RedisManager(dsn)
        result = await asyncio.gather(
            *(
                manager.rate_limit_decision(
                    identifier=identifier,
                    action="process_burst",
                    max_per_minute=5,
                    window_seconds=10,
                )
                for _ in range(5)
            )
        )
        if manager._client is not None:
            await manager._client.aclose()
        return sum(item.allowed for item in result)

    return asyncio.run(run())


@pytest.mark.asyncio
async def test_real_redis_atomic_concurrency_and_tenant_isolation():
    manager_a = await _live_manager()
    manager_b = RedisManager(_redis_dsn())
    try:
        allowed = await asyncio.gather(
            *(
                manager_a.rate_limit_decision(
                    identifier="tenant:alpha:application:app-a",
                    action="analyze",
                    max_per_minute=5,
                    window_seconds=10,
                )
                for _ in range(20)
            )
        )
        assert sum(item.allowed for item in allowed) == 5

        isolated = await manager_b.rate_limit_decision(
            identifier="tenant:beta:application:app-a",
            action="analyze",
            max_per_minute=5,
            window_seconds=10,
        )
        assert isolated.allowed is True
    finally:
        if manager_a._client is not None:
            await manager_a._client.flushdb()
            await manager_a._client.aclose()
        if manager_b._client is not None:
            await manager_b._client.aclose()


def test_real_redis_multiple_processes_share_limit():
    dsn = _redis_dsn()
    manager = RedisManager(dsn)

    async def prepare() -> None:
        await manager.health_check()
        assert manager._client is not None
        await manager._client.flushdb()
        await manager._client.aclose()

    try:
        asyncio.run(prepare())
    except Exception as exc:
        pytest.skip(f"Disposable Redis is required for Increment 4 tests: {type(exc).__name__}")
    with ProcessPoolExecutor(max_workers=2) as pool:
        counts = list(pool.map(_process_burst, [(dsn, "tenant:process:app") for _ in range(2)]))
    assert sum(counts) == 5


@pytest.mark.asyncio
async def test_real_redis_expiry_and_bounded_key_ttl():
    manager = await _live_manager()
    try:
        decision = await manager.rate_limit_decision(
            identifier="tenant:alpha:application:app-expiry",
            action="analyst_write",
            max_per_minute=1,
            window_seconds=1,
        )
        assert decision.allowed is True
        keys = await manager._client.keys("guardaxis:ratelimit:v1:*")
        assert len(keys) == 1
        assert 0 < await manager._client.ttl(keys[0]) <= 2
        blocked = await manager.rate_limit_decision(
            identifier="tenant:alpha:application:app-expiry",
            action="analyst_write",
            max_per_minute=1,
            window_seconds=1,
        )
        assert blocked.allowed is False
        await asyncio.sleep(1.1)
        recovered = await manager.rate_limit_decision(
            identifier="tenant:alpha:application:app-expiry",
            action="analyst_write",
            max_per_minute=1,
            window_seconds=1,
        )
        assert recovered.allowed is True
    finally:
        if manager._client is not None:
            await manager._client.flushdb()
            await manager._client.aclose()


@pytest.mark.asyncio
async def test_non_local_redis_failure_fails_closed():
    manager = RedisManager("redis://127.0.0.1:1/15", local_environment=False)
    from backend.services.failure_policy_registry import FailurePolicyRegistry

    manager.configure_failure_policy(FailurePolicyRegistry({}))
    decision = await manager.rate_limit_decision(
        identifier="tenant:alpha:application:app-a",
        action="analyze",
        max_per_minute=1,
        window_seconds=60,
    )
    assert decision.allowed is False
    assert decision.reason == "redis_unavailable"
