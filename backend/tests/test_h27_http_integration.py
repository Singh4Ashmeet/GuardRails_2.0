"""H2.7 disposable PostgreSQL, authenticated HTTP, and process-recovery checks.

These tests are intentionally gated by the disposable CI DSNs.  They must not
silently exercise the developer SQLite database or a configured deployment.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import multiprocessing
import os
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import pytest_asyncio
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.exc import DBAPIError

from backend.main import app
from backend.security.auth import hash_api_key
from backend.services.failure_policy_registry import (
    DurableFailurePolicyRegistry,
    canonical_failure_policy_payload,
)
from config.settings import settings


ADMIN_DSN = os.environ.get("GUARDAXIS_TEST_PG_ADMIN_DSN", "").strip()
APP_DSN = os.environ.get("GUARDAXIS_TEST_PG_APP_DSN", "").strip()
CONTROL_DSN = os.environ.get("GUARDAXIS_TEST_PG_CONTROL_PLANE_DSN", "").strip()

if not ADMIN_DSN or not APP_DSN or not CONTROL_DSN:
    pytest.skip(
        "H2.7 requires the disposable PostgreSQL admin/app/control-plane DSNs.",
        allow_module_level=True,
    )


TENANT_A = "h27-tenant-a"
TENANT_B = "h27-tenant-b"
APP_A1 = "h27-app-a1"
APP_A2 = "h27-app-a2"
APP_B1 = "h27-app-b1"
KEY_A1 = "gx_h27_a1_disposable"
KEY_A2 = "gx_h27_a2_disposable"
KEY_B1 = "gx_h27_b1_disposable"
KEY_REVOKED = "gx_h27_revoked_disposable"
KEY_EXPIRED = "gx_h27_expired_disposable"
POLICY_KEY_ID = "h27-http-key"
POLICY_PRIVATE_KEY = Ed25519PrivateKey.generate()
POLICY_PUBLIC_KEY = POLICY_PRIVATE_KEY.public_key().public_bytes_raw()
settings.FAILURE_POLICY_TRUSTED_KEYS = (
    f"{POLICY_KEY_ID}="
    f"{base64.urlsafe_b64encode(POLICY_PUBLIC_KEY).rstrip(b'=').decode('ascii')}"
)
settings.FAILURE_POLICY_REVOKED_KEYS = ""


def _bundle(version: int, bundle_id: str) -> dict[str, object]:
    bundle: dict[str, object] = {
        "bundle_id": bundle_id,
        "schema_version": "1.0",
        "failure_policy_version": version,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        "rules": {"redis_session_store": {"mode": "FAIL_CLOSED"}},
        "key_id": POLICY_KEY_ID,
        "signature_alg": "Ed25519",
    }
    payload = canonical_failure_policy_payload(bundle)
    bundle["canonical_sha256"] = hashlib.sha256(payload).hexdigest()
    bundle["signature_b64"] = base64.urlsafe_b64encode(
        POLICY_PRIVATE_KEY.sign(payload)
    ).rstrip(b"=").decode("ascii")
    return bundle


async def _make_factory(dsn: str):
    engine = create_async_engine(dsn, pool_pre_ping=True)
    return engine, async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def _seed_auth_and_policy() -> dict[str, object]:
    admin_engine, admin_factory = await _make_factory(ADMIN_DSN)
    control_engine, control_factory = await _make_factory(CONTROL_DSN)
    try:
        async with admin_factory() as session:
            async with session.begin():
                # The database is a disposable H2-only instance.  Remove only
                # this test namespace and reset the singleton policy pointers.
                await session.execute(
                    text("DELETE FROM application_api_keys WHERE id LIKE 'h27-%'")
                )
                await session.execute(
                    text("DELETE FROM applications WHERE id LIKE 'h27-%'")
                )
                await session.execute(
                    text("DELETE FROM organizations WHERE id LIKE 'h27-%'")
                )
                await session.execute(
                    text(
                        "UPDATE failure_policy_state SET active_bundle_id=NULL, "
                        "lkg_bundle_id=NULL, active_version=0, lkg_version=0, "
                        "highest_accepted_version=0 WHERE state_key='failure_policy'"
                    )
                )
                await session.execute(
                    text("DELETE FROM failure_policy_bundles WHERE bundle_id LIKE 'h27-%'")
                )
                for tenant_id, slug in ((TENANT_A, "h27-tenant-a"), (TENANT_B, "h27-tenant-b")):
                    await session.execute(
                        text(
                            "INSERT INTO organizations (id, slug, name, status, created_at, updated_at) "
                            "VALUES (:id, :slug, :name, 'active', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                        ),
                        {"id": tenant_id, "slug": slug, "name": slug},
                    )
                for tenant_id, app_id, slug in (
                    (TENANT_A, APP_A1, "h27-a1"),
                    (TENANT_A, APP_A2, "h27-a2"),
                    (TENANT_B, APP_B1, "h27-b1"),
                ):
                    await session.execute(
                        text(
                            "INSERT INTO applications "
                            "(id, tenant_id, name, slug, status, created_at, updated_at) "
                            "VALUES (:id, :tenant_id, :name, :slug, 'active', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                        ),
                        {"id": app_id, "tenant_id": tenant_id, "name": slug, "slug": slug},
                    )
                now = datetime.now(timezone.utc)
                keys = (
                    ("h27-key-a1", TENANT_A, APP_A1, KEY_A1, True, None),
                    ("h27-key-a2", TENANT_A, APP_A2, KEY_A2, True, None),
                    ("h27-key-b1", TENANT_B, APP_B1, KEY_B1, True, None),
                    ("h27-key-revoked", TENANT_A, APP_A1, KEY_REVOKED, False, None),
                    (
                        "h27-key-expired",
                        TENANT_A,
                        APP_A1,
                        KEY_EXPIRED,
                        True,
                        now - timedelta(minutes=1),
                    ),
                )
                for key_id, tenant_id, app_id, raw_key, active, expires_at in keys:
                    await session.execute(
                        text(
                            "INSERT INTO application_api_keys "
                            "(id, tenant_id, application_id, name, key_prefix, key_hash, "
                            "is_active, expires_at, created_at) "
                            "VALUES (:id, :tenant_id, :application_id, :name, :prefix, :hash, "
                            ":active, :expires_at, CURRENT_TIMESTAMP)"
                        ),
                        {
                            "id": key_id,
                            "tenant_id": tenant_id,
                            "application_id": app_id,
                            "name": key_id,
                            "prefix": raw_key[:8],
                            "hash": hash_api_key(raw_key),
                            "active": active,
                            "expires_at": expires_at,
                        },
                    )

        registry = DurableFailurePolicyRegistry(
            control_factory,
            {POLICY_KEY_ID: POLICY_PUBLIC_KEY},
            audit_events=False,
        )
        first = _bundle(1, "h27-http-v1")
        result = await registry.receive(first, source="h27-http-test")
        assert result.activated and result.durable
        return {"registry": registry, "first": first, "control_engine": control_engine}
    finally:
        await admin_engine.dispose()
        # The registry uses this engine after the fixture returns.


@pytest_asyncio.fixture(scope="function", loop_scope="module")
async def h27_fixture():
    state = await _seed_auth_and_policy()
    try:
        yield state
    finally:
        admin_engine, admin_factory = await _make_factory(ADMIN_DSN)
        try:
            async with admin_factory() as session:
                async with session.begin():
                    await session.execute(
                        text("DELETE FROM application_api_keys WHERE id LIKE 'h27-%'")
                    )
                    await session.execute(text("DELETE FROM applications WHERE id LIKE 'h27-%'"))
                    await session.execute(text("DELETE FROM organizations WHERE id LIKE 'h27-%'"))
                    await session.execute(
                        text(
                            "UPDATE failure_policy_state SET active_bundle_id=NULL, lkg_bundle_id=NULL, "
                            "active_version=0, lkg_version=0, highest_accepted_version=0 "
                            "WHERE state_key='failure_policy'"
                        )
                    )
                    await session.execute(
                        text("DELETE FROM failure_policy_bundles WHERE bundle_id LIKE 'h27-%'")
                    )
        finally:
            await admin_engine.dispose()
            await state["control_engine"].dispose()


async def _request(path: str, *, key: str | None = None) -> httpx.Response:
    headers = {"x-api-key": key} if key is not None else {}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://h27.local") as client:
        return await client.get(path, headers=headers)


@pytest.mark.asyncio(loop_scope="module")
async def test_authenticated_http_distribution_and_denials(h27_fixture):
    current = await _request("/policy/current", key=KEY_A1)
    assert current.status_code == 200
    assert current.json()["failure_policy_version"] == 1

    duplicate = await _request("/policy/current", key=KEY_A1)
    assert duplicate.status_code == 200
    assert duplicate.json()["bundle_id"] == current.json()["bundle_id"]

    by_id = await _request("/policy/bundles/h27-http-v1", key=KEY_A1)
    assert by_id.status_code == 200

    for path in ("/policy/current", "/api/policy/current"):
        assert (await _request(path, key=KEY_A1)).status_code == 200

    assert (await _request("/policy/current")).status_code == 401
    assert (await _request("/policy/current", key="not-a-real-key")).status_code == 401
    assert (await _request("/policy/current", key=KEY_REVOKED)).status_code == 401
    assert (await _request("/policy/current", key=KEY_EXPIRED)).status_code == 401
    assert (await _request("/policy/bundles/h27-not-active", key=KEY_A1)).status_code == 404
    assert (
        await _request("/policy/current?tenant_id=h27-tenant-b", key=KEY_A1)
    ).status_code == 403
    assert (
        await _request("/policy/current?application_id=h27-app-a2", key=KEY_A1)
    ).status_code == 403

    # A valid B1 principal cannot substitute A1's identity, but the current
    # artifact is platform-wide by design and is therefore retrievable by B1.
    b1 = await _request("/policy/current", key=KEY_B1)
    assert b1.status_code == 200
    assert b1.json()["bundle_id"] == "h27-http-v1"


@pytest.mark.asyncio(loop_scope="module")
async def test_runtime_role_and_rls_enforce_policy_and_tenant_boundaries(h27_fixture):
    app_engine, app_factory = await _make_factory(APP_DSN)
    try:
        async with app_factory() as session:
            async with session.begin():
                await session.execute(
                    text("SELECT pg_catalog.set_config('app.current_tenant_id', :tenant, true)"),
                    {"tenant": TENANT_A},
                )
                visible = (
                    await session.execute(text("SELECT id FROM applications ORDER BY id"))
                ).scalars().all()
                assert visible == [APP_A1, APP_A2]
                assert (
                    await session.execute(
                        text("SELECT count(*) FROM applications WHERE tenant_id=:tenant"),
                        {"tenant": TENANT_B},
                    )
                ).scalar_one() == 0
                assert (
                    await session.execute(text("SELECT count(*) FROM failure_policy_bundles"))
                ).scalar_one() >= 1
                with pytest.raises(DBAPIError):
                    await session.execute(
                        text(
                            "UPDATE failure_policy_bundles SET verification_reason='attacker' "
                            "WHERE bundle_id='h27-http-v1'"
                        )
                    )
                with pytest.raises(DBAPIError):
                    await session.execute(
                        text(
                            "INSERT INTO failure_policy_state "
                            "(state_key, active_version, lkg_version, highest_accepted_version, updated_at) "
                            "VALUES ('h27-attacker', 0, 0, 0, CURRENT_TIMESTAMP)"
                        )
                    )
    finally:
        await app_engine.dispose()


@pytest.mark.asyncio(loop_scope="module")
async def test_only_control_plane_can_manage_global_policy(h27_fixture):
    control_registry = h27_fixture["registry"]
    managed = _bundle(2, "h27-control-plane-v2")
    assert (await control_registry.receive(managed, source="h27-platform-operator")).activated

    app_engine, app_factory = await _make_factory(APP_DSN)
    try:
        runtime_registry = DurableFailurePolicyRegistry(
            app_factory,
            {POLICY_KEY_ID: POLICY_PUBLIC_KEY},
            audit_events=False,
        )
        denied = await runtime_registry.receive(
            _bundle(3, "h27-tenant-attempted-v3"), source="h27-tenant-a1"
        )
        assert denied.activated is False
        assert denied.durable is False
        assert denied.reason == "storage_unavailable"
        state = await control_registry.state()
        assert state["active_version"] == 2
    finally:
        await app_engine.dispose()


@pytest.mark.asyncio(loop_scope="module")
async def test_global_policy_response_contains_no_signing_or_database_secrets(h27_fixture):
    response = await _request("/policy/current", key=KEY_A1)
    assert response.status_code == 200
    body = response.json()
    assert body["source"] == "guardaxis-control-plane"
    assert set(body) == {"bundle", "bundle_id", "failure_policy_version", "bundle_digest", "source"}
    serialized = json.dumps(body).lower()
    for forbidden in ("private_key", "password", "postgresql://", "control_plane_database"):
        assert forbidden not in serialized


def _recover_in_new_process(dsn: str, public_key: bytes, revoked: bool, queue) -> None:
    async def run() -> None:
        engine = create_async_engine(dsn, pool_pre_ping=True)
        factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        try:
            registry = DurableFailurePolicyRegistry(
                factory,
                {POLICY_KEY_ID: public_key},
                revoked_keys={POLICY_KEY_ID} if revoked else set(),
                read_only=True,
                audit_events=False,
            )
            recovery = await registry.recover()
            queue.put((recovery.recovered, recovery.used_fallback, registry.snapshot().version))
        except Exception as exc:  # pragma: no cover - child reports to parent
            queue.put((False, False, type(exc).__name__))
        finally:
            await engine.dispose()

    asyncio.run(run())


@pytest.mark.asyncio(loop_scope="module")
async def test_separate_process_restart_recovers_lkg_then_fails_closed(h27_fixture):
    registry = h27_fixture["registry"]
    second = _bundle(2, "h27-http-v2")
    assert (await registry.receive(second, source="h27-http-test")).activated
    state = await registry.state()
    assert state["active_version"] == 2 and state["lkg_version"] == 1

    context = multiprocessing.get_context("spawn")
    queue = context.Queue()
    process = context.Process(
        target=_recover_in_new_process,
        args=(APP_DSN, POLICY_PUBLIC_KEY, False, queue),
    )
    process.start()
    process.join(30)
    assert process.exitcode == 0
    assert queue.get(timeout=5) == (True, False, 2)

    admin_engine, admin_factory = await _make_factory(ADMIN_DSN)
    try:
        async with admin_factory() as session:
            async with session.begin():
                await session.execute(
                    text(
                        "UPDATE failure_policy_bundles SET bundle_bytes=:raw "
                        "WHERE bundle_id='h27-http-v2'"
                    ),
                    {"raw": b'{"tampered":true}'},
                )
    finally:
        await admin_engine.dispose()

    queue = context.Queue()
    process = context.Process(
        target=_recover_in_new_process,
        args=(APP_DSN, POLICY_PUBLIC_KEY, False, queue),
    )
    process.start()
    process.join(30)
    assert process.exitcode == 0
    assert queue.get(timeout=5) == (True, True, 1)

    queue = context.Queue()
    process = context.Process(
        target=_recover_in_new_process,
        args=(APP_DSN, POLICY_PUBLIC_KEY, True, queue),
    )
    process.start()
    process.join(30)
    assert process.exitcode == 0
    assert queue.get(timeout=5) == (False, True, 0)
