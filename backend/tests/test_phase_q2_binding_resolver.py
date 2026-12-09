"""Unit, mocked OpenBao transport, and PG16 RLS tests for Q2.1.3.5 Loop 1."""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.db.database import Base
from backend.db.models import OpenBaoCluster, Organization, TenantOpenBaoBinding
from backend.services.openbao_binding_resolver import (
    DatabaseTenantBindingResolver,
    SecretFileCredentialProvider,
)
from backend.services.openbao_client import (
    AuthenticatedTenantContext,
    OpenBaoAuthenticationError,
    OpenBaoAuthorizationError,
    OpenBaoConfig,
    OpenBaoIdentityVerificationError,
    OpenBaoTransitClient,
    OpenBaoTransportError,
)
from config.settings import Settings, settings
from backend.tests.pg_fixture import role_dsn


def _make_mock_openbao_transport(
    *,
    entity_id: str = "ent_org_a",
    token_policies: list[str] | None = None,
    identity_policies: list[str] | None = None,
    role_name: str = "org_a",
    fail_transport: bool = False,
) -> httpx.MockTransport:
    t_pols = token_policies if token_policies is not None else ["tenant-runtime-minimal"]
    i_pols = identity_policies if identity_policies is not None else ["tenant-transit-self"]

    def _handler(request: httpx.Request) -> httpx.Response:
        if fail_transport:
            raise httpx.ConnectTimeout("simulated openbao timeout", request=request)
        if request.url.path == "/v1/auth/approle/login":
            return httpx.Response(
                200,
                json={
                    "auth": {
                        "client_token": "tok_runtime_test",
                        "entity_id": entity_id,
                        "accessor": "acc_test",
                        "lease_duration": 60,
                    }
                },
            )
        if request.url.path == "/v1/auth/token/lookup-self":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "entity_id": entity_id,
                        "policies": t_pols,
                        "identity_policies": i_pols,
                        "meta": {"role_name": role_name},
                        "ttl": 60,
                    }
                },
            )
        return httpx.Response(404, json={"errors": ["not found"]})

    return httpx.MockTransport(_handler)


async def _setup_sqlite_session() -> tuple[Any, async_sessionmaker[AsyncSession]]:  # type: ignore[name-defined]
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return engine, maker


def test_settings_openbao_enabled_validation(tmp_path: Path) -> None:
    ca_file = tmp_path / "ca.crt"
    ca_file.write_text("dummy-ca", encoding="utf-8")
    sec_file = tmp_path / "approle.json"
    sec_file.write_text("{}", encoding="utf-8")

    # Disabled by default preserves local behavior
    s_off = Settings(ENVIRONMENT="test")
    assert s_off.OPENBAO_ENABLED is False

    # HTTP URL rejected when enabled
    with pytest.raises(ValidationError, match="https://"):
        Settings(
            ENVIRONMENT="test",
            OPENBAO_ENABLED=True,
            OPENBAO_BASE_URL="http://127.0.0.1:8200",
            OPENBAO_ENVIRONMENT="dev",
            OPENBAO_APPROLE_SECRET_FILE=str(sec_file),
        )

    # Missing secret file rejected when enabled
    with pytest.raises(ValidationError, match="OPENBAO_APPROLE_SECRET_FILE"):
        Settings(
            ENVIRONMENT="test",
            OPENBAO_ENABLED=True,
            OPENBAO_BASE_URL="https://127.0.0.1:8200",
            OPENBAO_ENVIRONMENT="dev",
        )

    s_on = Settings(
        ENVIRONMENT="test",
        OPENBAO_ENABLED=True,
        OPENBAO_BASE_URL="https://127.0.0.1:8200",
        OPENBAO_ENVIRONMENT="dev",
        OPENBAO_CA_CERT_PATH=str(ca_file),
        OPENBAO_APPROLE_SECRET_FILE=str(sec_file),
    )
    assert s_on.OPENBAO_ENABLED is True


def _write_secret_file(path: Path, content: str) -> Path:
    """Write a temporary credential file with restrictive 0600 permissions on POSIX."""
    path.write_text(content, encoding="utf-8")
    if os.name != "nt":
        os.chmod(path, 0o600)
    return path


def test_secret_file_provider_validation_redaction_and_rotation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing_provider = SecretFileCredentialProvider(tmp_path / "missing.json")
    with pytest.raises(OpenBaoAuthenticationError, match="missing or inaccessible"):
        missing_provider.get_secret_id("bind_1")

    # Non-regular file (directory) -> rejected
    dir_path = tmp_path / "dir_not_file"
    dir_path.mkdir()
    with pytest.raises(OpenBaoAuthenticationError, match="regular file"):
        SecretFileCredentialProvider(dir_path).get_secret_id("bind_1")

    # Symlink -> rejected (real symlink if permitted, else simulated is_symlink)
    target_file = tmp_path / "real_target.json"
    target_file.write_text(json.dumps({"bindings": {"bind_1": "sym-secret"}}), encoding="utf-8")
    sym_path = tmp_path / "symlink_secrets.json"
    try:
        os.symlink(target_file, sym_path)
    except OSError:
        sym_path = target_file
        monkeypatch.setattr(Path, "is_symlink", lambda self: self == target_file)
    with pytest.raises(OpenBaoAuthenticationError, match="symbolic link"):
        SecretFileCredentialProvider(sym_path).get_secret_id("bind_1")
    monkeypatch.undo()

    malformed = _write_secret_file(tmp_path / "malformed.json", "{not-json")
    with pytest.raises(OpenBaoAuthenticationError, match="Failed to read or parse"):
        SecretFileCredentialProvider(malformed).get_secret_id("bind_1")

    root_tok_file = _write_secret_file(
        tmp_path / "root.json",
        json.dumps({"root_token": "hvs.forbidden"}),
    )
    with pytest.raises(OpenBaoAuthenticationError, match="root_token"):
        SecretFileCredentialProvider(root_tok_file).get_secret_id("bind_1")

    sec_val = "super-secret-approle-id-value"
    sec_file = _write_secret_file(
        tmp_path / "secrets.json",
        json.dumps({"bindings": {"bind_1": sec_val}}),
    )
    provider = SecretFileCredentialProvider(sec_file)

    assert provider.get_secret_id("bind_1") == sec_val
    assert sec_val not in repr(provider)

    if os.name != "nt":
        permissive = tmp_path / "permissive.json"
        permissive.write_text(json.dumps({"bindings": {"bind_1": sec_val}}), encoding="utf-8")
        os.chmod(permissive, 0o644)
        with pytest.raises(OpenBaoAuthenticationError, match="overly permissive"):
            SecretFileCredentialProvider(permissive).get_secret_id("bind_1")

    # Missing binding credential fails closed without leaking other secrets
    with pytest.raises(OpenBaoAuthenticationError) as exc_info:
        provider.get_secret_id("bind_missing")
    assert sec_val not in str(exc_info.value)

    # Credential rotation on disk takes effect immediately (no indefinite cache)
    new_sec = "rotated-secret-approle-id-value"
    _write_secret_file(sec_file, json.dumps({"bindings": {"bind_1": new_sec}}))
    assert provider.get_secret_id("bind_1") == new_sec


def test_binding_resolver_lifecycle_states_and_openbao_identity(tmp_path: Path) -> None:
    sec_val = "secret_id_org_a"
    sec_file = _write_secret_file(
        tmp_path / "approle.json",
        json.dumps({"bindings": {"bind_a": sec_val}}),
    )
    secret_provider = SecretFileCredentialProvider(sec_file)
    resolver = DatabaseTenantBindingResolver(secret_provider)
    ctx = AuthenticatedTenantContext(tenant_id="org_a", environment="dev")

    async def _run() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        try:
            # 1. Missing binding -> rejected
            async with maker() as s:
                s.add(Organization(id="org_a", slug="org-a", name="Org A", status="active"))
                s.add(
                    OpenBaoCluster(
                        id="cl_1",
                        cluster_key="dev-1",
                        environment="dev",
                        openbao_cluster_id="bao-1",
                        approle_mount_accessor="acc-1",
                        transit_mount="transit",
                        status="active",
                    )
                )
                s.add(
                    OpenBaoCluster(
                        id="cl_2",
                        cluster_key="dev-2",
                        environment="dev",
                        openbao_cluster_id="bao-2",
                        approle_mount_accessor="acc-2",
                        transit_mount="transit",
                        status="active",
                    )
                )
                await s.commit()
                with pytest.raises(OpenBaoAuthorizationError, match="No active OpenBao binding"):
                    await resolver.resolve_active_binding(s, ctx)

            # 2. Valid active binding -> succeeds & verifies OpenBao identity/policy
            async with maker() as s:
                s.add(
                    TenantOpenBaoBinding(
                        id="bind_a",
                        tenant_id="org_a",
                        cluster_id="cl_1",
                        openbao_entity_id="ent_org_a",
                        approle_name="org_a",
                        approle_role_id="role_org_a",
                        transit_key_name="dev--org_a--kek",
                        status="active",
                        provisioning_state="verified",
                        provisioning_config_digest="a" * 64,
                        verified_at=datetime.now(timezone.utc),
                    )
                )
                await s.commit()
                resolved = await resolver.resolve_active_binding(s, ctx)
                assert resolved.binding_id == "bind_a"
                assert resolved.approle_role_id == "role_org_a"
                assert sec_val not in repr(resolved)

                cred_provider = resolver.build_credential_provider(resolved)
                cred = cred_provider.get_credentials(ctx)
                assert sec_val not in repr(cred)
                assert cred.secret_id == sec_val

                cfg = OpenBaoConfig(base_url="https://127.0.0.1:8200", environment="dev")
                with OpenBaoTransitClient(cfg, cred_provider, transport=_make_mock_openbao_transport()) as client:
                    client.verify_runtime_identity(ctx)
                    resolver.verify_runtime_identity(client, ctx)

                # Identity mismatch -> rejected
                with OpenBaoTransitClient(
                    cfg, cred_provider, transport=_make_mock_openbao_transport(entity_id="ent_wrong")
                ) as bad_ent_client:
                    with pytest.raises(OpenBaoIdentityVerificationError, match="Entity ID mismatch"):
                        resolver.verify_runtime_identity(bad_ent_client, ctx)

                # Invalid policy / unexpected default policy -> rejected
                with OpenBaoTransitClient(
                    cfg,
                    cred_provider,
                    transport=_make_mock_openbao_transport(token_policies=["tenant-runtime-minimal", "default"]),
                ) as bad_pol_client:
                    with pytest.raises(OpenBaoIdentityVerificationError, match="default policy"):
                        resolver.verify_runtime_identity(bad_pol_client, ctx)

                # OpenBao unavailable -> fails closed with OpenBaoTransportError
                with OpenBaoTransitClient(
                    cfg, cred_provider, transport=_make_mock_openbao_transport(fail_transport=True)
                ) as down_client:
                    with pytest.raises(OpenBaoTransportError):
                        resolver.verify_runtime_identity(down_client, ctx)

            # 3. Duplicate active binding across clusters -> rejected
            async with maker() as s:
                s.add(
                    TenantOpenBaoBinding(
                        id="bind_a_dup",
                        tenant_id="org_a",
                        cluster_id="cl_2",
                        openbao_entity_id="ent_org_a_2",
                        approle_name="org_a_2",
                        approle_role_id="role_org_a_2",
                        transit_key_name="dev--org_a--kek",
                        status="active",
                        provisioning_state="verified",
                        provisioning_config_digest="b" * 64,
                        verified_at=datetime.now(timezone.utc),
                    )
                )
                await s.commit()
                with pytest.raises(OpenBaoAuthorizationError, match="Multiple active OpenBao bindings"):
                    await resolver.resolve_active_binding(s, ctx)

                # Remove duplicate and test suspended, deprovisioned, and inactive cluster
                await s.execute(text("DELETE FROM tenant_openbao_bindings WHERE id = 'bind_a_dup'"))
                await s.execute(text("UPDATE tenant_openbao_bindings SET status = 'suspended' WHERE id = 'bind_a'"))
                await s.commit()
                with pytest.raises(OpenBaoAuthorizationError, match="No active OpenBao binding"):
                    await resolver.resolve_active_binding(s, ctx)

                await s.execute(text("UPDATE tenant_openbao_bindings SET status = 'deprovisioned' WHERE id = 'bind_a'"))
                await s.commit()
                with pytest.raises(OpenBaoAuthorizationError, match="No active OpenBao binding"):
                    await resolver.resolve_active_binding(s, ctx)

                await s.execute(text("UPDATE tenant_openbao_bindings SET status = 'active' WHERE id = 'bind_a'"))
                await s.execute(text("UPDATE openbao_clusters SET status = 'draining' WHERE id = 'cl_1'"))
                await s.commit()
                with pytest.raises(OpenBaoAuthorizationError, match="No active OpenBao binding"):
                    await resolver.resolve_active_binding(s, ctx)
        finally:
            await engine.dispose()

    asyncio.run(_run())


def test_pg16_rls_isolation_and_no_secret_id_persistence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Loop 1 PG16 test: Verify DatabaseTenantBindingResolver obeys PostgreSQL RLS
    under guardaxis_app, rejects cross-tenant resolution, and never stores secret_id in PG.
    """
    pg16_dsn = os.environ.get("GUARDAXIS_TEST_PG16_DSN", "").strip()
    if not pg16_dsn:
        pytest.skip("GUARDAXIS_TEST_PG16_DSN not set; PG16 RLS resolver test skipped.")

    sync_admin = pg16_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    db_name = f"guardaxis_l1_{uuid.uuid4().hex[:8]}"
    admin_eng = create_engine(sync_admin, isolation_level="AUTOCOMMIT")
    with admin_eng.connect() as conn:
        conn.execute(text(f"DROP DATABASE IF EXISTS {db_name}"))
        conn.execute(text(f"CREATE DATABASE {db_name}"))
        for rname, can_login in [
            ("guardaxis_migrator", True),
            ("guardaxis_app", True),
            ("guardaxis_auth_fn_owner", False),
            ("guardaxis_control_plane", True),
            ("guardaxis_auth_broker", True),
            ("guardaxis_audit_fn_owner", False),
        ]:
            lk = "LOGIN" if can_login else "NOLOGIN"
            ex = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": rname}).scalar()
            if ex:
                conn.execute(
                    text(
                        f"ALTER ROLE {rname} WITH {lk} "
                        "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION"
                    )
                )
            else:
                conn.execute(
                    text(
                        f"CREATE ROLE {rname} WITH {lk} "
                        "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION"
                    )
                )

    base_part, _, _ = sync_admin.rpartition("/")
    db_dsn = f"{base_part}/{db_name}"
    async_admin_dsn = db_dsn.replace("postgresql://", "postgresql+asyncpg://", 1)
    app_async_dsn = role_dsn("guardaxis_app", db_name)

    sec_a = "pg16-secret-a"
    sec_b = "pg16-secret-b"
    sec_file = _write_secret_file(
        tmp_path / "pg16_approle.json",
        json.dumps({"bindings": {"bind_pg_a": sec_a, "bind_pg_b": sec_b}}),
    )

    async def _run() -> None:
        monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", async_admin_dsn)
        monkeypatch.setattr(settings, "DATABASE_URL", async_admin_dsn)
        cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
        cfg.set_main_option("sqlalchemy.url", db_dsn)
        command.upgrade(cfg, "head")

        seed_eng = create_engine(db_dsn)
        with seed_eng.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO organizations (id, slug, name, status) VALUES "
                    "('org_a', 'org-a', 'Org A', 'active'), ('org_b', 'org-b', 'Org B', 'active')"
                )
            )
            conn.execute(text("SET LOCAL ROLE guardaxis_control_plane"))
            conn.execute(
                text(
                    "INSERT INTO openbao_clusters "
                    "(id, cluster_key, environment, openbao_cluster_id, approle_mount_accessor, transit_mount, status, created_at, updated_at) "
                    "VALUES ('cl_pg', 'dev-pg', 'dev', 'bao-pg', 'acc-pg', 'transit', 'active', now(), now())"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO tenant_openbao_bindings "
                    "(id, tenant_id, cluster_id, openbao_entity_id, approle_name, approle_role_id, transit_key_name, status, provisioning_state, verified_at, provisioning_config_digest, created_at, updated_at) VALUES "
                    "('bind_pg_a', 'org_a', 'cl_pg', 'ent_a', 'org_a', 'role_a', 'dev--org_a--kek', 'active', 'verified', now(), repeat('a', 64), now(), now()), "
                    "('bind_pg_b', 'org_b', 'cl_pg', 'ent_b', 'org_b', 'role_b', 'dev--org_b--kek', 'active', 'verified', now(), repeat('b', 64), now(), now())"
                )
            )

        # Verify tenant_openbao_bindings has no secret_id column and no secret value stored
        with seed_eng.connect() as conn:
            cols = {
                r[0]
                for r in conn.execute(
                    text("SELECT column_name FROM information_schema.columns WHERE table_name = 'tenant_openbao_bindings'")
                ).fetchall()
            }
            assert "secret_id" not in cols
            assert "root_token" not in cols
        seed_eng.dispose()

        app_eng = create_async_engine(app_async_dsn)
        maker = async_sessionmaker(app_eng, class_=AsyncSession, expire_on_commit=False)
        resolver = DatabaseTenantBindingResolver(SecretFileCredentialProvider(sec_file))
        ctx_a = AuthenticatedTenantContext(tenant_id="org_a", environment="dev")
        ctx_b = AuthenticatedTenantContext(tenant_id="org_b", environment="dev")

        try:
            # Unset app.current_tenant_id -> RLS returns 0 rows -> fail closed
            async with maker() as s:
                with pytest.raises(OpenBaoAuthorizationError, match="No active OpenBao binding"):
                    await resolver.resolve_active_binding(s, ctx_a)

            # Set app.current_tenant_id = 'org_a' -> resolves org_a, rejects org_b
            async with maker() as s:
                await s.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                res_a = await resolver.resolve_active_binding(s, ctx_a)
                assert res_a.binding_id == "bind_pg_a"
                assert resolver.build_credential_provider(res_a).get_credentials(ctx_a).secret_id == sec_a

                with pytest.raises(OpenBaoAuthorizationError, match="No active OpenBao binding"):
                    await resolver.resolve_active_binding(s, ctx_b)
        finally:
            await app_eng.dispose()

    try:
        asyncio.run(_run())
    finally:
        with admin_eng.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :d AND pid <> pg_backend_pid()"
                ),
                {"d": db_name},
            )
            conn.execute(text(f"DROP DATABASE IF EXISTS {db_name}"))
        admin_eng.dispose()
