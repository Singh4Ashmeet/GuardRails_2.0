"""
Phase 1.3.4: PostgreSQL RLS, role separation & SECURITY DEFINER adversarial tests.
"""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from backend.main import verify_postgres_rls_invariants
from backend.security.auth import hash_api_key
from backend.security.passwords import hash_password
from config.settings import settings


def _require_pg_dsns() -> tuple[str, str]:
    mig_dsn = os.environ.get("GUARDAXIS_TEST_PG_MIGRATOR_DSN", "").strip()
    app_dsn = os.environ.get("GUARDAXIS_TEST_PG_APP_DSN", "").strip()
    if not mig_dsn or not app_dsn:
        pytest.skip(
            "GUARDAXIS_TEST_PG_MIGRATOR_DSN / GUARDAXIS_TEST_PG_APP_DSN not set; "
            "live PostgreSQL 18 RLS suite skipped."
        )
    return mig_dsn, app_dsn


def test_postgres_rls_role_separation_and_adversarial_isolation(monkeypatch):
    mig_dsn, app_dsn = _require_pg_dsns()
    admin_dsn = os.environ.get("GUARDAXIS_TEST_PG_ADMIN_DSN", "").strip() or mig_dsn
    sync_mig_dsn = mig_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    sync_admin_dsn = admin_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)
    sync_app_dsn = app_dsn.replace("postgresql+asyncpg://", "postgresql://", 1)

    monkeypatch.setattr(settings, "MIGRATION_DATABASE_URL", mig_dsn)
    monkeypatch.setattr(settings, "DATABASE_URL", app_dsn)

    cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", sync_admin_dsn)
    command.upgrade(cfg, "0005_phase1_3_postgres_rls")

    mig_engine = create_engine(sync_mig_dsn)
    admin_engine = create_engine(sync_admin_dsn)
    app_engine = create_engine(sync_app_dsn)

    try:
        # Seed Tenant A & Tenant B data as guardaxis_app with proper tenant context
        with app_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO organizations (id, slug, name, status) "
                    "VALUES ('org_a', 'org-a', 'Org A', 'active'), ('org_b', 'org-b', 'Org B', 'active')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO analysts (id, email, display_name, password_hash, status, is_active) "
                    "VALUES ('an_a', 'ana@g.local', 'Analyst A', :ph, 'active', true)"
                ),
                {"ph": hash_password("PassA!123")},
            )

            # Seed Tenant A
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
            conn.execute(
                text("INSERT INTO applications (id, tenant_id, name, slug) VALUES ('app_a', 'org_a', 'App A', 'app-a')")
            )
            conn.execute(
                text(
                    "INSERT INTO application_api_keys (id, tenant_id, application_id, name, key_prefix, key_hash, is_active) "
                    "VALUES ('key_a', 'org_a', 'app_a', 'k-a', 'gx_a', :kh, true)"
                ),
                {"kh": hash_api_key("raw_key_a")},
            )
            conn.execute(
                text("INSERT INTO organization_memberships (id, tenant_id, analyst_id) VALUES ('mem_a', 'org_a', 'an_a')")
            )
            conn.execute(
                text("INSERT INTO user_roles (id, tenant_id, analyst_id, role_name) VALUES ('ur_a', 'org_a', 'an_a', 'ADMIN')")
            )
            conn.execute(
                text(
                    "INSERT INTO conversations (id, tenant_id, application_id, conv_id, user_id, platform) "
                    "VALUES ('11111111-1111-1111-1111-111111111111', 'org_a', 'app_a', 'shared_conv', 'u_a', 'web')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO messages (id, tenant_id, conv_id, turn, role, content) "
                    "VALUES ('22222222-2222-2222-2222-222222222222', 'org_a', 'shared_conv', 1, 'user', 'secret A')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO audit_log (id, tenant_id, application_id, audit_id, conv_id, turn, verdict, score, prev_hash, content_hash) "
                    "VALUES ('33333333-3333-3333-3333-333333333333', 'org_a', 'app_a', 'shared_aud', 'shared_conv', 1, 'BLOCK', 95.0, :z, :h)"
                ),
                {"z": "0" * 64, "h": "a" * 64},
            )

        with app_engine.begin() as conn:
            # 15. Legacy global uniqueness replaced: Tenant B can reuse conv_id='shared_conv' & audit_id='shared_aud'
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_b', true)"))
            conn.execute(
                text("INSERT INTO applications (id, tenant_id, name, slug) VALUES ('app_b', 'org_b', 'App B', 'app-b')")
            )
            conn.execute(
                text(
                    "INSERT INTO conversations (id, tenant_id, application_id, conv_id, user_id, platform) "
                    "VALUES ('44444444-4444-4444-4444-444444444444', 'org_b', 'app_b', 'shared_conv', 'u_b', 'web')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO messages (id, tenant_id, conv_id, turn, role, content) "
                    "VALUES ('55555555-5555-5555-5555-555555555555', 'org_b', 'shared_conv', 1, 'user', 'secret B')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO audit_log (id, tenant_id, application_id, audit_id, conv_id, turn, verdict, score, prev_hash, content_hash) "
                    "VALUES ('66666666-6666-6666-6666-666666666666', 'org_b', 'app_b', 'shared_aud', 'shared_conv', 1, 'PASS', 5.0, :z, :h)"
                ),
                {"z": "0" * 64, "h": "b" * 64},
            )

        # 1, 2, 3. Missing, empty, and malformed tenant context return 0 rows and reject writes
        for ctx_sql in (
            None,
            "SELECT pg_catalog.set_config('app.current_tenant_id', '', true)",
            "SELECT pg_catalog.set_config('app.current_tenant_id', 'org$bad', true)",
            "SELECT pg_catalog.set_config('app.current_tenant_id', '" + ("a" * 65) + "', true)",
        ):
            with app_engine.begin() as conn:
                if ctx_sql:
                    conn.execute(text(ctx_sql))
                assert conn.execute(text("SELECT COUNT(*) FROM public.conversations")).scalar_one() == 0
                assert conn.execute(text("SELECT COUNT(*) FROM public.messages")).scalar_one() == 0
                assert conn.execute(text("SELECT COUNT(*) FROM public.audit_log")).scalar_one() == 0

            with pytest.raises(ProgrammingError):
                with app_engine.begin() as conn:
                    if ctx_sql:
                        conn.execute(text(ctx_sql))
                    conn.execute(
                        text(
                            "INSERT INTO public.conversations (id, tenant_id, application_id, conv_id, user_id, platform) "
                            "VALUES ('77777777-7777-7777-7777-777777777777', 'org_a', 'app_a', 'c_fail', 'u', 'web')"
                        )
                    )

        # 4, 5, 6. Tenant A SELECT, UPDATE, DELETE isolation from Tenant B
        with app_engine.begin() as conn:
            conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
            msgs = conn.execute(text("SELECT tenant_id, content FROM public.messages")).fetchall()
            assert msgs == [("org_a", "secret A")]
            upd = conn.execute(text("UPDATE public.messages SET content = 'tampered' WHERE tenant_id = 'org_b'"))
            assert upd.rowcount == 0
            dele = conn.execute(text("DELETE FROM public.messages WHERE tenant_id = 'org_b'"))
            assert dele.rowcount == 0

        # 7 & 8. Cross-tenant INSERT & UPDATE rejection via WITH CHECK
        with pytest.raises(ProgrammingError):
            with app_engine.begin() as conn:
                conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                conn.execute(
                    text(
                        "INSERT INTO public.messages (id, tenant_id, conv_id, turn, role, content) "
                        "VALUES ('88888888-8888-8888-8888-888888888888', 'org_b', 'shared_conv', 2, 'user', 'evil')"
                    )
                )

        with pytest.raises(ProgrammingError):
            with app_engine.begin() as conn:
                conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                conn.execute(text("UPDATE public.messages SET tenant_id = 'org_b' WHERE tenant_id = 'org_a'"))

        # 16. Composite FK integrity: same-tenant context but referencing another tenant's application fails FK
        with pytest.raises(IntegrityError):
            with app_engine.begin() as conn:
                conn.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                conn.execute(
                    text(
                        "INSERT INTO public.conversations (id, tenant_id, application_id, conv_id, user_id, platform) "
                        "VALUES ('99999999-9999-9999-9999-999999999999', 'org_a', 'app_b', 'c_bad_fk', 'u', 'web')"
                    )
                )

        # 11. FORCE RLS: even table owner guardaxis_migrator sees 0 rows without app.current_tenant_id
        with mig_engine.begin() as conn:
            assert conn.execute(text("SELECT COUNT(*) FROM public.messages")).scalar_one() == 0

        # 12. Runtime role restrictions: guardaxis_app cannot ALTER TABLE or DISABLE RLS
        with pytest.raises(ProgrammingError):
            with app_engine.begin() as conn:
                conn.execute(text("ALTER TABLE public.messages DISABLE ROW LEVEL SECURITY"))

        # 13 & 14. SECURITY DEFINER functions resolve pre-auth without BYPASSRLS and resist search_path shadowing
        with app_engine.begin() as conn:
            login_res = conn.execute(
                text("SELECT tenant_id, analyst_id FROM public.fn_resolve_login_principal('org-a', 'ana@g.local')")
            ).one()
            assert login_res == ("org_a", "an_a")

            key_res = conn.execute(
                text("SELECT tenant_id, application_id FROM public.fn_resolve_api_key_principal(:kh)"),
                {"kh": hash_api_key("raw_key_a")},
            ).one()
            assert key_res == ("org_a", "app_a")

        with admin_engine.begin() as conn:
            conn.execute(text("CREATE SCHEMA IF NOT EXISTS evil_shadow"))
            conn.execute(
                text("CREATE TABLE IF NOT EXISTS evil_shadow.organizations (id varchar(64), slug varchar(64), status varchar(32))")
            )
            conn.execute(text("INSERT INTO evil_shadow.organizations VALUES ('evil_org', 'org-a', 'active')"))
            conn.execute(text("GRANT USAGE ON SCHEMA evil_shadow TO guardaxis_app"))

        with app_engine.begin() as conn:
            conn.execute(text("SET LOCAL search_path = evil_shadow, pg_catalog"))
            shadowed_res = conn.execute(
                text("SELECT tenant_id, analyst_id FROM public.fn_resolve_login_principal('org-a', 'ana@g.local')")
            ).one()
            assert shadowed_res == ("org_a", "an_a")

        # 9 & 10 & Startup invariants: pooled asyncpg connections + rollback cleanup + verify_postgres_rls_invariants
        async def _async_pool_and_startup_checks() -> None:
            async_app_engine = create_async_engine(app_dsn, pool_size=1, max_overflow=0)
            async_mig_engine = create_async_engine(mig_dsn, pool_size=1, max_overflow=0)
            try:
                app_sf = async_sessionmaker(async_app_engine, class_=AsyncSession, expire_on_commit=False)
                mig_sf = async_sessionmaker(async_mig_engine, class_=AsyncSession, expire_on_commit=False)

                # Startup invariant passes for guardaxis_app
                await verify_postgres_rls_invariants(app_sf)
                # Startup invariant fails closed for table owner guardaxis_migrator
                with pytest.raises(RuntimeError, match="must not own tenant tables"):
                    await verify_postgres_rls_invariants(mig_sf)

                # Pooled connection reuse after COMMIT does not leak Org A context
                async with app_sf() as s1:
                    async with s1.begin():
                        await s1.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                        assert (await s1.execute(text("SELECT COUNT(*) FROM public.messages"))).scalar_one() == 1
                async with app_sf() as s2:
                    async with s2.begin():
                        assert (await s2.execute(text("SELECT COUNT(*) FROM public.messages"))).scalar_one() == 0

                # Pooled connection reuse after ROLLBACK does not leak Org A context
                async with app_sf() as s3:
                    await s3.execute(text("SELECT pg_catalog.set_config('app.current_tenant_id', 'org_a', true)"))
                    await s3.rollback()
                async with app_sf() as s4:
                    async with s4.begin():
                        assert (await s4.execute(text("SELECT COUNT(*) FROM public.messages"))).scalar_one() == 0
            finally:
                await async_app_engine.dispose()
                await async_mig_engine.dispose()

        asyncio.run(_async_pool_and_startup_checks())
    finally:
        mig_engine.dispose()
        admin_engine.dispose()
        app_engine.dispose()
