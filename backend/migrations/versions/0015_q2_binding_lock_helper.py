"""Phase Q2.1.3.5 Loop 2.8H: SECURITY DEFINER FOR SHARE binding lock helper.

Revision ID: 0015_q2_binding_lock_helper
Revises: 0014_q2_retention
Create Date: 2026-12-07

Security design:
- `guardaxis_app` intentionally holds SELECT-only privileges on `tenant_openbao_bindings`
  and cannot run `SELECT ... FOR SHARE` directly in PostgreSQL (which requires UPDATE).
- `public.fn_lock_active_binding_for_share(p_tenant_id, p_binding_id)` is owned by
  `guardaxis_migrator` (table owner, NOSUPERUSER, NOBYPASSRLS) with `SECURITY DEFINER`
  and fixed `search_path = pg_catalog, public`.
- `tenant_openbao_bindings` retains `ENABLE + FORCE ROW LEVEL SECURITY`. A tenant-isolated
  `FOR SELECT TO guardaxis_migrator USING (_TENANT_PREDICATE)` policy ensures even the
  table owner sees zero rows unless `app.current_tenant_id` is validly set, and the
  function additionally validates `p_tenant_id == app.current_tenant_id` before locking.
- Returns only `boolean`; exposes no binding metadata or secrets.
- `EXECUTE` is revoked from `PUBLIC` and granted solely to `guardaxis_app`.
"""
from __future__ import annotations

from alembic import op
from sqlalchemy import text


revision = "0015_q2_binding_lock_helper"
down_revision = "0014_q2_retention"
branch_labels = None
depends_on = None

_TENANT_PREDICATE = (
    "current_setting('app.current_tenant_id', true) ~ '^[A-Za-z0-9_-]{1,64}$' "
    "AND tenant_id = current_setting('app.current_tenant_id', true)::varchar(64)"
)


def upgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        return

    conn.execute(
        text(
            "DROP POLICY IF EXISTS tenant_isolation_tenant_openbao_bindings_migrator_upd "
            "ON public.tenant_openbao_bindings"
        )
    )
    conn.execute(
        text(
            "DROP POLICY IF EXISTS tenant_isolation_tenant_openbao_bindings_migrator "
            "ON public.tenant_openbao_bindings"
        )
    )
    conn.execute(
        text(
            f"""
            CREATE POLICY tenant_isolation_tenant_openbao_bindings_migrator
            ON public.tenant_openbao_bindings
            FOR SELECT
            TO guardaxis_migrator
            USING ({_TENANT_PREDICATE})
            """
        )
    )
    conn.execute(
        text(
            f"""
            CREATE POLICY tenant_isolation_tenant_openbao_bindings_migrator_upd
            ON public.tenant_openbao_bindings
            FOR UPDATE
            TO guardaxis_migrator
            USING ({_TENANT_PREDICATE})
            WITH CHECK ({_TENANT_PREDICATE})
            """
        )
    )

    conn.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION public.fn_lock_active_binding_for_share(
                p_tenant_id varchar(64),
                p_binding_id varchar(64)
            )
            RETURNS boolean
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_session_tenant text;
                v_locked_id varchar(64);
            BEGIN
                IF p_tenant_id IS NULL OR p_tenant_id !~ '^[A-Za-z0-9_-]{1,64}$' THEN
                    RAISE EXCEPTION 'Invalid tenant_id for binding lock.';
                END IF;
                IF p_binding_id IS NULL OR p_binding_id !~ '^[A-Za-z0-9_-]{1,64}$' THEN
                    RAISE EXCEPTION 'Invalid binding_id for binding lock.';
                END IF;

                v_session_tenant := pg_catalog.current_setting('app.current_tenant_id', true);
                IF v_session_tenant IS NULL OR v_session_tenant !~ '^[A-Za-z0-9_-]{1,64}$' THEN
                    RAISE EXCEPTION 'Missing or invalid app.current_tenant_id.';
                END IF;
                IF p_tenant_id IS DISTINCT FROM v_session_tenant THEN
                    RAISE EXCEPTION 'Cross-tenant binding lock denied.';
                END IF;

                SELECT b.id
                INTO v_locked_id
                FROM public.tenant_openbao_bindings b
                WHERE b.id = p_binding_id
                  AND b.tenant_id = v_session_tenant::varchar(64)
                  AND b.status = 'active'
                FOR SHARE;

                RETURN v_locked_id IS NOT NULL;
            END;
            $$;
            """
        )
    )
    conn.execute(
        text(
            "ALTER FUNCTION public.fn_lock_active_binding_for_share(varchar, varchar) "
            "OWNER TO guardaxis_migrator"
        )
    )
    conn.execute(
        text(
            "REVOKE ALL ON FUNCTION public.fn_lock_active_binding_for_share(varchar, varchar) "
            "FROM PUBLIC"
        )
    )
    conn.execute(
        text(
            "GRANT EXECUTE ON FUNCTION public.fn_lock_active_binding_for_share(varchar, varchar) "
            "TO guardaxis_app"
        )
    )


def downgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        return

    conn.execute(
        text(
            "REVOKE ALL ON FUNCTION public.fn_lock_active_binding_for_share(varchar, varchar) "
            "FROM guardaxis_app"
        )
    )
    conn.execute(
        text("DROP FUNCTION IF EXISTS public.fn_lock_active_binding_for_share(varchar, varchar)")
    )
    conn.execute(
        text(
            "DROP POLICY IF EXISTS tenant_isolation_tenant_openbao_bindings_migrator_upd "
            "ON public.tenant_openbao_bindings"
        )
    )
    conn.execute(
        text(
            "DROP POLICY IF EXISTS tenant_isolation_tenant_openbao_bindings_migrator "
            "ON public.tenant_openbao_bindings"
        )
    )
