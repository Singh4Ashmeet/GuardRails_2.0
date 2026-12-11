"""Phase 1.3.4: PostgreSQL RLS, role separation, SECURITY DEFINER lookups, and composite uniqueness.

Revision ID: 0005_phase1_3_postgres_rls
Revises: 0004_phase1_3_legacy_backfill
Create Date: 2026-12-04
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text


revision = "0005_phase1_3_postgres_rls"
down_revision = "0004_phase1_3_legacy_backfill"
branch_labels = None
depends_on = None

_TENANT_PREDICATE = (
    "current_setting('app.current_tenant_id', true) ~ '^[A-Za-z0-9_-]{1,64}$' "
    "AND tenant_id = current_setting('app.current_tenant_id', true)::varchar(64)"
)

_TENANT_TABLES_WITH_NULLABLE_LEGACY = (
    "conversations",
    "messages",
    "audit_log",
    "analyst_actions",
    "user_roles",
    "conversation_assignments",
    "analyst_sessions",
    "audit_events",
)

_ALL_RLS_TABLES = (
    "applications",
    "application_api_keys",
    "organization_memberships",
    "user_roles",
    "analyst_sessions",
    "conversations",
    "messages",
    "audit_log",
    "analyst_actions",
    "conversation_assignments",
    "audit_events",
)

_ALL_TABLES = (
    "organizations",
    "analysts",
    *_ALL_RLS_TABLES,
)


def upgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        return

    # 1. Verify zero NULL tenant_id / application_id rows before enforcing NOT NULL & swapping indexes
    for table in _TENANT_TABLES_WITH_NULLABLE_LEGACY:
        null_count = int(
            conn.execute(text(f"SELECT COUNT(*) FROM public.{table} WHERE tenant_id IS NULL")).scalar_one() or 0
        )
        if null_count != 0:
            raise RuntimeError(
                f"Cannot activate RLS: {null_count} row(s) in {table} still have NULL tenant_id."
            )

    for app_table in ("conversations", "audit_log"):
        null_app = int(
            conn.execute(text(f"SELECT COUNT(*) FROM public.{app_table} WHERE application_id IS NULL")).scalar_one() or 0
        )
        if null_app != 0:
            raise RuntimeError(
                f"Cannot activate RLS: {null_app} row(s) in {app_table} still have NULL application_id."
            )

    # 2. Enforce NOT NULL on tenant_id and application_id
    for table in _TENANT_TABLES_WITH_NULLABLE_LEGACY:
        op.alter_column(table, "tenant_id", existing_type=sa.String(length=64), nullable=False)
    for app_table in ("conversations", "audit_log"):
        op.alter_column(app_table, "application_id", existing_type=sa.String(length=64), nullable=False)

    # 3. Replace legacy single-column FKs and global unique indexes with tenant-scoped indexes
    conn.execute(text("ALTER TABLE public.messages DROP CONSTRAINT IF EXISTS messages_conv_id_fkey"))
    conn.execute(
        text("ALTER TABLE public.conversation_assignments DROP CONSTRAINT IF EXISTS conversation_assignments_conv_id_fkey")
    )
    conn.execute(text("DROP INDEX IF EXISTS public.ix_conversations_conv_id"))
    conn.execute(text("CREATE INDEX ix_conversations_conv_id ON public.conversations (conv_id)"))
    conn.execute(text("DROP INDEX IF EXISTS public.ix_audit_log_audit_id"))
    conn.execute(text("CREATE INDEX ix_audit_log_audit_id ON public.audit_log (audit_id)"))

    # 4. Create separated PostgreSQL roles idempotently (no embedded passwords)
    conn.execute(
        text(
            """
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardaxis_migrator') THEN
                    CREATE ROLE guardaxis_migrator WITH LOGIN NOSUPERUSER NOBYPASSRLS;
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardaxis_app') THEN
                    CREATE ROLE guardaxis_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardaxis_auth_fn_owner') THEN
                    CREATE ROLE guardaxis_auth_fn_owner WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                END IF;
            END
            $$;
            """
        )
    )

    # 5. Assign table ownership to guardaxis_migrator and least-privilege grants to guardaxis_app
    conn.execute(text("GRANT USAGE, CREATE ON SCHEMA public TO guardaxis_migrator"))
    conn.execute(text("GRANT USAGE ON SCHEMA public TO guardaxis_app, guardaxis_auth_fn_owner"))
    for table in _ALL_TABLES:
        conn.execute(text(f"ALTER TABLE public.{table} OWNER TO guardaxis_migrator"))
        conn.execute(text(f"REVOKE ALL ON TABLE public.{table} FROM PUBLIC"))
        conn.execute(text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.{table} TO guardaxis_app"))

    # 6. Minimum SELECT privileges for guardaxis_auth_fn_owner (never tenant workload tables)
    for auth_table in (
        "organizations",
        "analysts",
        "organization_memberships",
        "user_roles",
        "applications",
        "application_api_keys",
    ):
        conn.execute(text(f"GRANT SELECT ON TABLE public.{auth_table} TO guardaxis_auth_fn_owner"))

    # 7. Narrow SECURITY DEFINER pre-auth lookup functions (fixed search_path, fully qualified names)
    conn.execute(text("GRANT CREATE ON SCHEMA public TO guardaxis_auth_fn_owner"))
    # The migrator is intentionally not the function owner.  Use its narrow,
    # non-inheriting SET ROLE membership only while creating these functions;
    # RESET ROLE before continuing with migration-owned schema work.
    conn.execute(text("SET LOCAL ROLE guardaxis_auth_fn_owner"))
    conn.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION public.fn_resolve_login_principal(p_org_slug text, p_email text)
            RETURNS TABLE(
                tenant_id varchar(64),
                analyst_id varchar(64),
                email varchar(255),
                password_hash varchar(255),
                password_updated_at timestamptz,
                analyst_is_active boolean,
                analyst_status varchar(32),
                membership_is_active boolean,
                membership_status varchar(32)
            )
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_tenant_id varchar(64);
            BEGIN
                SELECT o.id INTO v_tenant_id
                FROM public.organizations o
                WHERE o.slug = lower(trim(p_org_slug))
                  AND o.status = 'active'
                LIMIT 1;

                IF v_tenant_id IS NULL THEN
                    RETURN;
                END IF;

                PERFORM pg_catalog.set_config('app.current_tenant_id', v_tenant_id, true);

                RETURN QUERY
                SELECT
                    v_tenant_id,
                    a.id,
                    a.email,
                    a.password_hash,
                    a.password_updated_at,
                    a.is_active,
                    a.status,
                    m.is_active,
                    m.status
                FROM public.analysts a
                JOIN public.organization_memberships m
                  ON m.analyst_id = a.id
                 AND m.tenant_id = v_tenant_id
                WHERE a.email = lower(trim(p_email))
                LIMIT 1;
            END;
            $$;
            """
        )
    )
    conn.execute(
        text("REVOKE ALL ON FUNCTION public.fn_resolve_login_principal(text, text) FROM PUBLIC")
    )
    conn.execute(
        text("GRANT EXECUTE ON FUNCTION public.fn_resolve_login_principal(text, text) TO guardaxis_app")
    )
    conn.execute(
        text("ALTER FUNCTION public.fn_resolve_login_principal(text, text) OWNER TO guardaxis_auth_fn_owner")
    )

    conn.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION public.fn_resolve_api_key_principal(p_key_hash text)
            RETURNS TABLE(
                tenant_id varchar(64),
                application_id varchar(64),
                key_is_active boolean,
                expires_at timestamptz,
                app_status varchar(32),
                org_status varchar(32)
            )
            LANGUAGE sql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
                SELECT
                    k.tenant_id,
                    k.application_id,
                    k.is_active,
                    k.expires_at,
                    app.status,
                    org.status
                FROM public.application_api_keys k
                JOIN public.applications app
                  ON app.tenant_id = k.tenant_id
                 AND app.id = k.application_id
                JOIN public.organizations org
                  ON org.id = k.tenant_id
                WHERE k.key_hash = trim(p_key_hash)
                LIMIT 1;
            $$;
            """
        )
    )
    conn.execute(
        text("REVOKE ALL ON FUNCTION public.fn_resolve_api_key_principal(text) FROM PUBLIC")
    )
    conn.execute(
        text("GRANT EXECUTE ON FUNCTION public.fn_resolve_api_key_principal(text) TO guardaxis_app")
    )
    conn.execute(
        text("ALTER FUNCTION public.fn_resolve_api_key_principal(text) OWNER TO guardaxis_auth_fn_owner")
    )

    conn.execute(text("RESET ROLE"))

    conn.execute(
        text("REVOKE CREATE ON SCHEMA public FROM guardaxis_auth_fn_owner, guardaxis_migrator")
    )

    # 8. Enable and FORCE Row-Level Security on all tenant-scoped tables
    for table in _ALL_RLS_TABLES:
        conn.execute(text(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY"))
        conn.execute(text(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY"))
        conn.execute(text(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON public.{table}"))
        if table in ("applications", "application_api_keys"):
            conn.execute(
                text(
                    f"CREATE POLICY {table}_tenant_isolation ON public.{table} "
                    f"FOR ALL TO guardaxis_app "
                    f"USING ({_TENANT_PREDICATE}) "
                    f"WITH CHECK ({_TENANT_PREDICATE})"
                )
            )
            conn.execute(text(f"DROP POLICY IF EXISTS {table}_preauth_lookup ON public.{table}"))
            conn.execute(
                text(
                    f"CREATE POLICY {table}_preauth_lookup ON public.{table} "
                    f"FOR SELECT TO guardaxis_auth_fn_owner "
                    f"USING (true)"
                )
            )
        else:
            conn.execute(
                text(
                    f"CREATE POLICY {table}_tenant_isolation ON public.{table} "
                    f"FOR ALL "
                    f"USING ({_TENANT_PREDICATE}) "
                    f"WITH CHECK ({_TENANT_PREDICATE})"
                )
            )


def downgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        return

    for table in reversed(_ALL_RLS_TABLES):
        conn.execute(text(f"DROP POLICY IF EXISTS {table}_preauth_lookup ON public.{table}"))
        conn.execute(text(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON public.{table}"))
        conn.execute(text(f"ALTER TABLE public.{table} NO FORCE ROW LEVEL SECURITY"))
        conn.execute(text(f"ALTER TABLE public.{table} DISABLE ROW LEVEL SECURITY"))

    conn.execute(text("DROP FUNCTION IF EXISTS public.fn_resolve_api_key_principal(text)"))
    conn.execute(text("DROP FUNCTION IF EXISTS public.fn_resolve_login_principal(text, text)"))

    conn.execute(text("DROP INDEX IF EXISTS public.ix_audit_log_audit_id"))
    conn.execute(text("CREATE UNIQUE INDEX ix_audit_log_audit_id ON public.audit_log (audit_id)"))
    conn.execute(text("DROP INDEX IF EXISTS public.ix_conversations_conv_id"))
    conn.execute(text("CREATE UNIQUE INDEX ix_conversations_conv_id ON public.conversations (conv_id)"))
    conn.execute(
        text(
            "ALTER TABLE public.conversation_assignments "
            "ADD CONSTRAINT conversation_assignments_conv_id_fkey "
            "FOREIGN KEY (conv_id) REFERENCES public.conversations (conv_id)"
        )
    )
    conn.execute(
        text(
            "ALTER TABLE public.messages "
            "ADD CONSTRAINT messages_conv_id_fkey "
            "FOREIGN KEY (conv_id) REFERENCES public.conversations (conv_id)"
        )
    )

    for app_table in ("audit_log", "conversations"):
        op.alter_column(app_table, "application_id", existing_type=sa.String(length=64), nullable=True)
    for table in reversed(_TENANT_TABLES_WITH_NULLABLE_LEGACY):
        op.alter_column(table, "tenant_id", existing_type=sa.String(length=64), nullable=True)
