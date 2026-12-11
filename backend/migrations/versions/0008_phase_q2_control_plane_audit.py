"""Phase Q2.1.3.4b: Canonical AuditEvent scope, chain versioning, and control-plane append function.

Revision ID: 0008_phase_q2_cp_audit
Revises: 0007_phase_q2_openbao_bindings
Create Date: 2026-12-05

Downgrade note:
- If platform-scoped AuditEvent rows (`audit_scope = 'platform'`, `tenant_id IS NULL`) exist,
  `downgrade()` fails safely rather than deleting audit history.
- `downgrade()` revokes all privileges from `guardaxis_audit_fn_owner` and drops the audit
  append/canonicalization functions, but retains the cluster-level `guardaxis_audit_fn_owner`
  role. To remove it manually after downgrade: `DROP ROLE IF EXISTS guardaxis_audit_fn_owner;`
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text


revision = "0008_phase_q2_cp_audit"
down_revision = "0007_phase_q2_openbao_bindings"
branch_labels = None
depends_on = None

_TENANT_PREDICATE = (
    "current_setting('app.current_tenant_id', true) ~ '^[A-Za-z0-9_-]{1,64}$' "
    "AND tenant_id = current_setting('app.current_tenant_id', true)::varchar(64)"
)


def upgrade() -> None:
    with op.batch_alter_table("audit_events") as batch_op:
        batch_op.add_column(
            sa.Column("audit_scope", sa.String(length=16), nullable=False, server_default="tenant")
        )
        batch_op.add_column(
            sa.Column("chain_version", sa.Integer(), nullable=False, server_default="1")
        )
        batch_op.add_column(
            sa.Column("chain_seq", sa.BigInteger(), nullable=True)
        )
        batch_op.alter_column("tenant_id", existing_type=sa.String(length=64), nullable=True)
        batch_op.create_check_constraint(
            "ck_audit_events_scope",
            "audit_scope IN ('tenant', 'platform')",
        )
        batch_op.create_check_constraint(
            "ck_audit_events_scope_tenant",
            "(audit_scope = 'tenant' AND tenant_id IS NOT NULL) OR "
            "(audit_scope = 'platform' AND tenant_id IS NULL)",
        )
        batch_op.create_check_constraint(
            "ck_audit_events_chain_version",
            "chain_version >= 1",
        )

    op.create_index("ix_audit_events_audit_scope", "audit_events", ["audit_scope"])
    op.create_index(
        "uq_audit_events_tenant_chain_seq",
        "audit_events",
        ["tenant_id", "chain_seq"],
        unique=True,
        postgresql_where=sa.text("audit_scope = 'tenant' AND chain_seq IS NOT NULL"),
        sqlite_where=sa.text("audit_scope = 'tenant' AND chain_seq IS NOT NULL"),
    )
    op.create_index(
        "uq_audit_events_platform_chain_seq",
        "audit_events",
        ["chain_seq"],
        unique=True,
        postgresql_where=sa.text("audit_scope = 'platform' AND chain_seq IS NOT NULL"),
        sqlite_where=sa.text("audit_scope = 'platform' AND chain_seq IS NOT NULL"),
    )

    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        return

    conn.execute(
        text(
            """
            DO $$
            DECLARE
                v_bad boolean;
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardaxis_audit_fn_owner') THEN
                    CREATE ROLE guardaxis_audit_fn_owner WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                ELSE
                    SELECT (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole)
                    INTO v_bad
                    FROM pg_roles
                    WHERE rolname = 'guardaxis_audit_fn_owner';
                    IF v_bad THEN
                        RAISE EXCEPTION 'guardaxis_audit_fn_owner must be NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOBYPASSRLS.';
                    END IF;
                END IF;
            END
            $$;
            """
        )
    )

    conn.execute(text("GRANT USAGE ON SCHEMA public TO guardaxis_audit_fn_owner"))
    conn.execute(text("GRANT CREATE ON SCHEMA public TO guardaxis_audit_fn_owner"))
    conn.execute(text("GRANT SELECT, INSERT ON TABLE public.audit_events TO guardaxis_audit_fn_owner"))
    conn.execute(text("GRANT SELECT (id, status) ON TABLE public.organizations TO guardaxis_audit_fn_owner"))
    conn.execute(
        text(
            "GRANT SELECT (id, is_active, status, is_platform_admin) "
            "ON TABLE public.analysts TO guardaxis_audit_fn_owner"
        )
    )
    conn.execute(text("GRANT SELECT (id) ON TABLE public.openbao_clusters TO guardaxis_audit_fn_owner"))
    conn.execute(
        text(
            "GRANT SELECT (id, tenant_id, cluster_id) "
            "ON TABLE public.tenant_openbao_bindings TO guardaxis_audit_fn_owner"
        )
    )

    conn.execute(text("DROP POLICY IF EXISTS audit_events_tenant_isolation ON public.audit_events"))
    conn.execute(text("DROP POLICY IF EXISTS tenant_isolation_audit_events ON public.audit_events"))
    conn.execute(text("DROP POLICY IF EXISTS tenant_isolation_audit_events_app ON public.audit_events"))
    conn.execute(
        text(
            f"""
            CREATE POLICY tenant_isolation_audit_events_app
            ON public.audit_events
            FOR ALL
            TO guardaxis_app
            USING (audit_scope = 'tenant' AND {_TENANT_PREDICATE})
            WITH CHECK (audit_scope = 'tenant' AND {_TENANT_PREDICATE})
            """
        )
    )

    conn.execute(text("DROP POLICY IF EXISTS audit_events_fn_owner_select ON public.audit_events"))
    conn.execute(
        text(
            """
            CREATE POLICY audit_events_fn_owner_select
            ON public.audit_events
            FOR SELECT
            TO guardaxis_audit_fn_owner
            USING (true)
            """
        )
    )

    conn.execute(text("DROP POLICY IF EXISTS audit_events_fn_owner_insert ON public.audit_events"))
    conn.execute(
        text(
            """
            CREATE POLICY audit_events_fn_owner_insert
            ON public.audit_events
            FOR INSERT
            TO guardaxis_audit_fn_owner
            WITH CHECK (true)
            """
        )
    )

    conn.execute(text("SET LOCAL ROLE guardaxis_audit_fn_owner"))
    conn.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION public.fn_canonical_jsonb(p_val jsonb)
            RETURNS text
            LANGUAGE sql
            IMMUTABLE
            STRICT
            SET search_path = pg_catalog, public
            AS $$
                SELECT CASE pg_catalog.jsonb_typeof(p_val)
                    WHEN 'null' THEN 'null'
                    WHEN 'boolean' THEN CASE WHEN p_val = 'true'::jsonb THEN 'true' ELSE 'false' END
                    WHEN 'number' THEN p_val::text
                    WHEN 'string' THEN pg_catalog.to_json(p_val #>> '{}')::text
                    WHEN 'array' THEN
                        '[' || COALESCE(
                            (
                                SELECT pg_catalog.string_agg(public.fn_canonical_jsonb(elem), ',' ORDER BY ord)
                                FROM pg_catalog.jsonb_array_elements(p_val) WITH ORDINALITY AS t(elem, ord)
                            ),
                            ''
                        ) || ']'
                    WHEN 'object' THEN
                        '{' || COALESCE(
                            (
                                SELECT pg_catalog.string_agg(
                                    pg_catalog.to_json(k)::text || ':' || public.fn_canonical_jsonb(v),
                                    ',' ORDER BY k COLLATE "C"
                                )
                                FROM pg_catalog.jsonb_each(p_val) AS t(k, v)
                            ),
                            ''
                        ) || '}'
                END;
            $$;
            """
        )
    )
    conn.execute(text("REVOKE ALL ON FUNCTION public.fn_canonical_jsonb(jsonb) FROM PUBLIC"))
    conn.execute(text("GRANT EXECUTE ON FUNCTION public.fn_canonical_jsonb(jsonb) TO guardaxis_audit_fn_owner"))
    conn.execute(text("ALTER FUNCTION public.fn_canonical_jsonb(jsonb) OWNER TO guardaxis_audit_fn_owner"))

    conn.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION public.fn_append_control_plane_audit_event(
                p_audit_scope varchar(16),
                p_tenant_id varchar(64),
                p_actor_analyst_id varchar(64),
                p_event_type varchar(100),
                p_cluster_id varchar(64),
                p_binding_id varchar(64),
                p_details jsonb
            )
            RETURNS TABLE(
                event_id varchar(64),
                prev_hash varchar(64),
                content_hash varchar(64),
                chain_seq bigint
            )
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                v_actor_ok boolean;
                v_org_exists boolean;
                v_cluster_exists boolean;
                v_binding_tenant varchar(64);
                v_binding_cluster varchar(64);
                v_lock_key bigint;
                v_prev_hash varchar(64);
                v_prev_seq bigint;
                v_next_seq bigint;
                v_canonical_details text;
                v_content_hash varchar(64);
                v_event_id varchar(64);
                v_details jsonb;
            BEGIN
                IF p_audit_scope IS NULL OR p_audit_scope NOT IN ('tenant', 'platform') THEN
                    RAISE EXCEPTION 'Invalid audit_scope: %', p_audit_scope;
                END IF;

                IF p_audit_scope = 'tenant' THEN
                    IF p_tenant_id IS NULL OR p_tenant_id !~ '^[A-Za-z0-9_-]{1,64}$' THEN
                        RAISE EXCEPTION 'Valid tenant_id is required for tenant audit_scope.';
                    END IF;
                    SELECT EXISTS(
                        SELECT 1 FROM public.organizations o WHERE o.id = p_tenant_id
                    ) INTO v_org_exists;
                    IF NOT v_org_exists THEN
                        RAISE EXCEPTION 'Referenced organization does not exist.';
                    END IF;
                ELSE
                    IF p_tenant_id IS NOT NULL THEN
                        RAISE EXCEPTION 'tenant_id must be NULL for platform audit_scope.';
                    END IF;
                END IF;

                IF p_actor_analyst_id IS NULL OR trim(p_actor_analyst_id) = '' THEN
                    RAISE EXCEPTION 'Initiating actor analyst_id is required.';
                END IF;

                SELECT (a.is_active AND a.status = 'active' AND a.is_platform_admin)
                INTO v_actor_ok
                FROM public.analysts a
                WHERE a.id = p_actor_analyst_id;

                IF NOT COALESCE(v_actor_ok, false) THEN
                    RAISE EXCEPTION 'Actor is invalid, inactive, or lacks platform administrator authority.';
                END IF;

                IF p_event_type IS NULL OR p_event_type NOT IN (
                    'openbao_cluster_registered',
                    'openbao_cluster_updated',
                    'openbao_binding_created',
                    'openbao_binding_activated',
                    'openbao_binding_suspended',
                    'openbao_binding_resumed',
                    'openbao_binding_rotation_initiated',
                    'openbao_binding_rotation_completed',
                    'openbao_binding_cleanup_pending',
                    'openbao_binding_cleanup_verified',
                    'openbao_binding_deprovisioned',
                    'openbao_binding_verification_failed',
                    'openbao_lifecycle_transition_rejected'
                ) THEN
                    RAISE EXCEPTION 'Unsupported control-plane audit event_type: %', p_event_type;
                END IF;

                IF p_cluster_id IS NOT NULL THEN
                    SELECT EXISTS(
                        SELECT 1 FROM public.openbao_clusters c WHERE c.id = p_cluster_id
                    ) INTO v_cluster_exists;
                    IF NOT v_cluster_exists THEN
                        RAISE EXCEPTION 'Referenced openbao_cluster does not exist.';
                    END IF;
                END IF;

                IF p_binding_id IS NOT NULL THEN
                    SELECT b.tenant_id, b.cluster_id
                    INTO v_binding_tenant, v_binding_cluster
                    FROM public.tenant_openbao_bindings b
                    WHERE b.id = p_binding_id;

                    IF v_binding_tenant IS NULL THEN
                        RAISE EXCEPTION 'Referenced tenant_openbao_binding does not exist.';
                    END IF;
                    IF p_audit_scope = 'tenant' AND v_binding_tenant <> p_tenant_id THEN
                        RAISE EXCEPTION 'Binding tenant_id mismatch.';
                    END IF;
                    IF p_cluster_id IS NOT NULL AND v_binding_cluster <> p_cluster_id THEN
                        RAISE EXCEPTION 'Binding cluster_id mismatch.';
                    END IF;
                END IF;

                v_details := COALESCE(p_details, '{}'::jsonb);
                IF pg_catalog.jsonb_typeof(v_details) <> 'object' THEN
                    RAISE EXCEPTION 'Audit details must be a JSON object.';
                END IF;
                IF pg_catalog.octet_length(v_details::text) > 16384 THEN
                    RAISE EXCEPTION 'Audit details payload exceeds maximum size.';
                END IF;
                IF v_details ?| ARRAY[
                    'prev_hash', 'content_hash', 'secret_id', 'client_token',
                    'root_token', 'private_key', 'dek', 'wrapped_dek', 'authorization'
                ] THEN
                    RAISE EXCEPTION 'Forbidden hash or secret field in audit details.';
                END IF;

                v_lock_key := pg_catalog.hashtextextended(
                    'audit_chain:' || p_audit_scope || ':' || COALESCE(p_tenant_id, ''),
                    0
                );
                PERFORM pg_catalog.pg_advisory_xact_lock(v_lock_key);

                IF p_audit_scope = 'tenant' THEN
                    SELECT ae.content_hash, ae.chain_seq
                    INTO v_prev_hash, v_prev_seq
                    FROM public.audit_events ae
                    WHERE ae.audit_scope = 'tenant'
                      AND ae.tenant_id = p_tenant_id
                    ORDER BY ae.chain_seq DESC NULLS LAST, ae.created_at DESC, ae.id DESC
                    LIMIT 1;
                ELSE
                    SELECT ae.content_hash, ae.chain_seq
                    INTO v_prev_hash, v_prev_seq
                    FROM public.audit_events ae
                    WHERE ae.audit_scope = 'platform'
                      AND ae.tenant_id IS NULL
                    ORDER BY ae.chain_seq DESC NULLS LAST, ae.created_at DESC, ae.id DESC
                    LIMIT 1;
                END IF;

                v_prev_hash := COALESCE(v_prev_hash, pg_catalog.repeat('0', 64));
                v_next_seq := COALESCE(v_prev_seq, 0) + 1;
                v_canonical_details := public.fn_canonical_jsonb(v_details);

                v_content_hash := pg_catalog.encode(
                    pg_catalog.sha256(
                        pg_catalog.convert_to(
                            'v2|' || v_prev_hash || '|' || p_audit_scope || '|' || COALESCE(p_tenant_id, '')
                            || '|' || p_event_type || '|' || p_actor_analyst_id || '||' || v_canonical_details,
                            'UTF8'
                        )
                    ),
                    'hex'
                );

                v_event_id := pg_catalog.replace(pg_catalog.gen_random_uuid()::text, '-', '');

                INSERT INTO public.audit_events (
                    id,
                    audit_scope,
                    chain_version,
                    chain_seq,
                    tenant_id,
                    event_type,
                    analyst_id,
                    conversation_id,
                    details,
                    prev_hash,
                    content_hash,
                    created_at
                ) VALUES (
                    v_event_id,
                    p_audit_scope,
                    2,
                    v_next_seq,
                    p_tenant_id,
                    p_event_type,
                    p_actor_analyst_id,
                    NULL,
                    v_details::json,
                    v_prev_hash,
                    v_content_hash,
                    pg_catalog.clock_timestamp()
                );

                RETURN QUERY SELECT v_event_id, v_prev_hash, v_content_hash, v_next_seq;
            END;
            $$;
            """
        )
    )
    conn.execute(
        text(
            "REVOKE ALL ON FUNCTION public.fn_append_control_plane_audit_event("
            "varchar, varchar, varchar, varchar, varchar, varchar, jsonb) FROM PUBLIC"
        )
    )
    conn.execute(
        text(
            "GRANT EXECUTE ON FUNCTION public.fn_append_control_plane_audit_event("
            "varchar, varchar, varchar, varchar, varchar, varchar, jsonb) TO guardaxis_control_plane"
        )
    )
    conn.execute(
        text(
            "ALTER FUNCTION public.fn_append_control_plane_audit_event("
            "varchar, varchar, varchar, varchar, varchar, varchar, jsonb) OWNER TO guardaxis_audit_fn_owner"
        )
    )
    conn.execute(text("RESET ROLE"))


def downgrade() -> None:
    conn = op.get_bind()
    platform_count = int(
        conn.execute(text("SELECT COUNT(*) FROM audit_events WHERE audit_scope = 'platform'")).scalar_one() or 0
    )
    if platform_count > 0:
        raise RuntimeError(
            f"Cannot downgrade 0008_phase_q2_cp_audit safely: {platform_count} platform-scoped audit_events exist."
        )

    if conn.dialect.name == "postgresql":
        conn.execute(
            text(
                "DROP FUNCTION IF EXISTS public.fn_append_control_plane_audit_event("
                "varchar, varchar, varchar, varchar, varchar, varchar, jsonb)"
            )
        )
        conn.execute(text("DROP FUNCTION IF EXISTS public.fn_canonical_jsonb(jsonb)"))
        conn.execute(text("DROP POLICY IF EXISTS audit_events_fn_owner_insert ON public.audit_events"))
        conn.execute(text("DROP POLICY IF EXISTS audit_events_fn_owner_select ON public.audit_events"))
        conn.execute(text("DROP POLICY IF EXISTS tenant_isolation_audit_events_app ON public.audit_events"))
        conn.execute(
            text(
                f"""
                CREATE POLICY audit_events_tenant_isolation
                ON public.audit_events
                FOR ALL
                TO PUBLIC
                USING ({_TENANT_PREDICATE})
                WITH CHECK ({_TENANT_PREDICATE})
                """
            )
        )
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardaxis_audit_fn_owner') THEN
                        REVOKE ALL ON TABLE public.audit_events FROM guardaxis_audit_fn_owner;
                        REVOKE ALL ON TABLE public.organizations FROM guardaxis_audit_fn_owner;
                        REVOKE ALL ON TABLE public.analysts FROM guardaxis_audit_fn_owner;
                        REVOKE ALL ON TABLE public.openbao_clusters FROM guardaxis_audit_fn_owner;
                        REVOKE ALL ON TABLE public.tenant_openbao_bindings FROM guardaxis_audit_fn_owner;
                        REVOKE ALL ON SCHEMA public FROM guardaxis_audit_fn_owner;
                    END IF;
                END
                $$;
                """
            )
        )

    op.drop_index("uq_audit_events_platform_chain_seq", table_name="audit_events")
    op.drop_index("uq_audit_events_tenant_chain_seq", table_name="audit_events")
    op.drop_index("ix_audit_events_audit_scope", table_name="audit_events")
    with op.batch_alter_table("audit_events") as batch_op:
        batch_op.drop_constraint("ck_audit_events_chain_version", type_="check")
        batch_op.drop_constraint("ck_audit_events_scope_tenant", type_="check")
        batch_op.drop_constraint("ck_audit_events_scope", type_="check")
        batch_op.alter_column("tenant_id", existing_type=sa.String(length=64), nullable=False)
        batch_op.drop_column("chain_seq")
        batch_op.drop_column("chain_version")
        batch_op.drop_column("audit_scope")
