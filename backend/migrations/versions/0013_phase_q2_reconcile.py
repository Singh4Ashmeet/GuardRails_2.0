"""Phase Q2.1.3.4b Loop 5: Forward-compatible reconciliation for 0011/0012 databases.

Revision ID: 0013_phase_q2_reconcile
Revises: 0012_phase_q2_role_validation
Create Date: 2026-12-06

Supports:
- Fresh databases upgraded 0001 -> ... -> 0012 -> 0013
- Databases upgraded from historical revisions (0003, 0008, 0009)
- Existing databases already stamped or migrated at 0011 or 0012

Reconciles `public.hash_api_key(text)` (built-in pg_catalog.sha256, SECURITY DEFINER,
owned by guardaxis_audit_fn_owner), `public.fn_canonical_jsonb(jsonb)`, and the canonical
`public.fn_append_control_plane_audit_event(...)` implementation, grants minimal
column-level `SELECT` on `analysts` and `organizations` to `guardaxis_auth_broker`,
verifies `control_plane_authorizations` and `audit_events` schema/RLS/grants, and
re-validates all protected PostgreSQL roles without modifying or deleting audit or
authorization records.

Downgrade revokes the schema (`USAGE ON SCHEMA public`) and column-level `SELECT` grants
on `public.analysts` and `public.organizations` introduced for `guardaxis_auth_broker` in
this migration so that downstream migration 0011 downgrade can drop the role cleanly.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from alembic import op
from sqlalchemy import text


revision = "0013_phase_q2_reconcile"
down_revision = "0012_phase_q2_role_validation"
branch_labels = None
depends_on = None


def _load_role_validator():
    mod_path = Path(__file__).resolve().with_name("0012_phase_q2_role_validation.py")
    spec = importlib.util.spec_from_file_location("mig_0012_reconcile", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.validate_all_protected_roles


def upgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        return

    # 1. Validate all five protected roles, database ownership, and memberships
    validate_all_protected_roles = _load_role_validator()
    validate_all_protected_roles(conn)

    # 2. Verify required tables and control_plane_authorizations / audit_events RLS
    required_tables = (
        "audit_events",
        "control_plane_authorizations",
        "organizations",
        "analysts",
        "openbao_clusters",
        "tenant_openbao_bindings",
    )
    existing_tables = {
        row[0]
        for row in conn.execute(
            text(
                "SELECT tablename FROM pg_catalog.pg_tables "
                "WHERE schemaname = 'public'"
            )
        ).fetchall()
    }
    missing_tables = [t for t in required_tables if t not in existing_tables]
    if missing_tables:
        raise RuntimeError(f"Missing required tables for 0013 reconciliation: {missing_tables}")

    ae_rls = conn.execute(
        text(
            "SELECT relrowsecurity, relforcerowsecurity "
            "FROM pg_catalog.pg_class WHERE relname = 'audit_events'"
        )
    ).first()
    if ae_rls is None or ae_rls[0] is not True or ae_rls[1] is not True:
        raise RuntimeError("audit_events must have ENABLE + FORCE RLS.")

    cols = {
        row[0]
        for row in conn.execute(
            text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'control_plane_authorizations'"
            )
        ).fetchall()
    }
    if "nonce_hash" not in cols or "nonce" in cols:
        raise RuntimeError(
            "Inconsistent control_plane_authorizations schema: expected nonce_hash without raw nonce."
        )

    rls_row = conn.execute(
        text(
            "SELECT relrowsecurity, relforcerowsecurity, pg_get_userbyid(relowner) "
            "FROM pg_catalog.pg_class WHERE relname = 'control_plane_authorizations'"
        )
    ).first()
    if rls_row is None or rls_row[0] is not True or rls_row[1] is not True or rls_row[2] != "guardaxis_migrator":
        raise RuntimeError(
            "control_plane_authorizations must have ENABLE + FORCE RLS and be owned by guardaxis_migrator."
        )

    # Ensure runtime/control-plane roles have zero privileges on control_plane_authorizations
    conn.execute(text("REVOKE ALL ON TABLE public.control_plane_authorizations FROM PUBLIC"))
    conn.execute(text("REVOKE ALL ON TABLE public.control_plane_authorizations FROM guardaxis_app"))
    conn.execute(text("REVOKE ALL ON TABLE public.control_plane_authorizations FROM guardaxis_control_plane"))

    # Ensure guardaxis_auth_broker has minimal column-level SELECT for session/org validation
    conn.execute(text("GRANT USAGE ON SCHEMA public TO guardaxis_auth_broker"))
    conn.execute(
        text(
            "GRANT SELECT (id, is_active, status, is_platform_admin) "
            "ON TABLE public.analysts TO guardaxis_auth_broker"
        )
    )
    conn.execute(
        text(
            "GRANT SELECT (id, status) "
            "ON TABLE public.organizations TO guardaxis_auth_broker"
        )
    )

    # 3. Reconcile function bodies under the dedicated NOLOGIN owner role.
    conn.execute(text("SET LOCAL ROLE guardaxis_audit_fn_owner"))
    # Reconcile public.hash_api_key(text) without pgcrypto dependency
    conn.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION public.hash_api_key(p_key text)
            RETURNS text
            LANGUAGE sql
            IMMUTABLE
            STRICT
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
                SELECT pg_catalog.encode(
                    pg_catalog.sha256(pg_catalog.convert_to(p_key, 'UTF8')),
                    'hex'
                );
            $$;
            """
        )
    )
    conn.execute(text("REVOKE ALL ON FUNCTION public.hash_api_key(text) FROM PUBLIC"))
    conn.execute(text("REVOKE ALL ON FUNCTION public.hash_api_key(text) FROM guardaxis_app"))
    conn.execute(text("REVOKE ALL ON FUNCTION public.hash_api_key(text) FROM guardaxis_control_plane"))
    conn.execute(text("GRANT EXECUTE ON FUNCTION public.hash_api_key(text) TO guardaxis_audit_fn_owner"))
    conn.execute(text("GRANT EXECUTE ON FUNCTION public.hash_api_key(text) TO guardaxis_auth_broker"))
    conn.execute(text("ALTER FUNCTION public.hash_api_key(text) OWNER TO guardaxis_audit_fn_owner"))

    # 3b. Reconcile public.fn_canonical_jsonb(jsonb)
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

    # 4. Install/replace canonical fn_append_control_plane_audit_event body and enforce security properties
    conn.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION public.fn_append_control_plane_audit_event(
                p_audit_scope varchar(16),
                p_tenant_id varchar(64),
                p_authorization_nonce varchar(64),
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
                v_actor_analyst_id varchar(64);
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
                v_auth_row control_plane_authorizations%ROWTYPE;
                v_nonce_hash varchar(64);
            BEGIN
                -- Validate authorization nonce and derive actor identity
                IF p_authorization_nonce IS NULL OR trim(p_authorization_nonce) = '' THEN
                    RAISE EXCEPTION 'Authorization nonce is required.';
                END IF;

                -- Hash the provided nonce for comparison
                v_nonce_hash := public.hash_api_key(p_authorization_nonce);

                SELECT *
                INTO v_auth_row
                FROM public.control_plane_authorizations
                WHERE nonce_hash = v_nonce_hash
                FOR UPDATE;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Invalid or expired authorization nonce.';
                END IF;

                IF v_auth_row.used_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Authorization nonce already used.';
                END IF;

                IF v_auth_row.expires_at < pg_catalog.clock_timestamp() THEN
                    RAISE EXCEPTION 'Authorization nonce expired.';
                END IF;

                -- Verify the operation type matches the authorization
                IF v_auth_row.operation_type <> p_event_type THEN
                    RAISE EXCEPTION 'Authorization nonce not valid for this operation type.';
                END IF;

                -- Verify tenant_id matches (NULL for platform, specific for tenant)
                IF p_audit_scope = 'tenant' THEN
                    IF v_auth_row.tenant_id IS NULL OR v_auth_row.tenant_id <> p_tenant_id THEN
                        RAISE EXCEPTION 'Authorization nonce tenant mismatch.';
                    END IF;
                ELSE
                    IF v_auth_row.tenant_id IS NOT NULL THEN
                        RAISE EXCEPTION 'Authorization nonce not valid for platform scope.';
                    END IF;
                END IF;

                -- Derive the authenticated actor
                v_actor_analyst_id := v_auth_row.analyst_id;

                -- Revalidate actor is still an active platform administrator
                SELECT (a.is_active AND a.status = 'active' AND a.is_platform_admin)
                INTO v_actor_ok
                FROM public.analysts a
                WHERE a.id = v_actor_analyst_id;

                IF NOT COALESCE(v_actor_ok, false) THEN
                    RAISE EXCEPTION 'Actor is invalid, inactive, or lacks platform administrator authority.';
                END IF;

                -- Mark nonce as used (prevents replay)
                UPDATE public.control_plane_authorizations
                SET used_at = pg_catalog.clock_timestamp()
                WHERE nonce_hash = v_nonce_hash;

                -- Validate audit_scope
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

                -- Validate event_type against allowlist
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

                -- Validate cluster_id if provided
                IF p_cluster_id IS NOT NULL THEN
                    SELECT EXISTS(
                        SELECT 1 FROM public.openbao_clusters c WHERE c.id = p_cluster_id
                    ) INTO v_cluster_exists;
                    IF NOT v_cluster_exists THEN
                        RAISE EXCEPTION 'Referenced openbao_cluster does not exist.';
                    END IF;
                END IF;

                -- Validate binding_id if provided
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

                -- Validate details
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

                -- Acquire per-chain advisory lock
                v_lock_key := pg_catalog.hashtextextended(
                    'audit_chain:' || p_audit_scope || ':' || COALESCE(p_tenant_id, ''),
                    0
                );
                PERFORM pg_catalog.pg_advisory_xact_lock(v_lock_key);

                -- Get predecessor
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
                            || '|' || p_event_type || '|' || v_actor_analyst_id || '||' || v_canonical_details,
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
                    v_actor_analyst_id,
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
            "ALTER FUNCTION public.fn_append_control_plane_audit_event("
            "varchar, varchar, varchar, varchar, varchar, varchar, jsonb) "
            "OWNER TO guardaxis_audit_fn_owner"
        )
    )
    fn_rows = conn.execute(
        text(
            """
            SELECT p.prosecdef, p.proowner::regrole::text, p.proconfig,
                   pg_catalog.pg_get_function_identity_arguments(p.oid)
            FROM pg_catalog.pg_proc p
            JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'public'
              AND p.proname = 'fn_append_control_plane_audit_event'
            """
        )
    ).fetchall()
    if len(fn_rows) != 1:
        raise RuntimeError(
            f"Expected exactly 1 public.fn_append_control_plane_audit_event overload, found {len(fn_rows)}."
        )
    prosecdef, proowner, proconfig, identity_args = fn_rows[0]
    if not prosecdef or proowner != "guardaxis_audit_fn_owner":
        raise RuntimeError(
            f"fn_append_control_plane_audit_event must be SECURITY DEFINER owned by guardaxis_audit_fn_owner (got secdef={prosecdef}, owner={proowner})."
        )
    if "search_path=pg_catalog, public" not in (proconfig or []):
        raise RuntimeError("fn_append_control_plane_audit_event missing safe search_path.")
    if "p_authorization_nonce" not in identity_args:
        raise RuntimeError(
            f"fn_append_control_plane_audit_event has incompatible signature: {identity_args}"
        )

    conn.execute(
        text(
            "REVOKE ALL ON FUNCTION public.fn_append_control_plane_audit_event("
            "varchar, varchar, varchar, varchar, varchar, varchar, jsonb) FROM PUBLIC"
        )
    )
    conn.execute(
        text(
            "REVOKE ALL ON FUNCTION public.fn_append_control_plane_audit_event("
            "varchar, varchar, varchar, varchar, varchar, varchar, jsonb) FROM guardaxis_app"
        )
    )
    conn.execute(
        text(
            "REVOKE ALL ON FUNCTION public.fn_append_control_plane_audit_event("
            "varchar, varchar, varchar, varchar, varchar, varchar, jsonb) FROM guardaxis_auth_broker"
        )
    )
    conn.execute(
        text(
            "GRANT EXECUTE ON FUNCTION public.fn_append_control_plane_audit_event("
            "varchar, varchar, varchar, varchar, varchar, varchar, jsonb) TO guardaxis_control_plane"
        )
    )
    conn.execute(text("RESET ROLE"))


def downgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        return
    # Revert the broker column-level grants added in 0013 so 0011 downgrade can drop the role cleanly.
    conn.execute(
        text(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'guardaxis_auth_broker') THEN
                    REVOKE SELECT ON TABLE public.analysts FROM guardaxis_auth_broker;
                    REVOKE SELECT ON TABLE public.organizations FROM guardaxis_auth_broker;
                    REVOKE USAGE ON SCHEMA public FROM guardaxis_auth_broker;
                END IF;
            END
            $$;
            """
        )
    )
