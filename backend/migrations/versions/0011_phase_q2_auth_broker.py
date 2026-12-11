"""Phase Q2.1.3.4b Loop 1.3: Isolated Authorization Broker.

Revision ID: 0011_phase_q2_auth_broker
Revises: 0010_phase_q2_cp_audit_nonce
Create Date: 2026-12-06

This migration introduces the isolated authorization broker architecture:

1. Creates the `guardaxis_auth_broker` database role (LOGIN, dedicated credentials)
2. Modifies `control_plane_authorizations` to store nonce_hash instead of raw nonce
3. Grants INSERT/SELECT on authorization table ONLY to guardaxis_auth_broker
4. Revokes authorization table access from guardaxis_app and guardaxis_control_plane
5. Updates the audit function to validate against nonce_hash
6. Adds RLS policies enforcing broker-only write access
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text


revision = "0011_phase_q2_auth_broker"
down_revision = "0010_phase_q2_cp_audit_nonce"
branch_labels = None
depends_on = None


def upgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name != "postgresql":
        # For SQLite tests, use batch operations for all schema changes
        with op.batch_alter_table("control_plane_authorizations") as batch_op:
            batch_op.add_column(sa.Column("nonce_hash", sa.String(length=64), nullable=True))
        # Copy existing nonce values to nonce_hash
        conn.execute(text("UPDATE control_plane_authorizations SET nonce_hash = nonce WHERE nonce_hash IS NULL"))
        with op.batch_alter_table("control_plane_authorizations") as batch_op:
            batch_op.alter_column("nonce_hash", nullable=False)
            batch_op.drop_column("nonce")
            batch_op.create_unique_constraint("uq_control_plane_authorizations_nonce_hash", ["nonce_hash"])
        return

    # 1. Create the dedicated authorization broker role
    conn.execute(
        text(
            """
            DO $$
            DECLARE
                v_bad boolean;
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guardaxis_auth_broker') THEN
                    CREATE ROLE guardaxis_auth_broker WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
                ELSE
                    SELECT (NOT rolcanlogin OR rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
                    INTO v_bad
                    FROM pg_roles
                    WHERE rolname = 'guardaxis_auth_broker';
                    IF COALESCE(v_bad, true) THEN
                        RAISE EXCEPTION 'guardaxis_auth_broker must have LOGIN and no elevated privileges';
                    END IF;
                END IF;
            END
            $$;
            """
        )
    )

    # 2. Add nonce_hash column to control_plane_authorizations
    op.add_column(
        "control_plane_authorizations",
        sa.Column("nonce_hash", sa.String(length=64), nullable=True),
    )
    # Copy existing nonce values to nonce_hash
    conn.execute(text("UPDATE control_plane_authorizations SET nonce_hash = nonce WHERE nonce_hash IS NULL"))
    # Make it non-nullable
    op.alter_column("control_plane_authorizations", "nonce_hash", nullable=False)
    op.create_unique_constraint("uq_control_plane_authorizations_nonce_hash", "control_plane_authorizations", ["nonce_hash"])

    # 3. Drop the old nonce column
    op.drop_constraint("uq_control_plane_authorizations_nonce", "control_plane_authorizations", type_="unique")
    op.drop_column("control_plane_authorizations", "nonce")

    # 4. Set table owner to guardaxis_migrator
    conn.execute(text("ALTER TABLE public.control_plane_authorizations OWNER TO guardaxis_migrator"))

    # 5. Revoke all privileges from existing roles
    conn.execute(text("REVOKE ALL ON TABLE public.control_plane_authorizations FROM guardaxis_app"))
    conn.execute(text("REVOKE ALL ON TABLE public.control_plane_authorizations FROM guardaxis_control_plane"))
    conn.execute(text("REVOKE ALL ON TABLE public.control_plane_authorizations FROM guardaxis_audit_fn_owner"))

    # 6. Grant minimal privileges to guardaxis_auth_broker (only INSERT and SELECT)
    conn.execute(text("GRANT INSERT, SELECT ON TABLE public.control_plane_authorizations TO guardaxis_auth_broker"))

    # 7. Grant SELECT to guardaxis_audit_fn_owner for validation and UPDATE for marking used
    conn.execute(text("GRANT SELECT, UPDATE ON TABLE public.control_plane_authorizations TO guardaxis_audit_fn_owner"))

    # 8. Enable RLS and create policies
    conn.execute(text("ALTER TABLE public.control_plane_authorizations ENABLE ROW LEVEL SECURITY"))
    conn.execute(text("ALTER TABLE public.control_plane_authorizations FORCE ROW LEVEL SECURITY"))

    conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_app_write ON public.control_plane_authorizations"))
    conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_app_select ON public.control_plane_authorizations"))
    conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_fn_owner_select ON public.control_plane_authorizations"))
    conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_fn_owner_update ON public.control_plane_authorizations"))

    # guardaxis_auth_broker can INSERT and SELECT (for creating authorizations)
    conn.execute(text("""
        CREATE POLICY control_plane_authz_broker_write
        ON public.control_plane_authorizations
        FOR INSERT
        TO guardaxis_auth_broker
        WITH CHECK (true)
    """))

    conn.execute(text("""
        CREATE POLICY control_plane_authz_broker_select
        ON public.control_plane_authorizations
        FOR SELECT
        TO guardaxis_auth_broker
        USING (true)
    """))

    # guardaxis_audit_fn_owner can SELECT (validate) and UPDATE (mark used)
    conn.execute(text("""
        CREATE POLICY control_plane_authz_fn_owner_select
        ON public.control_plane_authorizations
        FOR SELECT
        TO guardaxis_audit_fn_owner
        USING (true)
    """))

    conn.execute(text("""
        CREATE POLICY control_plane_authz_fn_owner_update
        ON public.control_plane_authorizations
        FOR UPDATE
        TO guardaxis_audit_fn_owner
        USING (true)
        WITH CHECK (true)
    """))

    # 9. Update the audit function to use nonce_hash.  Create it while
    # temporarily SET ROLE'd to the dedicated NOLOGIN owner; the migrator's
    # membership is SET-only, non-inheriting, and cannot administer roles.
    conn.execute(text("SET LOCAL ROLE guardaxis_audit_fn_owner"))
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

    # Re-grant EXECUTE to guardaxis_control_plane (function was recreated)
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

    # 10. Add hash_api_key function using built-in pg_catalog.sha256 (no extension required)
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
    conn.execute(text("GRANT EXECUTE ON FUNCTION public.hash_api_key(text) TO guardaxis_audit_fn_owner"))
    conn.execute(text("GRANT EXECUTE ON FUNCTION public.hash_api_key(text) TO guardaxis_auth_broker"))
    conn.execute(text("ALTER FUNCTION public.hash_api_key(text) OWNER TO guardaxis_audit_fn_owner"))
    conn.execute(text("RESET ROLE"))


def downgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name == "postgresql":
        # Restore the previous function signature (with p_authorization_nonce but using old nonce column)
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
                BEGIN
                    -- Validate authorization nonce and derive actor identity (old version using raw nonce column)
                    IF p_authorization_nonce IS NULL OR trim(p_authorization_nonce) = '' THEN
                        RAISE EXCEPTION 'Authorization nonce is required.';
                    END IF;

                    SELECT *
                    INTO v_auth_row
                    FROM public.control_plane_authorizations
                    WHERE nonce = p_authorization_nonce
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

                    IF v_auth_row.operation_type <> p_event_type THEN
                        RAISE EXCEPTION 'Authorization nonce not valid for this operation type.';
                    END IF;

                    IF p_audit_scope = 'tenant' THEN
                        IF v_auth_row.tenant_id IS NULL OR v_auth_row.tenant_id <> p_tenant_id THEN
                            RAISE EXCEPTION 'Authorization nonce tenant mismatch.';
                        END IF;
                    ELSE
                        IF v_auth_row.tenant_id IS NOT NULL THEN
                            RAISE EXCEPTION 'Authorization nonce not valid for platform scope.';
                        END IF;
                    END IF;

                    v_actor_analyst_id := v_auth_row.analyst_id;

                    SELECT (a.is_active AND a.status = 'active' AND a.is_platform_admin)
                    INTO v_actor_ok
                    FROM public.analysts a
                    WHERE a.id = v_actor_analyst_id;

                    IF NOT COALESCE(v_actor_ok, false) THEN
                        RAISE EXCEPTION 'Actor is invalid, inactive, or lacks platform administrator authority.';
                    END IF;

                    UPDATE public.control_plane_authorizations
                    SET used_at = pg_catalog.clock_timestamp()
                    WHERE nonce = p_authorization_nonce;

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

        # Drop hash_api_key function
        conn.execute(text("DROP FUNCTION IF EXISTS public.hash_api_key(text)"))

        # Restore RLS policies
        conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_broker_write ON public.control_plane_authorizations"))
        conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_broker_select ON public.control_plane_authorizations"))
        conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_fn_owner_select ON public.control_plane_authorizations"))
        conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_fn_owner_update ON public.control_plane_authorizations"))

        # Restore old privileges
        conn.execute(text("REVOKE ALL ON TABLE public.control_plane_authorizations FROM guardaxis_auth_broker"))
        conn.execute(text("REVOKE ALL ON TABLE public.control_plane_authorizations FROM guardaxis_audit_fn_owner"))
        conn.execute(text("GRANT INSERT, SELECT ON TABLE public.control_plane_authorizations TO guardaxis_app"))
        conn.execute(text("GRANT SELECT, UPDATE ON TABLE public.control_plane_authorizations TO guardaxis_audit_fn_owner"))

        # Restore old policies
        conn.execute(text("""
            CREATE POLICY control_plane_authz_app_write
            ON public.control_plane_authorizations
            FOR INSERT
            TO guardaxis_app
            WITH CHECK (true)
        """))
        conn.execute(text("""
            CREATE POLICY control_plane_authz_app_select
            ON public.control_plane_authorizations
            FOR SELECT
            TO guardaxis_app
            USING (true)
        """))
        conn.execute(text("""
            CREATE POLICY control_plane_authz_fn_owner_select
            ON public.control_plane_authorizations
            FOR SELECT
            TO guardaxis_audit_fn_owner
            USING (true)
        """))
        conn.execute(text("""
            CREATE POLICY control_plane_authz_fn_owner_update
            ON public.control_plane_authorizations
            FOR UPDATE
            TO guardaxis_audit_fn_owner
            USING (true)
            WITH CHECK (true)
        """))

    # Restore nonce column
    op.add_column(
        "control_plane_authorizations",
        sa.Column("nonce", sa.String(length=64), nullable=True),
    )
    conn.execute(text("UPDATE control_plane_authorizations SET nonce = nonce_hash WHERE nonce IS NULL"))
    op.alter_column("control_plane_authorizations", "nonce", nullable=False)
    op.create_unique_constraint("uq_control_plane_authorizations_nonce", "control_plane_authorizations", ["nonce"])

    # Drop nonce_hash
    op.drop_constraint("uq_control_plane_authorizations_nonce_hash", "control_plane_authorizations", type_="unique")
    op.drop_column("control_plane_authorizations", "nonce_hash")

    # Remove every grant/policy dependency created for the broker before
    # dropping the role.  DROP OWNED revokes privileges without cascading into
    # objects owned by other roles; it also makes repeated downgrade attempts
    # deterministic on PostgreSQL 16.
    if conn.dialect.name == "postgresql":
        # Policy role references are not removed by DROP OWNED.  Remove every
        # policy that still names the broker role (including policies added by
        # a forward-compatible reconciliation) before dropping the role.
        conn.execute(
            text(
                """
                DO $$
                DECLARE r record;
                BEGIN
                    FOR r IN
                        SELECT n.nspname AS schema_name, c.relname AS table_name,
                               p.polname AS policy_name
                        FROM pg_policy p
                        JOIN pg_class c ON c.oid = p.polrelid
                        JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE ('guardaxis_auth_broker'::regrole)::oid = ANY (p.polroles)
                    LOOP
                        EXECUTE format('DROP POLICY IF EXISTS %I ON %I.%I',
                                       r.policy_name, r.schema_name, r.table_name);
                    END LOOP;
                END
                $$;
                """
            )
        )
        conn.execute(text("REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM guardaxis_auth_broker"))
        conn.execute(text("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM guardaxis_auth_broker"))
        conn.execute(text("REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM guardaxis_auth_broker"))
        conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_broker_write ON public.control_plane_authorizations"))
        conn.execute(text("DROP POLICY IF EXISTS control_plane_authz_broker_select ON public.control_plane_authorizations"))
        # Defense in depth for databases that were reconciled from an older
        # 0011/0012 shape: remove any residual broker policy role references.
        conn.execute(
            text(
                """
                DO $$
                DECLARE r record;
                BEGIN
                    FOR r IN
                        SELECT n.nspname AS schema_name, c.relname AS table_name,
                               p.polname AS policy_name
                        FROM pg_policy p
                        JOIN pg_class c ON c.oid = p.polrelid
                        JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE ('guardaxis_auth_broker'::regrole)::oid = ANY (p.polroles)
                    LOOP
                        EXECUTE format('ALTER POLICY %I ON %I.%I TO PUBLIC',
                                       r.policy_name, r.schema_name, r.table_name);
                        EXECUTE format('DROP POLICY IF EXISTS %I ON %I.%I',
                                       r.policy_name, r.schema_name, r.table_name);
                    END LOOP;
                END
                $$;
                """
            )
        )
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'guardaxis_auth_broker') THEN
                        REASSIGN OWNED BY guardaxis_auth_broker TO guardaxis_migrator;
                        DROP OWNED BY guardaxis_auth_broker;
                        DROP ROLE guardaxis_auth_broker;
                    END IF;
                END
                $$;
                """
            )
        )
