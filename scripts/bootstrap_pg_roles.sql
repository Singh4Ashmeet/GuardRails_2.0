-- GuardAxis PostgreSQL 16+ / Supabase Role Bootstrap (Idempotent)
--
-- Execute ONCE as the database bootstrap/admin role (e.g., Supabase `postgres`)
-- before running `alembic upgrade head` as `guardaxis_migrator`.
--
-- After running this script, set strong unique passwords on the four LOGIN
-- roles via your provider console or `ALTER ROLE ... WITH PASSWORD '...'`:
--   guardaxis_migrator
--   guardaxis_app
--   guardaxis_control_plane
--   guardaxis_auth_broker
--
-- Never grant SUPERUSER, CREATEDB, CREATEROLE, BYPASSRLS, or REPLICATION to any
-- GuardAxis role, never assign passwords to NOLOGIN function-owner roles, and
-- never silently repair an existing role with unsafe attributes.

DO $$
DECLARE
    v_role record;
    v_login boolean;
    v_super boolean;
    v_createdb boolean;
    v_createrole boolean;
    v_bypassrls boolean;
    v_replication boolean;
BEGIN
    FOR v_role IN
        SELECT * FROM (
            VALUES
                ('guardaxis_migrator', true),
                ('guardaxis_app', true),
                ('guardaxis_control_plane', true),
                ('guardaxis_auth_broker', true),
                ('guardaxis_auth_fn_owner', false),
                ('guardaxis_audit_fn_owner', false)
        ) AS roles(role_name, must_login)
    LOOP
        SELECT
            rolcanlogin,
            rolsuper,
            rolcreatedb,
            rolcreaterole,
            rolbypassrls,
            rolreplication
        INTO
            v_login,
            v_super,
            v_createdb,
            v_createrole,
            v_bypassrls,
            v_replication
        FROM pg_catalog.pg_roles
        WHERE rolname = v_role.role_name;

        IF NOT FOUND THEN
            IF v_role.must_login THEN
                EXECUTE format(
                    'CREATE ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION',
                    v_role.role_name
                );
            ELSE
                EXECUTE format(
                    'CREATE ROLE %I WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION',
                    v_role.role_name
                );
            END IF;
        ELSE
            IF v_login IS DISTINCT FROM v_role.must_login
               OR v_super
               OR v_createdb
               OR v_createrole
               OR v_bypassrls
               OR v_replication THEN
                RAISE EXCEPTION
                    'Existing GuardAxis role "%" has unsafe or mismatched attributes (login=%, expected_login=%, super=%, createdb=%, createrole=%, bypassrls=%, replication=%). Refusing to silently repair.',
                    v_role.role_name,
                    v_login,
                    v_role.must_login,
                    v_super,
                    v_createdb,
                    v_createrole,
                    v_bypassrls,
                    v_replication;
            END IF;
        END IF;
    END LOOP;
END
$$;

-- Schema privileges required for Alembic migrations (0001-0017) and
-- SECURITY DEFINER function creation by the dedicated NOLOGIN owners.
-- Runtime roles (guardaxis_app, guardaxis_control_plane, guardaxis_auth_broker)
-- intentionally do NOT receive CREATE on schema public.
GRANT USAGE, CREATE ON SCHEMA public
    TO guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner;

-- Narrow, non-inheriting SET-only membership so guardaxis_migrator can
-- execute `SET LOCAL ROLE` while creating/updating SECURITY DEFINER functions
-- owned by the two NOLOGIN owner roles, without inheriting their privileges
-- or holding ADMIN OPTION.
REVOKE guardaxis_auth_fn_owner, guardaxis_audit_fn_owner FROM guardaxis_migrator;
GRANT guardaxis_auth_fn_owner, guardaxis_audit_fn_owner
    TO guardaxis_migrator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
