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
-- Never grant LOGIN, SUPERUSER, CREATEDB, CREATEROLE, or BYPASSRLS to any
-- GuardAxis role, and never assign passwords to NOLOGIN function-owner roles.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'guardaxis_migrator') THEN
        CREATE ROLE guardaxis_migrator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'guardaxis_app') THEN
        CREATE ROLE guardaxis_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'guardaxis_control_plane') THEN
        CREATE ROLE guardaxis_control_plane WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'guardaxis_auth_broker') THEN
        CREATE ROLE guardaxis_auth_broker WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'guardaxis_auth_fn_owner') THEN
        CREATE ROLE guardaxis_auth_fn_owner WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'guardaxis_audit_fn_owner') THEN
        CREATE ROLE guardaxis_audit_fn_owner WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
    END IF;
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
