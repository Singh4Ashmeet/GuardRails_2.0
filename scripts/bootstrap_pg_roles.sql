-- GuardAxis PostgreSQL 16+ / Supabase Role Bootstrap (Idempotent, Fail-Closed)
--
-- Execute ONCE as the current database owner with CREATEROLE (e.g., Supabase
-- `postgres`) before running `alembic upgrade head` as `guardaxis_migrator`.
--
-- After running this script, set strong unique passwords on the four LOGIN
-- roles via your provider console or `ALTER ROLE ... WITH PASSWORD '...'`:
--   guardaxis_migrator
--   guardaxis_app
--   guardaxis_control_plane
--   guardaxis_auth_broker
--
-- Never grant SUPERUSER, CREATEDB, CREATEROLE, BYPASSRLS, or REPLICATION to any
-- GuardAxis role, never assign passwords to NOLOGIN function-owner roles, never
-- silently repair unsafe existing role attributes, and never silently repair or
-- revoke unexpected existing role memberships.

DO $$
DECLARE
    v_protected_roles constant text[] := ARRAY[
        'guardaxis_migrator',
        'guardaxis_app',
        'guardaxis_control_plane',
        'guardaxis_auth_broker',
        'guardaxis_auth_fn_owner',
        'guardaxis_audit_fn_owner'
    ];
    v_fn_owner_roles constant text[] := ARRAY[
        'guardaxis_auth_fn_owner',
        'guardaxis_audit_fn_owner'
    ];
    v_db_name text;
    v_db_owner_oid oid;
    v_current_user_oid oid;
    v_exec_createrole boolean;
    v_role record;
    v_mem record;
    v_login boolean;
    v_super boolean;
    v_createdb boolean;
    v_createrole boolean;
    v_bypassrls boolean;
    v_replication boolean;
    v_fn_owner text;
    v_exact_count integer;
    v_total_count integer;
BEGIN
    -- 1. Verify bootstrap executor is the current database owner and holds CREATEROLE.
    v_db_name := pg_catalog.current_database();

    SELECT d.datdba
    INTO v_db_owner_oid
    FROM pg_catalog.pg_database d
    WHERE d.datname = v_db_name;

    SELECT r.oid, r.rolcreaterole
    INTO v_current_user_oid, v_exec_createrole
    FROM pg_catalog.pg_roles r
    WHERE r.rolname = current_user;

    IF v_current_user_oid IS DISTINCT FROM v_db_owner_oid
       OR v_exec_createrole IS NOT TRUE THEN
        RAISE EXCEPTION
            'Unauthorized bootstrap executor "%" for database "%": executor must be the current database owner and hold CREATEROLE.',
            current_user,
            v_db_name;
    END IF;

    -- 2. Create missing roles with least-privilege attributes; 3. Validate existing roles.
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

    -- 4-5. Inspect every existing membership involving protected roles across ALL
    --      grantors and BOTH directions; reject unexpected memberships BEFORE
    --      modifying memberships or granting schema privileges.
    FOR v_mem IN
        SELECT
            r.rolname AS role_name,
            m.rolname AS member_name,
            m.oid AS member_oid,
            m.rolsuper AS member_super,
            m.rolcreaterole AS member_createrole,
            g.rolname AS grantor_name,
            g.oid AS grantor_oid,
            am.inherit_option,
            am.set_option,
            am.admin_option
        FROM pg_catalog.pg_auth_members am
        JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
        JOIN pg_catalog.pg_roles m ON m.oid = am.member
        JOIN pg_catalog.pg_roles g ON g.oid = am.grantor
        WHERE r.rolname = ANY(v_protected_roles)
           OR m.rolname = ANY(v_protected_roles)
        ORDER BY r.rolname, m.rolname, g.rolname
    LOOP
        IF v_mem.member_name = 'guardaxis_migrator'
           AND v_mem.role_name = ANY(v_fn_owner_roles)
           AND v_mem.inherit_option IS FALSE
           AND v_mem.set_option IS TRUE
           AND v_mem.admin_option IS FALSE
           AND v_mem.grantor_oid = v_db_owner_oid THEN
            -- Exact required migrator -> fn_owner SET-only membership granted by verified database owner.
            CONTINUE;
        END IF;

        IF v_mem.role_name = ANY(v_protected_roles)
           AND v_mem.member_oid = v_db_owner_oid
           AND v_mem.member_super IS FALSE
           AND v_mem.member_createrole IS TRUE
           AND v_mem.inherit_option IS FALSE
           AND v_mem.set_option IS FALSE
           AND v_mem.admin_option IS TRUE THEN
            -- Legitimate PostgreSQL 16+ / Supabase database-owner creator ADMIN-only row.
            CONTINUE;
        END IF;

        RAISE EXCEPTION
            'Unauthorized existing role membership detected: % -> % (grantor=%, inherit=%, set=%, admin=%). Refusing to silently repair or grant schema privileges.',
            v_mem.member_name,
            v_mem.role_name,
            v_mem.grantor_name,
            v_mem.inherit_option,
            v_mem.set_option,
            v_mem.admin_option;
    END LOOP;

    -- 6. Create only missing, exact SET-only migrator memberships.
    FOREACH v_fn_owner IN ARRAY v_fn_owner_roles
    LOOP
        SELECT COUNT(*)
        INTO v_exact_count
        FROM pg_catalog.pg_auth_members am
        JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
        JOIN pg_catalog.pg_roles m ON m.oid = am.member
        WHERE r.rolname = v_fn_owner
          AND m.rolname = 'guardaxis_migrator'
          AND am.inherit_option IS FALSE
          AND am.set_option IS TRUE
          AND am.admin_option IS FALSE;

        IF v_exact_count = 0 THEN
            EXECUTE format(
                'GRANT %I TO guardaxis_migrator WITH INHERIT FALSE, SET TRUE, ADMIN FALSE',
                v_fn_owner
            );
        END IF;

        -- 7. Verify resulting catalog state for this required membership.
        SELECT
            COUNT(*),
            COUNT(*) FILTER (
                WHERE am.inherit_option IS FALSE
                  AND am.set_option IS TRUE
                  AND am.admin_option IS FALSE
            )
        INTO v_total_count, v_exact_count
        FROM pg_catalog.pg_auth_members am
        JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
        JOIN pg_catalog.pg_roles m ON m.oid = am.member
        WHERE r.rolname = v_fn_owner
          AND m.rolname = 'guardaxis_migrator';

        IF v_total_count <> 1 OR v_exact_count <> 1 THEN
            RAISE EXCEPTION
                'Unexpected membership state for guardaxis_migrator -> % (total=%, exact_set_only=%).',
                v_fn_owner,
                v_total_count,
                v_exact_count;
        END IF;
    END LOOP;

    -- 8. Grant required schema privileges ONLY after successful validation.
    --    Runtime roles (guardaxis_app, guardaxis_control_plane, guardaxis_auth_broker)
    --    intentionally do NOT receive CREATE on schema public.
    GRANT USAGE, CREATE ON SCHEMA public
        TO guardaxis_migrator, guardaxis_auth_fn_owner, guardaxis_audit_fn_owner;
END
$$;
