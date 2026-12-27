# GuardAxis Deployment

## Local Services

Run the full pilot stack:

```bash
docker compose up --build
```

Services:

- Backend API: `http://localhost:8000`
- Operator console: `http://localhost:5173`
- SQLite DB file: local temp directory `GuardAxis/guardaxis.sqlite3`
- Redis: `localhost:6379`

## Manual Backend Startup

```bash
venv311\Scripts\pip install -r requirements.txt
venv311\Scripts\uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```

## Manual Frontend Startup

```bash
cd frontend
npm install
npm run dev
```

Production build:

```bash
cd frontend
npm run build
npm run preview
```

## Required Environment

- `DATABASE_URL` (optional for local SQLite defaults)
- `API_KEYS`
- `DEV_API_KEY`
- `REDIS_DSN`
- `ALLOWED_CORS_ORIGINS`
- `ENCRYPTION_SECRET` (high-entropy 256-bit random secret, >= 32 characters, e.g. `python -c "import secrets; print(secrets.token_urlsafe(32))"`)
- `EXPORT_ENCRYPTION_SECRET` (high-entropy 256-bit random secret, >= 32 characters, e.g. `python -c "import secrets; print(secrets.token_urlsafe(32))"`)
- `SIEM_SPLUNK_HEC_URL`
- `SIEM_SPLUNK_HEC_TOKEN`
- `FAILURE_POLICY_TRUSTED_KEYS` (comma-separated `key_id=URLSAFE_BASE64_ED25519_PUBLIC_KEY`; required for non-local durable-policy readiness)
- `FAILURE_POLICY_REVOKED_KEYS` (comma-separated key IDs, when applicable)
- `HEALTH_CHECK_TIMEOUT_SECONDS`, `HEALTH_CACHE_MAX_AGE_SECONDS`, and `HEALTH_REFRESH_INTERVAL_SECONDS`

## Migrations

The app can create/update the MVP schema on startup in local development. For production and Supabase PostgreSQL 16+ deployments, apply the Alembic migration chain using the dedicated `guardaxis_migrator` role:

```bash
alembic upgrade head
```

### PostgreSQL / Supabase Role Model

GuardAxis separates database duties across six least-privilege roles (all `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`, `NOREPLICATION`):

| Role | Login | Purpose |
| --- | --- | --- |
| `guardaxis_migrator` | `LOGIN` | Owns migration-managed tables and executes Alembic (`MIGRATION_DATABASE_URL`) |
| `guardaxis_app` | `LOGIN` | Runtime application queries under `ENABLE + FORCE ROW LEVEL SECURITY` (`DATABASE_URL`) |
| `guardaxis_control_plane` | `LOGIN` | Control-plane cluster/binding/audit operations |
| `guardaxis_auth_broker` | `LOGIN` | Isolated authorization broker (`GUARDAXIS_AUTH_BROKER_DATABASE_URL`) |
| `guardaxis_auth_fn_owner` | `NOLOGIN` | Owns `SECURITY DEFINER` pre-auth lookup functions (`fn_resolve_*`) |
| `guardaxis_audit_fn_owner` | `NOLOGIN` | Owns `SECURITY DEFINER` control-plane audit functions (`fn_append_control_plane_audit_event`, `fn_canonical_jsonb`) |

**Role membership graph:**
- `guardaxis_migrator -> guardaxis_auth_fn_owner` (`INHERIT FALSE, SET TRUE, ADMIN FALSE`)
- `guardaxis_migrator -> guardaxis_audit_fn_owner` (`INHERIT FALSE, SET TRUE, ADMIN FALSE`)
- No runtime role (`guardaxis_app`, `guardaxis_control_plane`, `guardaxis_auth_broker`) is a member of `guardaxis_migrator` or any function-owner role.
- On Supabase PostgreSQL 16+, the bootstrap `postgres` role (`NOSUPERUSER, CREATEROLE`) retains PostgreSQL-automatic `ADMIN`-only (`inherit=false, set=false, admin=true`) creator membership on roles it creates; migration `0012_phase_q2_role_validation` permits that `ADMIN`-only creator entry while rejecting any `INHERIT` or `SET` grant.

### Supabase Bootstrap & Migration Procedure

On Supabase, `postgres` is not a superuser and `guardaxis_migrator` intentionally lacks `CREATEROLE`. Before running Alembic on a fresh Supabase database:

1. Connect once as the current database owner with `CREATEROLE` (for Supabase, the `postgres` role) and run `scripts/bootstrap_pg_roles.sql` (which enforces that executor requirement and fails closed on any unsafe existing role attributes or unexpected memberships).
2. Set unique, high-entropy passwords on the four `LOGIN` roles (`guardaxis_migrator`, `guardaxis_app`, `guardaxis_control_plane`, `guardaxis_auth_broker`).
3. Run Alembic using `MIGRATION_DATABASE_URL` configured for `guardaxis_migrator` (never `guardaxis_app`, and never `postgres` after bootstrap because `SET LOCAL ROLE` in `0005`–`0013` requires `guardaxis_migrator`'s `SET`-only membership):

```bash
MIGRATION_DATABASE_URL="postgresql+psycopg://<migrator_user>:<password>@<host>:5432/<db>?sslmode=require" alembic upgrade head
```

4. Configure the runtime service with `DATABASE_URL` using `guardaxis_app` (`postgresql+asyncpg://...`), never `guardaxis_migrator` or `postgres`.

### Supabase Limitations & Connection Endpoints

- **No superuser / `pg_ls_waldir()` & WAL capacity monitoring:** Managed Supabase `postgres` is `NOSUPERUSER`, and least-privilege `guardaxis_app` cannot call `pg_catalog.pg_ls_waldir()` (do **not** grant `SUPERUSER`, `BYPASSRLS`, or `pg_monitor` to `guardaxis_app`). When `pg_ls_waldir()` is denied, `GET /health/ready` falls back to non-superuser WAL operational checks (`pg_is_in_recovery()`, `pg_current_wal_lsn()`, `pg_stat_wal`) and explicitly reports `postgresql_wal` as `degraded` (`wal_capacity_unverified_operational_only`). Because WAL disk capacity cannot be measured by `guardaxis_app`, operators **must** monitor actual WAL/disk storage pressure via Supabase platform metrics and disk/WAL usage alerts (Supabase Dashboard or Prometheus metrics endpoint).
- **PostgreSQL 16+ `pg_auth_members`:** Migration `0012` queries `inherit_option` and `set_option` in `pg_catalog.pg_auth_members`, requiring PostgreSQL 16+.
- **Direct PostgreSQL endpoint vs. Supabase poolers:**
  - **Direct PostgreSQL endpoint** (`db.<project-ref>.supabase.co:5432`): Direct connection to the PostgreSQL server (not a pooler). Supports `SET LOCAL ROLE` and transactional DDL for Alembic migrations, though it may require IPv6 connectivity unless the Supabase IPv4 add-on is enabled.
  - **Supabase Session Pooler (session mode, port `5432`):** Session-mode connection pooler (`<region>.pooler.supabase.com:5432`). Holds a dedicated backend session per client connection, supports `SET LOCAL ROLE` and transactional DDL, and is the recommended IPv4-compatible option for running Alembic migrations (`MIGRATION_DATABASE_URL` as `guardaxis_migrator`) or runtime connections when the direct endpoint is unreachable over IPv4.
  - **Supabase Transaction Pooler (transaction mode, port `6543`):** Transaction-mode pooling (`<region>.pooler.supabase.com:6543`). **Do not** use Transaction Pooler for Alembic migrations (`0005`–`0013` require session-consistent `SET LOCAL ROLE` and transactional DDL).

### Post-Migration Verification Queries

```sql
SELECT rolname, rolsuper, rolcanlogin, rolcreaterole, rolcreatedb, rolbypassrls
FROM pg_catalog.pg_roles
WHERE rolname LIKE 'guardaxis_%'
ORDER BY rolname;

SELECT r.rolname AS role, m.rolname AS member, am.inherit_option, am.set_option, am.admin_option
FROM pg_catalog.pg_auth_members am
JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
JOIN pg_catalog.pg_roles m ON m.oid = am.member
WHERE r.rolname LIKE 'guardaxis_%' OR m.rolname LIKE 'guardaxis_%'
ORDER BY r.rolname, m.rolname;

SELECT p.proname, r.rolname AS owner
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
WHERE n.nspname = 'public' AND p.proname LIKE 'fn_%'
ORDER BY p.proname;
```

The current migration head is `0017_phase2_failure_policy_store`. Release validation must run a fresh PostgreSQL 16 upgrade, a second idempotent upgrade, a downgrade to `0016_q2_binding_provisioning`, and a re-upgrade to `0017`. Existing active bindings are marked legacy-unverified by migration `0016_q2_binding_provisioning` and require authoritative OpenBao verification before runtime resolution. The durable Failure Policy store refuses downgrade while policy records exist.

For OpenBao-enabled deployments, configure the HTTPS endpoint, CA certificate, runtime Secret ID delivery file, and a separate `OPENBAO_PROVISIONING_TOKEN`. The provisioning token is control-plane-only and must never be used as a runtime AppRole credential or stored in PostgreSQL.

Release status: the workflow provisions disposable PostgreSQL 16 databases; live OpenBao provisioning requires the dedicated harness and is reported separately from unit and mocked transport tests.

## Health endpoints

`GET /health` is liveness only. `GET /health/ready` (also available under
`/api/health/ready`) returns HTTP 200 only after startup recovery, policy
validation, and mandatory dependency checks succeed; otherwise it returns
HTTP 503 with a safe dependency-state summary. Checks are bounded and cached,
and readiness is withdrawn during shutdown.

## Single-URL Render deployment

The backend service can serve the production React operator console at `/` when
Render builds `frontend/dist` in the same service. Configure the existing
backend Render service with this build command:

```bash
pip install -r requirements.txt && npm --prefix frontend ci && npm --prefix frontend run build
```

Keep the start command pointed at `backend.main:app`, for example:

```bash
uvicorn backend.main:app --host 0.0.0.0 --port $PORT
```

The frontend build is optional locally; without `frontend/dist`, `/` remains a
404 while the API and health endpoints continue to work.

The service exposes `build_commit` and `frontend_assets` in `/health` and
`/api/health`. Render-backed deployments populate `build_commit` from the
non-secret `RENDER_GIT_COMMIT` value; other build systems can set
`BUILD_COMMIT_SHA`. Use the read-only verifier after a deployment:

```powershell
python scripts/verify_deployment.py https://guardrails-2-0.onrender.com --expected-commit <commit-sha>
```

The verifier checks the public shell, demo shell, liveness, readiness, and
OpenAPI endpoints. It never performs authentication, mutation, migration, or
destructive recovery actions.

## Failure Policy Initialization

Non-local deployments require at least one signed Failure Policy bundle
registered in PostgreSQL (`failure_policy_bundles` / `failure_policy_state`)
before `/health/ready` reports `200` (`ready`). See
[FAILURE_POLICY_RUNBOOK.md](FAILURE_POLICY_RUNBOOK.md) for the offline Ed25519
`keygen`, `sign`, `guardaxis_control_plane` `register`, key rotation,
revocation, and LKG recovery procedures.
