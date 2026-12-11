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

The app can create/update the MVP schema on startup. For stricter pilot deployments, apply the Day 3 Alembic migration:

```bash
alembic upgrade head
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
