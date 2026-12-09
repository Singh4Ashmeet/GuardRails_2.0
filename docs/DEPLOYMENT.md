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

## Migrations

The app can create/update the MVP schema on startup. For stricter pilot deployments, apply the Day 3 Alembic migration:

```bash
alembic upgrade head
```

The current migration head is `0016_q2_binding_provisioning`. Release validation must run a fresh PostgreSQL 16 upgrade, a second idempotent upgrade, a downgrade to `0015_q2_binding_lock_helper`, and a re-upgrade to `0016`. Existing active bindings are marked legacy-unverified by this migration and require authoritative OpenBao verification before runtime resolution.

For OpenBao-enabled deployments, configure the HTTPS endpoint, CA certificate, runtime Secret ID delivery file, and a separate `OPENBAO_PROVISIONING_TOKEN`. The provisioning token is control-plane-only and must never be used as a runtime AppRole credential or stored in PostgreSQL.

Release status: the workflow provisions disposable PostgreSQL 16 databases; live OpenBao provisioning requires the dedicated harness and is reported separately from unit and mocked transport tests.
