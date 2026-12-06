# GuardAxis CI/CD Release & Deployment Guide

This document describes the GitHub Actions CI pipeline and gated Render production deployment workflow in `.github/workflows/ci.yml`.

## 1. Workflow Triggers
- **Pull requests** targeting `main`
- **Pushes** to `main`
- **Manual dispatch** (`workflow_dispatch`) from the GitHub Actions UI

Top-level workflow permissions are restricted to `contents: read`. `pull_request_target` is never used.

## 2. CI Jobs and Required Checks
All five CI jobs run independently in parallel before any deployment gate:
1. **`backend`** (`Backend Unit & API Tests`):
   - Compiles `backend` and `config` (`python -m compileall -q backend config`).
   - Runs `pytest backend/tests -rs --junitxml=backend-junit.xml`.
   - Uploads `backend-junit.xml` as a build artifact.
2. **`postgres-integration`** (`PostgreSQL 16 & Redis Integration`):
   - Spins up disposable `postgres:16-alpine` and `redis:7-alpine` service containers.
   - Executes `test_phase_q2_role_validation_pg16.py`, `test_phase_q2_e2e_migration_pg16.py`, and `test_phase_q2_control_plane_audit.py` with `GUARDAXIS_TEST_PG16_DSN`.
   - Uploads `pg16-junit.xml` as a build artifact.
3. **`migration-validation`** (`Alembic Migration Graph & Fresh Upgrade`):
   - Verifies a single Alembic head (`0013_phase_q2_reconcile`).
   - Provisions isolated non-superuser PostgreSQL roles (`guardaxis_migrator`, `guardaxis_app`, `guardaxis_auth_fn_owner`, `guardaxis_control_plane`, `guardaxis_auth_broker`, `guardaxis_audit_fn_owner`) in a disposable database.
   - Runs `alembic upgrade head` twice (fresh upgrade + idempotency check) and prints `alembic current`.
4. **`frontend`** (`Frontend Lint & Production Build`):
   - Installs dependencies in `frontend/` using `npm ci` (enforcing `frontend/package-lock.json`).
   - Runs `npm run lint` (`eslint src --ext .js,.jsx`) and `npm run build` (`vite build`).
5. **`security-hygiene`** (`Secret & Hygiene Scan`):
   - Scans all tracked files (`git ls-files`) for forbidden files (`.env`, `*.sqlite3`, `*.db`, `*.pem`, `*.key`) and secret patterns (private keys, GitHub/OpenBao tokens, Render deploy hook URLs).

## 3. Runtime Versions
- **Python:** `3.11` (dependencies from `requirements.txt`, plus `asyncpg==0.30.0` and `psycopg2-binary==2.9.10` for PostgreSQL drivers in CI).
- **Node.js:** `20` (matching `frontend/Dockerfile`), using `npm` with `frontend/package-lock.json`.

## 4. Disposable Test Services
- PostgreSQL integration and migration validation use ephemeral `postgres:16-alpine` containers with test-only credentials (`guardaxis_ci_test_pw`).
- Broker/session integration tests use an ephemeral `redis:7-alpine` container on `127.0.0.1:6379`.
- **No production or staging credentials are used in CI.**

## 5. Render Deployment Trigger (CD)
- **Architecture note:** GuardAxis is a monorepo containing the FastAPI backend (`backend/main.py`, started with `uvicorn backend.main:app`) and a separate Vite/React frontend (`frontend/`).
- The `deploy-production` job runs **only** on `push` to `main` in `Singh4Ashmeet/GuardRails_2.0` **after** all five CI jobs succeed.
- Concurrency group `render-production-deploy` (`cancel-in-progress: false`) prevents overlapping production deployments.
- When `RENDER_DEPLOY_HOOK_URL` is configured, it sends an authenticated `POST` request to Render's deploy hook without printing the URL. If `RENDER_DEPLOY_HOOK_URL` is unset, the job exits cleanly with a notice and does not trigger a deployment.

## 6. Required Secrets & Environment Variables (Names Only)

### GitHub Repository / Environment Secrets
- `RENDER_DEPLOY_HOOK_URL` (scoped to the `production` GitHub Environment only)

### Render Runtime Environment Variables (Configured in Render Dashboard, Never in Git)
- **Application / DB:** `DATABASE_URL`, `REDIS_DSN`
- **Authorization Broker:** `GUARDAXIS_AUTH_BROKER_URL`, `GUARDAXIS_AUTH_BROKER_API_KEY`, `GUARDAXIS_AUTH_BROKER_DATABASE_URL`
- **Migrations (run separately, never via app runtime role):** `MIGRATION_DATABASE_URL`
- **OpenBao:** OpenBao cluster/AppRole/Transit configuration and credentials

## 7. Production Environment Approval Setup
In GitHub (`Settings` → `Environments` → `production`):
1. Create an environment named `production`.
2. Enable **Required reviewers** and assign authorized release approvers.
3. Restrict deployment branches to **`main` only**.
4. Add `RENDER_DEPLOY_HOOK_URL` as an environment secret under `production`.

## 8. Inspecting Failed Actions Runs
1. Open **Actions** → **GuardAxis CI/CD** in `Singh4Ashmeet/GuardRails_2.0`.
2. Select the failing workflow run and failing job (`backend`, `postgres-integration`, `migration-validation`, `frontend`, or `security-hygiene`).
3. Download `backend-junit-report` or `pg16-junit-report` artifacts if needed for test-level tracebacks.

## 9. Disabling or Rolling Back a Deployment
- **Disable CD trigger:** Remove or rotate `RENDER_DEPLOY_HOOK_URL` in the `production` GitHub Environment, or disable auto-deploy in the Render dashboard.
- **Rollback:** Use Render's **Rollback to previous deploy** in the Render dashboard. Do **not** blindly run Alembic downgrades against production without verifying `0009`/`0011` data-preservation guards.

## 10. What CI Deliberately Does Not Do
- Does **not** connect to production or staging databases or OpenBao clusters.
- Does **not** run production Alembic migrations automatically.
- Does **not** run `pull_request_target` or expose production secrets to pull requests or forks.
- Does **not** deploy fork PR code.
