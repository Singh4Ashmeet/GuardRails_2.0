# GuardAxis production-readiness report

Assessment date: 2026-12-27  
Repository: `D:\GuardAxis`  
Production URL: `https://guardrails-2-0.onrender.com/`  
Initial assessment mode: read-only. The initial assessment performed no
production writes, migrations, restarts, policy changes, credential access,
commits, pushes, or deployments.

## Post-deployment update

The reviewed hardening release was pushed to GitHub and deployed through the
existing Render web service. The final live deployment is:

- Git commit: `fa7105bfa16525983412dc52414ab74bbfe7b218`
- Render deployment: `dep-dcog6mi9lscs73csaptg`
- Deployment status: `live`
- Deployment window: `2026-12-27T12:23:54Z` to `2026-12-27T12:25:22Z`
- Health-reported commit: `fa7105bfa16525983412dc52414ab74bbfe7b218`
- Frontend assets: `index-CYIZ84B_.js`, `index-BBCCOs15.css`,
  `AdminPanel-BC4-D7ub.js`, `ComplianceExport-DQ8xsSWV.js`,
  `MetricsDashboard-CKa5cG9Y.js`

The read-only deployment verifier returned HTTP 200 for `/`, `/demo`,
`/health`, `/api/health`, `/health/ready`, and `/openapi.json`. No
authenticated or mutating production request was made.

## Executive summary

GuardAxis has strong local implementation evidence. The scoped backend suite
passes with `301 passed, 100 skipped, 0 failed`; the skipped integration nodes
were subsequently classified, with 99 executed successfully against disposable
PostgreSQL/Redis/OpenBao/native environments. The CI-equivalent security slice
passed `134 passed, 0 failed, 0 skipped`. Rust, PyO3, conformance, frontend
lint, and frontend build evidence is recorded in the implementation inventory.

The public Render service is reachable. Read-only probes returned:

- `/health`: HTTP 200, version `0.3.0`.
- `/api/health`: HTTP 200, version `0.3.0`.
- `/health/ready`: HTTP 200, `ready`, policy state `recovered`.
- `/`: HTTP 200 and the GuardAxis operator-console HTML.
- `/demo`: HTTP 200 and the operator-console HTML shell.
- `/openapi.json`: HTTP 200, API version `0.3.0`.

Readiness reported PostgreSQL and Redis healthy, while PostgreSQL WAL capacity
was `degraded` with the documented reason
`wal_capacity_unverified_operational_only`.

The deployment identity and frontend fingerprint are now established. The
remaining database, Redis, OpenBao, worker, backup, alerting, RPO/RTO, and
authenticated-flow items below remain externally unverified.

## Final release decision

**DEPLOYED — EXTERNAL VERIFICATION REMAINS**

The live deployment and public smoke checks passed. This decision preserves
the unresolved provider and authenticated-flow evidence gaps rather than
claiming that they were tested.

## Actual architecture

### Application and deployment

- The intended production shape is a FastAPI backend served by Uvicorn.
- The backend can serve `frontend/dist` from the same service, producing the
  single Render URL for the operator console and API.
- The frontend uses same-origin `/api` requests by default.
- The repository has no backend `render.yaml`, Dockerfile, or worker service
  manifest. The documented Render build/start commands are dashboard
  configuration, not repository-enforced configuration.
- The repository contains one standalone SIEM outbox worker:
  `python -m backend.workers.siem_outbox_worker`. No evidence establishes that
  a corresponding Render worker process is deployed.

### Data and dependencies

- Runtime PostgreSQL access is intended to use `DATABASE_URL` with
  `guardaxis_app`.
- Alembic migrations are intended to use a separate
  `MIGRATION_DATABASE_URL` with `guardaxis_migrator`.
- PostgreSQL roles also include `guardaxis_control_plane`,
  `guardaxis_auth_broker`, and two `NOLOGIN` SECURITY DEFINER owner roles.
- Redis supplies sessions, rate limits, and selected queue/compatibility state.
  Non-local Redis failures are designed to fail closed rather than silently
  use process memory.
- OpenBao is configuration-enabled and is used for tenant binding/runtime
  transit workflows when `OPENBAO_ENABLED=true`.
- Signed failure-policy state is durable in PostgreSQL at migration head
  `0017_phase2_failure_policy_store`.
- Key revocation is currently a process-local/configuration snapshot contract;
  cross-worker immediate revocation is not implemented or claimed.

### Observability

The repository exposes `/health`, `/health/ready`, Prometheus metrics, JSON
metrics, structured application logs, and a durable SIEM outbox. The repository
does not establish an external alerting system, alert ownership, paging policy,
or production dashboard configuration.

## Render assessment

### Verified read-only evidence

The public service was reachable through Cloudflare with the origin identified
as Uvicorn. The operator-console HTML and API routes responded successfully.
Repeated health probes succeeded after one initial timeout. The readiness
response reported:

```text
postgresql: healthy / mandatory / FAIL_CLOSED
postgresql_wal: degraded / mandatory / wal_capacity_unverified_operational_only
redis: healthy / mandatory / FAIL_CLOSED
policy_state: recovered
```

### Not verified

- Render service ID, latest deployment ID, deployed commit SHA, and deployment
  timestamp.
- Render build command, start command, instance size, region, worker count, and
  restart history.
- Presence of every documented production variable. Values were not requested
  or displayed.
- Whether `DATABASE_URL` uses `guardaxis_app` rather than a migrator or owner
  role.
- Whether a separate SIEM worker is running.
- Whether the deployed backend and frontend include the current dirty checkout.

### Finding PR-001 — deployed release identity is unverified

Classification: **HIGH — EXTERNALLY UNVERIFIED**  
Impact: Production may be running an older or differently configured build than
the hardened local checkout. The differing frontend asset fingerprints make
the current deployment identity impossible to infer from the repository alone.
  
Required action: From the Render dashboard or Render API, record the service,
deployment, commit SHA, build command, start command, and non-secret variable
names. Confirm the SHA corresponds to the reviewed release artifact before
release approval.

## PostgreSQL/Supabase assessment

### Local evidence

Disposable PostgreSQL 16 verification passed migration, role bootstrap, RLS,
broker, concurrency, policy, retention, export, downgrade/re-upgrade, and
multi-process audit checks. The implementation defines separate migrator,
runtime, control-plane, broker, and function-owner roles. Runtime RLS is
designed to fail closed and local tests verify the runtime app role does not
bypass RLS.

### Production evidence unavailable

No production DSN was used, and no production database queries were executed.
The following therefore remain unverified:

- PostgreSQL version and migration revision in Supabase.
- Effective role attributes and memberships.
- `guardaxis_app` runtime privileges and RLS enforcement.
- SECURITY DEFINER function ownership and grants.
- Required extensions and connection limits.
- SSL mode and pooler endpoint mode.
- Migration drift.
- Supabase backup retention, PITR configuration, and restore test.
- Whether audit, policy, retention, and binding tables are covered by backup.

### Finding PR-002 — managed database security and recovery are unverified

Classification: **HIGH — EXTERNALLY UNVERIFIED**  
Impact: A healthy readiness probe proves connectivity, not least privilege,
tenant isolation, migration state, backup coverage, or recoverability.  
Required action: Perform a read-only production role/RLS/migration inspection,
record the result without credentials, and separately obtain provider backup
and PITR evidence plus a disposable restore drill. Do not run migrations from
the application service.

## Redis assessment

### Local evidence

Authenticated Redis integration, tenant session isolation, rate limiting,
broker flow, and non-local fail-closed behavior passed against disposable Redis
7. The code explicitly avoids process-memory fallback for security-sensitive
state in non-local environments.

### Production evidence unavailable

The readiness endpoint reports Redis healthy, but it does not prove:

- Authentication and TLS enforcement.
- Endpoint, database, ACL, and certificate configuration.
- Connection pool limits and timeout values in Render.
- Persistence/failover configuration.
- Session revocation behavior during an outage and after recovery.
- Monitoring and alerting for Redis failure.

### Finding PR-003 — managed Redis security and recovery are unverified

Classification: **HIGH — EXTERNALLY UNVERIFIED**  
Impact: Session, rate-limit, and queue guarantees depend on the deployed Redis
configuration; the local fail-closed implementation cannot prove that the
managed service is configured correctly.  
Required action: Review non-secret Redis configuration, TLS/authentication,
failover and persistence settings, then run outage/recovery verification only
against a disposable or approved staging environment.

## OpenBao and secret management

### Local evidence

The disposable OpenBao 2.7.3 TLS harness passed AppRole authentication, tenant
isolation, denied cross-tenant access, denied provisioning-identity transit
access, invalid-credential behavior, and unavailable-service behavior. The
repository separates provisioning credentials from runtime credentials and
does not store Secret IDs in PostgreSQL or API responses.

### Production evidence unavailable

No production OpenBao endpoint, token, policy, certificate, or secret was
accessed. The public readiness response did not show an OpenBao dependency in
the observed response, so it cannot establish whether OpenBao is enabled,
optional, or bypassed in the deployed service.

Unverified items include authentication method, TLS trust, token TTL and
revocation, policy separation, rotation, audit logging, outage recovery, and
OpenBao backup/recovery.

### Finding PR-004 — production secret-management posture is unverified

Classification: **HIGH — EXTERNALLY UNVERIFIED**  
Impact: OpenBao-dependent binding/export features may not have the assumed
runtime custody and recovery guarantees.  
Required action: Verify only the presence and names of required production
configuration, then use an approved staging or non-destructive control-plane
check to confirm TLS, AppRole boundaries, token lifetime, rotation, and outage
behavior. Never print secret values.

## Authentication, tenant isolation, and security boundaries

Local evidence covers authentication, RBAC, platform-admin separation, API-key
hashing, tenant isolation, PostgreSQL RLS, assignment authorization, session
revocation, rate limits, bounded exports, request limits, and sanitized errors.
The backend hardening repairs are recorded in
`docs/FINAL_BACKEND_HARDENING_REPORT.md` and the implementation ledger.

The public deployment exposes health and OpenAPI metadata, but no authenticated
or mutating production request was made. Therefore the deployed-version match,
runtime role, CORS allowlist, API-key configuration, session backend, and
object-level authorization behavior remain externally unverified.

## Policy lifecycle and revocation

The verified local contract is:

1. Signed failure-policy bundles are stored durably in PostgreSQL.
2. Startup recovery validates active and last-known-good candidates.
3. Expiry, invalid signatures, scope mismatch, rollback, and revoked keys fail
   closed.
4. `FAILURE_POLICY_REVOKED_KEYS` is configuration delivered to each process.
5. The proxy and registry use a process-local revocation snapshot.
6. Redis is not the authoritative signing-key revocation source.

This is not immediate global revocation. A key revoked in configuration can
remain effective in an already-running process until that process receives the
configuration and restarts or otherwise reloads it. No measured production
propagation bound exists. The current product contract documents this as a
limitation rather than promising distributed revocation.

### Finding PR-005 — no cross-worker immediate signing-key revocation

Classification: **ACCEPTED LIMITATION under the current contract; HIGH if
immediate global revocation is a product requirement**  
Impact: A compromised signing key is not guaranteed to stop every already-live
worker at the same instant.  
Required action: Keep revocation changes restart-based with an explicit
operator runbook, or approve and implement an authoritative monotonic
revocation source, freshness bound, worker propagation, outage fail-closed
behavior, and two-process verification before claiming that guarantee.

## Audit, evidence, and disaster recovery

Local H3.8 tests verified concurrent PostgreSQL audit writes, advisory-lock
scopes, hash-chain integrity, RLS isolation, rollback behavior, and process
recovery. SIEM outbox tests and bounded export controls also passed.

Production backup inclusion, retention, export artifact recovery, chain
verification after restore, and incident-investigation procedures are not
evidenced. The repository contains design-level backup references in the TRD,
but no operational backup schedule, restore record, RPO, RTO, backup owner, or
restore-verification cadence.

### Finding PR-006 — disaster recovery is not operationally evidenced

Classification: **HIGH — EXTERNALLY UNVERIFIED**  
Impact: A healthy service and passing audit tests do not establish recovery of
audit evidence, policy state, tenant data, OpenBao state, or signing-key
metadata after provider or operator failure.  
Required action: Define owner-approved RPO/RTO and retention values, document
backup/PITR coverage, and perform a recurring disposable restore drill that
verifies migrations, policies, audit chains, and application startup.

## Monitoring and incident response

The repository documents health endpoints, Prometheus metrics, structured logs,
SIEM forwarding, and troubleshooting steps. It does not provide evidence of a
production alerting destination, alert rules, severity mapping, on-call owner,
or tested incident runbooks for database, Redis, OpenBao, policy, audit, worker,
memory, or restart failures.

### Finding PR-007 — operational alert ownership is unverified

Classification: **MEDIUM — EXTERNALLY UNVERIFIED**  
Impact: Operators may see a degraded readiness response without receiving an
actionable alert or having a documented recovery owner.  
Required action: Attach health/metrics/log alerts to an owner and test the
response path for readiness degradation, database/WAL pressure, Redis failure,
OpenBao failure, policy expiry, audit persistence failure, and worker crashes.

## Capacity and reliability

The implementation has bounded request/export sizes, timeouts, queue limits,
rate limits, Redis fail-closed behavior, graceful shutdown logic, and a circuit
breaker. Local tests verify behavior but do not establish production capacity,
memory headroom, worker concurrency, cold-start latency, or database/Redis pool
limits. No production load test was run.

The repository has no explicit Render worker topology or capacity record, and
the frontend has a known non-blocking bundle-size warning. Browser E2E and
multi-platform native packaging are not release-gate evidence.

### Finding PR-008 — capacity and worker topology are unverified

Classification: **MEDIUM — EXTERNALLY UNVERIFIED**  
Impact: The service may be healthy at probe load while queue, SSE, database,
Redis, or memory behavior under operator traffic remains unknown.  
Required action: Record Render instance/worker topology and pool limits, then
run representative staging capacity tests with explicit p95/p99 and resource
budgets.

## Release-process findings

### Finding PR-009 — CI does not reject skips in the complete backend job

Classification: **MEDIUM — RELEASE-PROCESS GAP**  
Evidence: The general backend job runs the full test directory but does not
invoke `scripts/ci_require_no_skips.py`; the no-skips check is limited to a
separate required security subset.  
Impact: A new or regressed environment-gated backend test can remain skipped in
the general CI result without failing the pipeline.  
Required action: Either provision all required disposable services for the
complete backend gate or explicitly classify and gate every allowed skip in a
machine-readable release policy.

### Finding PR-010 — production deployment is not repository-reproducible

Classification: **MEDIUM — RELEASE-PROCESS GAP**  
Evidence: The repository has deployment documentation and a gated Render deploy
hook, but no Render service manifest or post-deploy smoke/rollback verification
job.  
Impact: Dashboard drift can change build/start commands or environment
configuration without a repository review.  
Required action: Add a reviewed deployment manifest or equivalent configuration
record, record the deployed SHA, and run non-mutating post-deploy health,
readiness, version, and asset-fingerprint checks.

## Externally unverified claims

The following claims must not be treated as production evidence until verified
through Render/Supabase/OpenBao/provider records:

- deployed commit and complete hardened code version;
- runtime database role and RLS/privilege state;
- migration head and schema drift;
- Redis authentication, TLS, persistence, failover, and outage recovery;
- OpenBao authentication, policy boundaries, rotation, and recovery;
- worker process availability and SIEM delivery;
- backup/PITR coverage and restore success;
- RPO/RTO, retention, alerting, and on-call ownership;
- production capacity and multi-worker behavior;
- global signing-key revocation propagation.

## Recommended corrective actions

1. Establish the Render deployment identity and non-secret configuration record.
2. Confirm the runtime uses `guardaxis_app` and migrations use only
   `guardaxis_migrator`.
3. Verify Supabase RLS/role state and obtain backup/PITR evidence.
4. Verify Redis auth/TLS/failover and run an approved staging outage/recovery
   test.
5. Verify OpenBao AppRole/TLS/policy/rotation behavior in staging.
6. Confirm and monitor the SIEM outbox worker process.
7. Define and test backup restore, RPO, RTO, ownership, and audit-chain
   recovery.
8. Establish actionable alerts and on-call runbooks.
9. Close the CI skip-policy and deployment-reproducibility gaps.
10. Decide whether process-local revocation is accepted for production; do not
    market it as immediate global revocation.

## Safety confirmation

- No production database, Redis, OpenBao, policy, user, tenant, application, or
  credential was mutated.
- No production secret or environment-variable value was displayed.
- The initial assessment preserved existing modified and untracked worktree
  files; four historical backup files and local signing material remain
  excluded from Git.
- The verified release was committed as `988bb1e` and `fa7105b`, pushed to
  `origin/main`, and deployed by Render without a force-push or rollback.
- `scripts/verify_deployment.py` performed only non-mutating public checks.

