# GuardAxis production deployment report

Date: 2026-12-27  
Repository: `Singh4Ashmeet/GuardRails_2.0`  
Production URL: `https://guardrails-2-0.onrender.com/`

## Decision

**DEPLOYED — EXTERNAL VERIFICATION REMAINS**

The hardened repository state was committed, pushed to GitHub, deployed by
Render, and verified through public non-mutating checks. Production cannot be
called fully verified until the provider-side database, Redis, OpenBao,
worker, backup, and authenticated-flow evidence listed below is collected.

## Original blockers and root causes

- The deployed frontend fingerprint did not match the local build because the
  service was running the earlier `dcd7f6b` release while the hardened checkout
  was dirty and unpublished.
- Deployment identity was not exposed by the health response, preventing a
  direct source-to-runtime comparison.
- No repeatable post-deploy smoke verifier existed for the public shell,
  readiness, OpenAPI, and asset fingerprint.
- Provider-side role/RLS, Redis security, OpenBao, worker, backup, restore,
  alerting, and authenticated-flow evidence was unavailable to the initial
  assessment.

## Changes released

- Backend hardening for authorization, tenant assignment, Redis failure
  behavior, audit/analytics error handling, policy lifecycle, bounded admin
  operations, and policy runtime/readiness.
- Application-policy routes, SDK/native/Rust enforcement support, conformance
  fixtures, security tests, and operational documentation.
- `/health` and `/api/health` now return the non-secret source commit and the
  built frontend asset names.
- Added `scripts/verify_deployment.py` for read-only public deployment checks.
- Added Git exclusions for local artifacts and signing material.

## Database, Redis, OpenBao, and Render changes

- Database changes: none executed against production; no migration was run.
  Local disposable PostgreSQL verification was completed before the release.
- Redis changes: none; production Redis was not flushed or mutated.
- OpenBao changes: none; production OpenBao was not accessed or reconfigured.
- Render changes: the existing `GuardRails_2.0` web service auto-deployed from
  `main`. Its configured build and start commands were inspected through the
  Render API; no secret values were displayed or changed.
- Worker changes: no Render worker was created. The standalone SIEM worker
  remains an externally unverified operational requirement when SIEM is
  enabled.

## Verification evidence

Local release checks:

- Backend: `301 passed, 100 skipped, 0 failed`.
- Disposable CI-equivalent security slice: `134 passed, 0 failed, 0 skipped`.
- Frontend ESLint and production build: passed.
- Rust format, workspace tests, and clippy with `-D warnings`: passed.
- Python compilation and Git diff checks: passed.

GitHub and Render:

- Release commit: `988bb1e` (`Release GuardAxis production hardening`).
- Verifier fix commit: `fa7105b` (`Fix deployment verifier for HTML routes`).
- Push: `main -> origin/main` succeeded; no force-push was used.
- Render deployment: `dep-dcog6mi9lscs73csaptg`, status `live`.
- Deployed SHA: `fa7105bfa16525983412dc52414ab74bbfe7b218`.

Public verifier results:

| Endpoint | Result |
| --- | --- |
| `/` | HTTP 200 |
| `/demo` | HTTP 200 |
| `/health` | HTTP 200; commit and asset fingerprint matched |
| `/api/health` | HTTP 200; commit and asset fingerprint matched |
| `/health/ready` | HTTP 200 |
| `/openapi.json` | HTTP 200 |

## Remaining limitations

- No authenticated production login, tenant-isolation request, or mutating
  core API request was executed.
- Production PostgreSQL role separation, RLS, migration head, schema drift,
  backup/PITR, and restore evidence remain unverified.
- Production Redis TLS/authentication, failover, persistence, and outage
  recovery remain unverified.
- OpenBao is not enabled in the inspected Render environment; its production
  custody, rotation, and recovery posture remains unverified.
- No separate Render worker service is configured or evidenced.
- Monitoring, alert ownership, backup RPO/RTO, and restore drills remain
  provider/operator responsibilities.
- Signing-key revocation remains the documented process-local/configuration
  snapshot contract; it is not immediate global revocation.

## Rollback

Use the Render dashboard or API to redeploy the previous known-good Render
deployment `dep-dcog5js9v7es73de9fe0` for commit `dcd7f6b`, preserving the
failed deployment evidence. Do not run database downgrades as a deployment
rollback. Any migration rollback requires a separately reviewed, recoverable
database procedure.
