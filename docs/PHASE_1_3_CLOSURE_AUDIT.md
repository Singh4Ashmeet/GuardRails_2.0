# Phase 1.3 Closure Audit

Date: 2026-12-10  
Branch: `main`  
HEAD: `927f477` (working tree contains uncommitted remediation changes)

## Verdict

**CLOSED for the documented Phase 1.3 security exit criteria.**

The mandatory TRD Phase 1.3 PostgreSQL/RLS criteria and the repository’s
security release gate executed against disposable PostgreSQL 16, Redis 7, and
OpenBao 2.7.3 TLS infrastructure. No production or external SIEM endpoint was
contacted. Hosted CI and production deployment were not independently queried
or claimed green.

## Acceptance mapping

| Requirement | Classification | Evidence |
|---|---|---|
| Tenant-bound identity and membership resolution | Implemented and verified | Phase 1.3 tenant/backfill/auth tests; Q2 broker adversarial tests |
| Human/machine principal separation and RBAC | Implemented and verified | Q2 control-plane/broker suite: 87/87 passed |
| Independent PostgreSQL roles and grants | Implemented and verified | Q2 role validation and migration tests on PostgreSQL 16 |
| ENABLE/FORCE RLS and malformed/unset context fail-closed | Implemented and verified | Live RLS, binding, export, retention, and SIEM suites |
| Cross-tenant administrative mutation isolation | Implemented and verified | Phase 1.3.5.7 targeted live test and Q2 adversarial tests |
| Session lifecycle and Redis failure behavior | Implemented and verified | Live broker/Redis tests and Redis failure cases |
| Durable SIEM outbox, leases, retries, DLQ, replay | Implemented and verified | 3 live PostgreSQL outbox tests; hardening and worker tests |
| SIEM SSRF and transport pinning | Implemented and verified | 36 focused tests plus live SIEM aggregate; local TLS SNI/Host/cert tests |
| Secret/error sanitization | Implemented and verified | Authorization scheme/representation, URL, runtime-token tests |
| OpenBao identity separation and binding lifecycle | Implemented and verified | TLS bootstrap plus live OpenBao/Q2 suites |
| Encrypted exports, historical references, retention/rewrap | Implemented and verified | Q2 export/retention suites |
| CI required-skip enforcement | Implemented and verified | `ci_require_no_skips.py`: 87 tests, 0 skipped |

## Live evidence

- PostgreSQL: `postgres:16-alpine`, PostgreSQL 16; roles provisioned by
  `scripts/ci_provision_pg_roles.py` into an isolated database.
- Redis: `redis:7-alpine`, used on an isolated host port.
- OpenBao: `ghcr.io/openbao/openbao:2.7.3`, TLS enabled; bootstrap verified
  initialization/unseal, provisioning/runtime separation, and tenant policy
  isolation.
- Migration head: `0016_q2_binding_provisioning`.
- SIEM aggregate: **42 passed, 0 failed, 0 errors, 0 skipped**.
- CI-equivalent Q2 release gate: **87 passed, 0 failed, 0 errors, 0 skipped**.
- Frontend: `npm run lint` and `npm run build` passed.
- Hygiene: 180 tracked files scanned; 0 secret/hygiene violations.

## Known non-blocking follow-up

The historical `test_postgres_migration_and_composite_constraints_when_configured`
assertion compares the schema at revision 0003 with the current head ORM and
reports Q2-only columns (`audit_scope`, `chain_version`, `chain_seq`). It is a
stale historical parity assertion, not a Phase 1.3 exit criterion; it should be
re-scoped to the revision under test in a later test-maintenance change.

## Changed implementation surface

- `backend/services/siem_forwarder.py`: strict destination policy, DNS answer
  validation, pinned TCP transport, TLS/redirect controls, and sanitization.
- `backend/workers/siem_outbox_worker.py`: explicit forwarder injection for the
  subprocess lifecycle test; production default remains unchanged.
- SIEM/Phase 1.3 test fixtures: migration-admin DSN usage and isolated socket
  facade where required by live tests.
- `backend/tests/test_phase1_3_5_6_siem_ssrf.py`: adversarial and local TLS
  transport coverage.

No Phase 1.3 migration was modified.
