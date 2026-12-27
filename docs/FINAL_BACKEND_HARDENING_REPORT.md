# Final backend hardening verification

Date: 2026-12-27  
Scope: `D:\GuardAxis` local checkout only

## Result

The original baseline run was reproduced as:

```text
python -m pytest -q -rs --junitxml=artifacts/backend-hardening-final.xml backend/tests
301 passed, 100 skipped, 0 failed, 42 warnings
```

The complete machine-readable inventory of all 100 original skipped nodes,
including their exact module, parametrized test name, and original skip reason,
is [`artifacts/backend-hardening-final.xml`](../artifacts/backend-hardening-final.xml).
It contains 100 `<testcase>` elements with `<skipped>` children; one is a
module-level H2.7 HTTP collection skip and the remaining 99 are individual
nodes.

## Original skip disposition

| Original nodes | Dependency / classification | Final disposition | Release impact |
| ---: | --- | --- | --- |
| 1 | H2.7 HTTP integration; disposable PostgreSQL roles | Executed; passed as part of the CI-equivalent security slice | No local blocker |
| 11 | PostgreSQL 16 bootstrap role tests | Executed; 11 passed | No local blocker |
| 2 | Native H2.7 SDK sync tests | Executed with the local PyO3 build; 2 passed | No local blocker in verified native environment |
| 2 | H3.8 multi-process PostgreSQL audit tests | Executed with disposable PostgreSQL 16; 2 passed | No local blocker |
| 1 | Hard-coded unauthenticated Redis probe on `127.0.0.1:6379` | Still skipped; that port is occupied by an unrelated local process and the test has no DSN override | Optional probe only; authenticated Redis coverage passed |
| 1 | Authenticated Redis session lifecycle | Executed with disposable authenticated Redis; passed | No local blocker |
| 1 | PostgreSQL tenant schema migration | Executed on a clean disposable database; passed after historical-schema assertion repair | No local blocker |
| 1 | PostgreSQL legacy backfill | Executed on a clean disposable database; passed | No local blocker |
| 2 | Auth/tenant Redis and SECURITY DEFINER checks | Executed; both passed | No local blocker |
| 1 | PostgreSQL RLS role separation | Executed on a clean disposable database; passed | No local blocker |
| 2 | SIEM outbox | Executed; both passed | No local blocker |
| 2 | SIEM hardening | Executed; both passed | No local blocker |
| 1 | Admin authorization | Executed; passed | No local blocker |
| 2 | RLS compatibility | Executed; both passed after correcting the stale 0005 assertion | No local blocker |
| 1 | Failure-policy CLI PostgreSQL E2E | Executed; passed | No local blocker |
| 2 | Failure-policy registry concurrency/RLS | Executed in the CI-equivalent slice; both passed | No local blocker |
| 1 | Binding resolver | Executed; passed | No local blocker |
| 1 | Compliance retention schema | Executed; passed | No local blocker |
| 2 | Control-plane audit PostgreSQL/broker | Executed; both passed | No local blocker |
| 9 | End-to-end PostgreSQL migration nodes | Executed; all passed | No local blocker |
| 1 | Export manifest registration | Executed; passed | No local blocker |
| 1 | OpenBao bindings PostgreSQL schema | Executed; passed | No local blocker |
| 2 | OpenBao live tenant lifecycle and invalid-credential behavior | Executed against disposable OpenBao 2.7.3 with TLS; both passed | No local blocker |
| 49 | PostgreSQL role-validation parametrized nodes | Executed; all passed | No local blocker |
| 1 | Tenant compliance export RLS | Executed; passed | No local blocker |

The rows total 100 original nodes. Therefore the final accounting is **99
executed and passed, 1 intentionally environment-skipped, 0 unexplained**.

## Fixes made during this continuation

### Historical schema assertion

`backend/tests/test_phase1_3_1_tenant_schema.py` now scopes its column
comparison to the tables owned by revision 0003 and excludes columns introduced
later by revision 0008. The previous comparison incorrectly compared a
historical database revision with the current `Base.metadata`.

### 0005 versus 0008 nullability

`backend/tests/test_phase1_3_5_rls_compatibility.py` now checks the current
schema contract. Revision 0005 correctly makes legacy tenant columns NOT NULL
after the explicit 0004 backfill. Revision 0008 intentionally makes
`audit_events.tenant_id` nullable again so platform-scope audit events can have
no tenant. No historical migration was changed.

## Disposable verification

- PostgreSQL 16: fresh migration to Alembic head, role bootstrap, RLS,
  concurrency, broker, policy, retention, export, migration upgrade/downgrade,
  and H3.8 multi-process checks passed.
- Redis 7: authenticated session, tenant isolation, rate limiting, and broker
  checks passed with an isolated password-protected instance.
- OpenBao 2.7.3: disposable TLS instance passed tenant isolation, AppRole
  authentication, denied cross-tenant access, denied provisioning identity
  transit access, invalid credential, and unavailable-service checks.

The CI-equivalent security slice completed with **134 passed, 0 failed, 0
skipped**.

## Distributed revocation decision

The current product contract explicitly documents the proxy and H2 registry as
using a process-local startup revocation snapshot. The authoritative mechanism
is deployment configuration (`FAILURE_POLICY_REVOKED_KEYS`) plus durable
PostgreSQL policy recovery; Redis is used for sessions/rate limiting, not as a
signed-policy revocation authority. The implementation therefore does not claim
cross-worker revocation propagation, and no unapproved production protocol was
invented in this pass.

If the product requirement changes to distributed signing-key revocation, it is
an architecture gate requiring an approved authoritative store, monotonic
revision format, refresh/freshness bound, worker restart semantics, and a
two-process fail-closed test. Production release must not advertise that
capability until that contract is approved and implemented.

## Remaining release limitations

- Render/managed PostgreSQL, managed Redis, and managed OpenBao were not
  accessed. Only disposable local equivalents were verified.
- The optional unauthenticated Redis probe remains skipped because its fixed
  port is occupied locally; the security-relevant authenticated Redis tests
  passed.
- Distributed signing-key revocation is not part of the current contract and
  remains a documented architecture decision, not an implemented guarantee.
- Production deployment verification, multi-platform native wheels, and the
  existing frontend/browser release gates remain outside this backend pass.

## Final status

**BACKEND HARDENING PARTIALLY COMPLETE — EXTERNAL VERIFICATION REQUIRED**

