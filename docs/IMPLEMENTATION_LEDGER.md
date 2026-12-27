# GuardAxis implementation ledger

This ledger is the working record for the product transformation brief. The local checkout is authoritative. It records what is verified, what is only designed, and what remains blocked; it does not grant permission to mutate production or release artifacts.

## Milestone 0 — baseline and preservation

Date: 2026-12-26 00:07 IST  
Baseline commit: `dcd7f6b`  
Branch: `main`

### Preservation check

- Tracked worktree changes at audit start: present from the previous transformation pass; preserved.
- Existing untracked paths preserved: `0005_original.py`, `0007_original.py`, `0011_original.py`, `artifacts/`, `backend-junit-local.xml`, `secrets/`, and `test_original.py`.
- No production credentials, environment variables, policy bundles, or database rows were changed.
- No commit, push, merge, or deployment was performed for this transformation pass.

### Baseline verification

| Area | Command/check | Result |
| --- | --- | --- |
| Backend | `python -m pytest -q -rs backend/tests` | 259 passed, 95 skipped, 0 failed, 42 warnings, 75.15s |
| Frontend lint | `npm run lint` in `frontend/` | Passed |
| Frontend build | `npm run build` in `frontend/` | Passed |
| Migrations | `alembic heads` | Single head: `0017_phase2_failure_policy_store` |
| Rust toolchain | `rustc --version`, `cargo --version` | rustc 1.101.0, cargo 1.101.0 |
| Maturin | `maturin --version` | 1.15.0 |
| Live health | `https://guardrails-2-0.onrender.com/health` | HTTP 200, version 0.3.0 |
| Live readiness | `/health/ready` | HTTP 200, ready/recovered; WAL capacity remains operational-only degraded |
| Live demo route | `/demo` | HTTP 200, frontend HTML served |
| Rust workspace | `cargo test --workspace` | 9 passed |
| Rust quality | `cargo fmt --check`; `cargo clippy --workspace --all-targets -- -D warnings` | Passed |
| PyO3 compatibility | `maturin develop --release`; `D:\GuardAxis\.venv\Scripts\python.exe -m pytest -q rust\guardaxis-python\tests` | Wheel built; policy envelope 1 passed; SDK compatibility 11 passed |
| Conformance | `D:\GuardAxis\.venv\Scripts\python.exe scripts\run_conformance.py` | 7 v1 cases passed |
| Proxy smoke | fresh local loopback binary | health 200; unauthorized 401; signed activation 200; tampered activation 422; injection DENY |

The root-level `pytest` command was deliberately not used because an existing untracked `test_original.py` contains invalid/null-byte content. That file was left untouched; the scoped backend suite is the baseline.

## Current capability ledger

| Capability | Status | Evidence | Important boundary |
| --- | --- | --- | --- |
| Guardrail pipeline | Implemented | `backend/pipeline/`, backend suite | Existing service remains Python-based; Rust core is a separate SDK/proxy slice and is not yet the backend evaluator |
| Human auth, machine API keys, RBAC, tenant isolation | Implemented | `backend/middleware/`, auth routers, migrations, security tests | Production changes remain out of scope here |
| Audit events, hash chain, compliance export, SIEM outbox | Partial | `backend/db/audit_events.py`, `backend/services/compliance_export.py`, SIEM tests | Not yet the full signed evidence-WAL/checkpoint contract |
| OpenBao control plane and failure-policy registry | Implemented | OpenBao services, migrations through `0017`, security gate | Live production mutation is intentionally not performed |
| GuardAxis SDK | Partial | `guardaxis/`, `docs/SDK.md`, SDK tests, PyO3 bridge, conformance vectors, `backend/tests/test_h27_sdk_sync_integration.py` | Native signed-policy activation, real loopback HTTP sync, and bounded retry are verified; wheel matrix and release artifacts remain |
| Operator console, public landing, sign-in, demo | Implemented | `frontend/src/App.jsx`, public/developer components, lint/build | Browser E2E and final legal review remain |
| Rust core | Partial / implemented slice | `rust/guardaxis-core`, 9 tests | Evidence WAL, full compiler, RFC 8785 exhaustive number handling, and complete distribution remain |
| PyO3 binding/package | Partial / implemented slice | `rust/guardaxis-python`, `guardaxis/native.py`, native policy test | Linux/aarch64 wheel CI and stress tests remain |
| Standalone proxy | Partial / implemented slice | `rust/guardaxis-proxy`, local smoke test | Loopback HTTP only; no remote TLS/gRPC, streaming, or remote distribution |
| Application lifecycle APIs | Implemented | `backend/routers/applications.py`, 2 tests | UI for create/revoke and application detail remain |
| Public product routes | Implemented as explicit product/trust pages | `frontend/src/components/PublicPage.jsx` | Browser E2E and final legal review remain |
| Developer workspace | Partial | `frontend/src/components/DeveloperWorkspace.jsx` | Application detail, activity, and credentials UI remain |
| CI/CD release gates | Partial | `.github/workflows/ci.yml` | Rust/native conformance jobs exist; browser, license, multi-platform wheel, proxy conformance, and H2.7 dedicated CI wiring remain |
| Legal/public product docs | Partial | Existing PRD/TRD/ADR/operations docs | Privacy, terms, AUP, subprocessors, and final public IA remain |

## Planned execution order

1. Provision disposable PostgreSQL, Redis, and OpenBao services and re-run the 95 skipped integration nodes.
2. Complete policy loading, proxy conformance/isolation, and the multi-platform wheel matrix.
3. Implement the signed evidence WAL/checkpoint/tombstone stages with crash-recovery tests.
4. Complete developer application detail, credential lifecycle, and event activity views.
5. Add frontend unit/Playwright scenarios, license audit, and publishable release artifacts.
6. Re-run all gates, review the inventory, and request explicit release authorization.

## Open blockers and decisions

- Rust and Cargo are installed locally at 1.101.0; native CI jobs are defined, but multi-platform release builds remain unverified.
- The existing architecture documents describe the Rust core, proxy, and evidence model as proposed/planned; implementation must not be represented as complete until code and tests exist.
- Product/legal owners still need to approve the public legal language and retention promises.
- Production deployment remains intentionally frozen for this work session.

## H1 skipped-test classification

`docs/SKIPPED_TEST_AUDIT.md` accounts for all 95 skipped nodes by file, skip
location, count, and prerequisite. The skips are concentrated in disposable
PostgreSQL/RLS (86), Redis (5), OpenBao (2), and mixed broker/database (2)
coverage. No production service or credential was used to remove a skip.

## H2 — signed policy distribution and recovery

### Implemented locally

- Added `docs/POLICY_DISTRIBUTION.md` with the lifecycle call graph, state
  machine, trust model, and explicit H2 boundaries.
- Kept `DurableFailurePolicyRegistry` as the only durable registry. Duplicate
  delivery now rehydrates a fresh worker's active snapshot without changing
  durable state.
- Hardened trusted-key parsing, optional trust validity windows, scope checks,
  duplicate JSON rejection, canonical digest verification, revocation, expiry,
  downgrade, and replay handling.
- Added authenticated machine routes at `/policy/current` and
  `/policy/bundles/{bundle_id}`. Identity comes from the API key; caller-supplied
  tenant/application query values are checked, never trusted.
- Added a Rust signed FailurePolicyBundle verifier, PyO3 activation API, Python
  SDK activation/synchronization boundary, and authenticated loopback proxy
  activation endpoint.
- Added H2 adversarial tests for tampering, duplicate fields, scope, trust
  windows, LKG progression, duplicate delivery, concurrent local activation,
  and cross-layer Rust/PyO3 verification.

### H2.7 verification status

The disposable H2.7 gates executed successfully:

- `python -m pytest -q -rs backend/tests/test_h27_http_integration.py`: **3
  passed**, 1 warning. This used PostgreSQL 16, real `guardaxis_app` and
  `guardaxis_control_plane` roles, real FastAPI ASGI requests, and separate
  spawned recovery processes.
- `D:\GuardAxis\.venv\Scripts\python.exe -m pytest -q -rs backend/tests/test_h27_sdk_sync_integration.py`:
  **2 passed**, 4 warnings. This used a real loopback HTTP server and a native
  CPython 3.11 editable installation.
- H2 registry/CLI PostgreSQL slice: **20 passed**, 1 warning.
- Available-platform wheel check: `maturin build --manifest-path
  rust/guardaxis-python/Cargo.toml --release` built
  `guardaxis_native-0.1.0-cp313-cp313-win_amd64.whl`; clean disposable venv
  installation and native import passed.

The evidence proves row-lock serialization, duplicate rehydration, RLS and
least-privilege runtime access, API-key authentication/expiry/revocation,
scope-substitution denial, LKG recovery in a new process, baseline fallback
after key revocation, and bounded retry with local verification before SDK
activation. No production DSN, policy state, Redis, OpenBao, signing key,
environment variable, commit, push, or deployment was used or changed.

**H2 CLOSED — VERIFIED SCOPE.** The migration defines policy records as
platform-wide, so a valid A2/B1 principal can retrieve the same platform
bundle by design; tenant-owned policy isolation is not implemented and is not
claimed. The H2.8 boundary tests, policy suites, recovery tests, native SDK
tests, Rust/toolchain checks, and Windows x86_64 CPython 3.13 wheel check pass.
Linux and macOS wheel targets remain unverified and are not officially
declared supported. The separate legacy `audit_events.tenant_id` assertion is
documented outside H2.

## Files changed in this pass

Tracked files modified: `.github/workflows/ci.yml`, `.gitignore`, `README.md`, `backend/main.py`, `backend/services/failure_policy_registry.py`, `backend/services/failure_policy_tooling.py`, `docs/PRD.md`, `docs/SDK.md`, `docs/TRD.md`, the ADR files, `frontend/src/App.jsx`, `frontend/src/main.jsx`, `guardaxis/__init__.py`, `guardaxis/client.py`, and `guardaxis/models.py`.

New implementation files: `backend/routers/applications.py`, `backend/routers/policy.py`, `backend/tests/test_applications_router.py`, `backend/tests/test_h2_policy_distribution.py`, `conformance/v1/baseline.json`, `conformance/v1/README.md`, `docs/CONFORMANCE.md`, `docs/IMPLEMENTATION_INVENTORY.json`, `docs/IMPLEMENTATION_LEDGER.md`, `docs/POLICY_DISTRIBUTION.md`, `docs/SKIPPED_TEST_AUDIT.md`, `docs/PROXY.md`, `docs/RUST_CORE.md`, `docs/TESTING.md`, `frontend/src/components/DeveloperWorkspace.jsx`, `frontend/src/components/PublicPage.jsx`, `frontend/src/styles/developer.css`, `frontend/src/styles/public.css`, `guardaxis/native.py`, `pyproject.toml`, `rust/Cargo.toml`, `rust/guardaxis-core/`, `rust/guardaxis-python/`, `rust/guardaxis-python/tests/`, `rust/guardaxis-proxy/`, and `scripts/run_conformance.py`.

H2.7 test files added: `backend/tests/test_h27_http_integration.py` and
`backend/tests/test_h27_sdk_sync_integration.py`. Existing untracked user files
were not included in this list and remain untouched.

## Change log

- 2026-12-25: Created the initial machine-readable inventory and this ledger after the baseline audit. No application or production state was changed.
- 2026-12-25: Added the Rust core, PyO3 bridge, loopback proxy, v1 conformance vectors, application lifecycle API, public product/trust routes, and first developer workspace slice. Local regression gates pass; CI now includes Rust and native conformance gates, while deployment behavior remains unchanged.
- 2026-12-25: Completed H0/H1 verification and skip classification. The backend baseline is 254 passed, 95 environment-gated skips, and 0 failures; all skips are recorded in `docs/SKIPPED_TEST_AUDIT.md`. No production systems were contacted or mutated.
- 2026-12-26: Implemented the H2 local signed-policy slice: registry duplicate rehydration, trust windows, authenticated retrieval, Rust/PyO3 verification, SDK sync boundary, proxy activation, and adversarial tests. Local gates pass, but H2 remains incomplete until disposable PostgreSQL/RLS and full authenticated HTTP distribution integration gates execute.
- 2026-12-26: Executed H2.7 against disposable PostgreSQL 16 and loopback HTTP: PostgreSQL/HTTP/process suite 3 passed, native SDK sync suite 2 passed, and H2 registry/CLI PostgreSQL slice 20 passed. H2 remains incomplete because policy storage is platform-wide rather than tenant-owned and only Windows CPython 3.11 wheel coverage was available.

## H2.8 scope reconciliation and release gate

- 2026-12-26: Reconciled the product-level hybrid policy architecture. The H2
  operational Failure Policy Registry remains intentionally platform-wide under
  migration `0017`; application-specific security policy binding is a separate
  capability. Added `docs/POLICY_SCOPE_MODEL.md` and the corresponding ADR
  clarification. No tenant-owned registry tables or ownership columns were
  added.
- Added adversarial HTTP/service/database boundary coverage for control-plane
  activation, runtime read-only access, response secret hygiene, and global
  policy semantics. The expanded disposable PostgreSQL 16 suite is **25
  passed, 1 warning**: 20 registry/CLI tests plus 5 HTTP/process tests, using
  real `guardaxis_app` and `guardaxis_control_plane` roles.
- Investigated the two broader legacy PostgreSQL failures. The SIEM subprocess
  failure was caused by an unshared ephemeral test encryption secret and is
  fixed in the test harness; the exact test now passes. The nullability failure
  is the documented `audit_events.tenant_id` mismatch between migration `0008`
  and the stale `0005` assertion; it remains an unchanged separate tracked
  issue in `docs/KNOWN_LEGACY_PG_FAILURES.md`.
- The only verified native wheel support is Windows x86_64 CPython 3.13. Linux
  x86_64/aarch64 and macOS are explicitly unverified and not declared
  officially supported. H2 is closed for the verified scope; the remaining
  legacy PostgreSQL assertion is separately tracked outside H2.

## H3.4 active policy expiry and signing-key revocation

The Rust application-policy core now revalidates an active signed bundle at
each inspection. Expiry uses the strict boundary `now >= expires_at`; trusted
key state and configured key validity windows are checked again after
activation. Invalid active state produces explicit fail-closed reasons such as
`ACTIVE_POLICY_EXPIRED`, `ACTIVE_POLICY_SIGNING_KEY_REVOKED`, and
`ACTIVE_POLICY_SIGNING_KEY_EXPIRED`. PyO3 exposes deterministic activation and
inspection-clock test hooks, and the Python SDK blocks before its authoritative
evaluator when the native lifecycle reports invalid or unavailable signed
policy state.

The process-local H2 registry also revalidates active expiry/key state on every
snapshot read, while durable recovery independently validates active and LKG
candidates. No distributed revocation propagation or cross-worker atomicity is
claimed; revocation configuration must reach each worker locally or through a
restart.

## H3.5 audit and evidence integrity hardening

Added `docs/AUDIT_INTEGRITY.md` as the implementation record for the two audit
chains. The `/analyze` generic failure path now persists a sanitized fail-safe
`ESCALATE` evidence row and returns its audit ID only after commit. If evidence
cannot be committed, the response explicitly reports `UNAVAILABLE`, returns no
fabricated ID, and uses HTTP 503. Public responses do not expose exception
classes, stack traces, database diagnostics, or raw request messages.

The legacy `AuditLog` chain now uses a PostgreSQL transaction-scoped advisory
lock per `(tenant_id, conv_id)`. The newer tenant `AuditEvent` chain now uses a
transaction-scoped advisory lock per tenant; the platform lock already existed.
Added a read-only legacy chain verifier and focused H3.5 tests for failure
evidence, lock selection, canonical event hashing, and tamper detection.

The local H3.5 suite passed 8 tests. No disposable PostgreSQL multi-process
append environment was available, so cross-process behavior remains an
implementation-backed but unverified boundary.

## H3.6 proxy readiness and H3 release gate

The standalone proxy now separates liveness from enforcement readiness. `/health`
reports `alive` without implying enforcement availability. `/health/ready`
returns 200 only when trusted keys, an active valid signed application policy,
the evaluator, and the process-local revocation snapshot are usable; otherwise
it returns 503 with `not_ready` or `degraded`. Readiness is read-only.

The proxy remains loopback-only and is explicitly a low-level Rust-core sidecar,
not the full Python-authoritative SDK evaluator. It now has constant-time bearer
comparison, duplicate-header rejection, request IDs, a 64 KiB body limit, a
five-second timeout, per-process rate limiting, sanitized errors, fail-closed
inspection, and separate application-policy activation. It does not provide
remote TLS/gRPC, streaming, upstream forwarding, durable audit writes, or
distributed revocation refresh.

The proxy Rust suite is **14 passed**. The Rust workspace is **25 passed**
(11 core, 14 proxy, 0 PyO3 unit tests), `cargo fmt --check` passes, and Clippy
passes with warnings denied. Disposable PostgreSQL multi-process audit
verification and cross-language proxy/SDK differential verification remain
unavailable in this workspace. H3 is therefore not declared production-ready.

## H3.7 enforcement fail-closed and signed application-policy contract

The backend now distinguishes a valid policy with no detected signals from an
unavailable enforcement configuration. Rules and signals loaded from YAML are
validated for required fields, non-empty definitions, duplicate IDs/names,
supported types/verdicts, valid priorities/weights, and compilable safe regexes.
Missing, malformed, empty, or invalid configuration produces an explicit
unavailable state rather than an empty permissive engine.

The API refuses to evaluate or reuse cached analysis under unavailable
enforcement configuration and enters the H3.5 sanitized failure-evidence path:
durable evidence is required for the safe `ESCALATE` response, otherwise the
endpoint returns `503` with no fabricated audit ID. The Python SDK blocks and
reports degraded health; readiness marks the mandatory enforcement dependency
unavailable. Aggregator-level tests additionally prove unavailable rule/signal
results cannot become `PASS`, while ordinary benign no-signal evaluations
remain `PASS`.

The signed application-policy contract is closed for local implementation: the
Rust/PyO3 `PolicyBundle` schema and lifecycle are already explicit and separate
from H2 `FailurePolicyEnvelope`, and the H3.6 proxy route uses the application
contract. Distributed propagation, multi-worker atomicity, cross-language
differential parity, and disposable PostgreSQL evidence remain external gates.

### H3.7 verification

- H3.7 fail-closed tests: **14 passed**.
- Full backend suite: **297 passed, 98 skipped, 0 failed, 42 warnings**.
- Existing H3.2/H3.5 and readiness regression subset: **55 passed**.

**H3.7 PARTIALLY COMPLETE — EXTERNAL VERIFICATION REQUIRED.**

## H3.8 multi-process PostgreSQL audit integrity verification

Added the opt-in disposable PostgreSQL integration module
`backend/tests/test_h38_audit_multiprocess.py`. It validates the actual
`write_audit_entry()` and `append_tenant_audit_event()` paths with four spawned
processes, independent `NullPool` connections, explicit loopback-only DSNs,
and the non-superuser `guardaxis_app` runtime role. No production fallback is
possible.

The disposable PostgreSQL **16.16** container was migrated to Alembic head.
Two complete H3.8 module repetitions passed previously: **2 passed** each repetition,
with two internal repetitions of same-chain, different-conversation,
cross-tenant, and tenant-event scenarios. Legacy and tenant-event hash-chain
verification passed; rollback and process-termination-after-flush recovery
left no partial committed entry; RLS hid the other tenant and prevented
cross-tenant mutation. The container and its local credentials were removed
after verification.

No production implementation change was required. H3.5 advisory-lock behavior
matched the verified PostgreSQL result: legacy lock scope is
`tenant + conversation`, tenant-event lock scope is `tenant`, and platform
event locking remains platform-wide. Exactly-once delivery and distributed
duplicate-delivery semantics remain outside this evidence.

A further complete H3.8 execution after the backend hardening changes also
passed **2 tests** against disposable PostgreSQL 16 with the corrected
administrative seed DSN; the container and generated credentials were removed.

**H3-008: CLOSED — VERIFIED.**

**H3.8 COMPLETE — MULTI-PROCESS AUDIT VERIFIED.**

## Final backend hardening continuation (2026-12-27)

The original baseline was rerun with a fresh JUnit artifact:
`301 passed, 100 skipped, 0 failed, 42 warnings`. The complete per-node
inventory is `artifacts/backend-hardening-final.xml`, and the consolidated
disposition is `docs/FINAL_BACKEND_HARDENING_REPORT.md`.

Disposable PostgreSQL 16, authenticated Redis 7, and OpenBao 2.7.3 with local
TLS were provisioned without using production state. The CI-equivalent security
slice passed **134 tests with zero failures or skips**. Across the original 100
skip nodes, **99 executed and passed**. The only remaining skip is the optional
test that hard-codes unauthenticated Redis at `127.0.0.1:6379`; that port is
occupied by an unrelated local process, while the authenticated Redis tests
passed on an isolated endpoint.

The phase-1 schema test now compares revision 0003 against its historical
table/column contract instead of the current head model. The RLS compatibility
test now records the intended migration behavior: 0005 makes legacy tenant
columns non-null after backfill, while 0008 intentionally restores nullable
`audit_events.tenant_id` for platform-scope events. Historical migrations were
not edited.

The current product contract still defines signing-key revocation as a
process-local startup/configuration snapshot. Cross-worker distributed
revocation is not claimed or invented here; if required, it remains an
architecture gate for an approved authoritative store, monotonic revision,
freshness bound, restart behavior, and two-process fail-closed verification.

**FINAL STATUS: BACKEND HARDENING PARTIALLY COMPLETE — EXTERNAL VERIFICATION REQUIRED.**

## Backend hardening and verification pass

The backend-wide review added four narrow repairs without changing the H2-H3
policy contracts:

- analyst reassignment now validates that the target is an active `ANALYST` or
  `ADMIN` member of the authenticated tenant and that the assignment is still
  open before mutation;
- non-local Redis manager instances fail closed for sessions, key/value state,
  and the legacy SIEM queue instead of falling back to process memory;
- metrics and control-plane broker failures return sanitized public errors while
  retaining typed details in server-side logs/exceptions;
- user lists and audit exports have bounded row counts and validated, bounded
  ISO-8601 export windows.

Focused regression coverage passed: **46 passed, 5 skipped, 0 failed** across
the new hardening tests and the related auth, RBAC, tenant-isolation, SIEM,
audit, and H3.7 suites. The skipped tests remain environment-gated integration
tests and are not counted as passes.
