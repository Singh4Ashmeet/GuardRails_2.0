# GuardAxis signed policy distribution

Status: H2.8 scope reconciliation and the local H2 release gate are closed for
the verified scope. A separate legacy PostgreSQL assertion remains tracked.
This document describes the local implementation and its boundaries; it is not
a statement that production distribution or key rotation has been performed.

## H2.0 lifecycle audit

The existing lifecycle has one durable registry, `DurableFailurePolicyRegistry`,
backed by `failure_policy_bundles` and the singleton
`failure_policy_state` row. The lifecycle is:

```text
operator CLI / control-plane publisher
  -> build_and_sign_policy_bundle()
  -> canonical_failure_policy_payload()
  -> Ed25519 signature
  -> DurableFailurePolicyRegistry.receive()
       -> parse bytes with duplicate-key rejection
       -> validate schema, key trust, expiry, rules, signature, digest
       -> lock singleton state row
       -> persist immutable verified bundle
       -> move old active pointer to LKG
       -> atomically update active pointer and highest accepted version
       -> append platform audit event
  -> authenticated client retrieval
       -> local Rust/PyO3 signature and scope verification
       -> local activation
  -> startup recovery
       -> verify active, then LKG, then compiled fail-closed baseline
```

The backend registry remains the source of durable state. The Rust core is the
local enforcement verifier; it does not write the database or possess private
keys. Python and the proxy pass signed bytes to the Rust verifier rather than
implementing a second policy evaluator.

## State machine

| Event | Active | Last-known-good | Durable rule |
| --- | --- | --- | --- |
| Empty state | none/baseline | none | no fabricated signed fallback |
| Valid v1 activation | v1 | v1 | first valid policy is both current and recoverable |
| Valid v2 activation | v2 | v1 | previous active is preserved before the pointer moves |
| Duplicate v2 delivery | v2 | v1 | idempotent; active snapshot is reinstalled locally |
| Invalid/revoked/expired v3 | unchanged | unchanged | rejection cannot mutate state |
| Active v2 invalid at restart | v1 | v1 | active is moved to verified LKG transactionally |
| Active and LKG invalid | baseline/fail-closed | unchanged invalid pointer | no unverified recovery |
| No database/control-plane | last loaded valid local state, otherwise baseline | unchanged | activation is not reported durable |

`highest_accepted_version` prevents downgrade/replay of a new bundle with an
older version. Recovery is allowed to restore the durable LKG pointer because
that is a previously accepted state transition, but a revoked or expired LKG is
never restored.

## H2.0 gap analysis

The audit identified these H2 gaps and their implementation status:

| Gap | Status |
| --- | --- |
| Python/Rust canonical signed bundle mismatch | H2 closes this with a shared failure-policy envelope verifier in Rust |
| Duplicate delivery did not reinstall an active snapshot | H2 closes this in the durable registry |
| No local SDK policy activation API | H2 adds a native-only signed-policy activation boundary |
| Proxy had no policy activation endpoint | H2 adds authenticated loopback policy activation |
| No authenticated current-policy retrieval endpoint | H2 adds machine-authenticated retrieval with identity checks |
| Untrusted/revoked/expired key protection | H2 adds strict key metadata validation while preserving the existing env format |
| Full remote TLS/gRPC proxy transport | Out of scope; H4 |
| Evidence WAL/checkpoints/tombstones | Out of scope; H3 |

## Bundle contract

The supported backend envelope is JSON with schema version `1.0`, Ed25519, a
positive `failure_policy_version`, an expiry, rules, key ID, canonical digest,
and signature. `tenant_id` and `application_id`, when present, are included in
the signed canonical payload and are checked against the authenticated local
application. Existing platform-wide bundles may omit both scope fields; the
retrieval endpoint still derives identity from the authenticated API key and
does not trust caller-supplied tenant/application values.

Unknown fields, duplicate JSON members, malformed base64url values, unsupported
algorithms/schema versions, invalid signatures, expired bundles, revoked keys,
and scope mismatches are rejected.

## Key custody

Private Ed25519 keys are operator-side signing material only. They are not
stored in application tables, frontend assets, SDK wheels, proxy responses, or
logs. Runtime components receive only public trust configuration. Production
registration, rotation, and revocation have not been performed by this local
H2 pass.

## Test commands

```powershell
python -m pytest -q backend/tests/test_phase2_failure_policy_registry.py backend/tests/test_phase2_failure_policy_cli.py
python -m pytest -q backend/tests/test_h27_http_integration.py
cd rust
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cd ..
D:\GuardAxis\.venv\Scripts\python.exe -m pytest -q backend/tests/test_h27_sdk_sync_integration.py
D:\GuardAxis\.venv\Scripts\python.exe -m pytest -q backend/tests/test_guardaxis_sdk.py
python scripts/run_conformance.py
```

The original baseline results remain recorded in the ledger. The H2.8
disposable PostgreSQL 16 registry/CLI plus HTTP/process suite now reports
`25 passed, 1 warning`; the five HTTP tests use real `guardaxis_app` and
`guardaxis_control_plane` roles and spawned recovery processes. The native SDK
loopback suite remains `2 passed`; Rust `9 passed`; native PyO3 policy-envelope
test `1 passed`; SDK compatibility `11 passed`; conformance `7 passed`; and the
loopback proxy smoke passed health, authentication, signed activation,
tampered-policy rejection, and enforcement checks.

H2.8 confirms a hybrid product architecture: the H2 operational Failure Policy
Registry is intentionally platform-wide, while application-specific security
policy binding remains a separate capability. A2 and B1 may therefore retrieve
the same authenticated enforcement bundle by design; neither may register,
activate, revoke, or modify it. The scope decision and boundaries are recorded
in `docs/POLICY_SCOPE_MODEL.md`.

Only Windows x86_64 CPython 3.13 wheel build/import coverage is verified in this
checkout. Linux x86_64/aarch64 and macOS remain unverified and are not declared
officially supported. The known legacy PostgreSQL failure and its
classification are recorded in `docs/KNOWN_LEGACY_PG_FAILURES.md`; it is not an
H2 policy-registry defect.

The live PostgreSQL/RLS tests require the disposable `GUARDAXIS_TEST_*` DSNs
listed in `docs/SKIPPED_TEST_AUDIT.md`. They must not use production services.

## H3.4 active-policy lifecycle boundary

H2 operational bundles remain separate from application enforcement policy.
The local H2 registry rechecks the active snapshot's expiry and trusted-key
state on each snapshot read; a post-activation expiry or local revocation
returns the compiled fail-closed baseline. Durable startup recovery
independently validates both the active bundle and the LKG candidate before
installing either one.

The Rust application-policy verifier independently rechecks its active signed
bundle at every inspection and exposes deterministic expiry, revocation, and
key-window failures through PyO3. The Python SDK gates its authoritative
evaluator on that local lifecycle status when the native core has an active
signed application bundle. It does not convert the Rust rule set into the H3.2
YAML snapshot.

The guarantees are process-local. There is no distributed revocation stream or
cross-worker atomic invalidation in this milestone. A worker must receive a
local key-state update or restart before it can observe changed revocation
configuration; no immediate global revocation claim is made.

## H3.7 application-policy contract and fail-closed boundary

The signed application-policy contract is implemented by the Rust core and
PyO3 bridge, and is intentionally distinct from the H2 operational envelope.
Its canonical signed object contains `bundle_id`, `policy_version`, `tenant_id`,
`application_id`, `expires_at`, `key_id`, `rules`, and `signature`. Activation
checks scope, monotonic version, expiry, trusted-key state, signature, and
canonical digest before replacing the active bundle. The proxy exposes this as
`/v1/application-policy/activate`; `/v1/policy/activate` remains the H2
failure-policy route.

The Python SDK remains the authoritative public evaluator. Its YAML rules and
signal packs now have an explicit availability state: a missing, malformed,
empty, duplicate, unsupported, or invalid-regex configuration makes readiness
degraded and cannot yield `ALLOW`. The backend refuses analysis evaluation and
uses the sanitized H3.5 evidence path; the SDK blocks locally. This is a
process-local safety guarantee. Cross-worker distribution, revocation
propagation, and restart parity still require external verification.
