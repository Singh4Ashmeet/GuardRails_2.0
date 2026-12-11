# Phase 2 Consolidation — Increments 1–6 Requirements and Verification Boundary

Source of truth: TRD sections 16, 24, 26, 51, and 52; ADR-0002 remains proposed.

Increment 1 remains the compatible in-memory validation primitive. Increment 2
adds the PostgreSQL-backed distribution and recovery boundary. Increment 3
integrates startup recovery and bounded dependency health into the application
readiness contract.

## Requirements-to-code mapping

| Requirement | Increment 2 disposition |
|---|---|
| Compiled fail-closed baseline | `BASELINE_RULES` in `backend/services/failure_policy_registry.py` |
| Signed/versioned validation | Ed25519 verification, schema/version/expiry/trust/revocation checks |
| Durable signed artifact | `failure_policy_bundles.bundle_bytes` preserves the received representation and SHA-256 digest |
| Atomic active/LKG state | `failure_policy_state` is updated in one transaction under `SELECT FOR UPDATE` |
| Restart recovery | `DurableFailurePolicyRegistry.recover()` re-verifies bytes, metadata, trust, expiry, and schema |
| Distribution boundary | `PolicyBundleDistributor` accepts signed bytes and delegates acceptance to the durable registry |
| Safe rejection audit | Existing platform `AuditEvent` chain records versions, digests, sources, and safe reason categories |
| Cross-process monotonicity | PostgreSQL row lock plus `highest_accepted_version`; process-local locking is not the guarantee |
| Readiness gates | `/health/ready` and `/api/health/ready`; startup recovery plus bounded PostgreSQL, PostgreSQL WAL-capacity, Redis, and OpenBao checks |
| Liveness | `/health` remains process liveness only and does not claim dependency health |
| Mandatory and optional dependencies | PostgreSQL and enabled OpenBao are mandatory; Redis is mandatory outside local environments and optional locally |
| Bounded health behavior | Per-check timeout, stale-result invalidation, refresh interval, single-flight refresh, safe public report, and shutdown withdrawal |
| Readiness policy gate | Durable PostgreSQL policy recovery is read-only for runtime app roles; non-local missing/unrecoverable policy remains not ready |
| Distributed rate limiter | Redis ZSET sliding-window script with atomic admission, tenant/application or tenant/analyst scope, bounded hashed keys, TTLs, and fail-closed non-local outage behavior |
| Queue saturation | Per-tenant durable SIEM outbox capacity enforced transactionally; PostgreSQL advisory locking serializes concurrent admission decisions and overload returns 503 |
| DLQ replay revalidation | ADMIN-only replay revalidates current signed policy, decrypts and validates payload tenant/event provenance, replay count, queue capacity, idempotency, and Redis rate limits before requeue |
| SIEM outbox confidentiality | New outbox payloads are stored as authenticated AES-256-GCM envelopes with tenant/event AAD; plaintext payloads are rejected on replay/delivery |
| Alert-stream backpressure | The process-local alert stream is bounded; saturation is observable and does not erase the durable audit/outbox record |

## Storage and recovery model

Migration `0017_phase2_failure_policy_store` adds a platform-wide policy store;
failure policies are not tenant records. Runtime applications receive read-only
access, while the control-plane role owns distribution writes. Both tables use
PostgreSQL `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.

The state row retains active, LKG, and highest-ever accepted version pointers.
Recovery verifies the original bytes again and falls back to a valid LKG or the
compiled-in baseline. A persisted `verified` flag is never trusted by itself.
Private signing keys are not stored.

The transport is intentionally outside this increment. A receiver accepts only
the signed artifact and independently verifies it after delivery; network or
database write success is not treated as policy acceptance.

## Scope boundary

These increments do not claim Phase 2 completion: broader resilience work,
queue policies for non-SIEM workloads, and later roadmap items remain
outstanding. Readiness observations are process-local; they do not claim that
another worker or node is healthy. The WAL probe is read-only and bounded; if
the database role cannot execute `pg_ls_waldir()` readiness fails closed rather
than claiming capacity health.
