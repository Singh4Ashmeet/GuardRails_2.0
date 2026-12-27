# Application Policy Runtime

GuardAxis keeps the active application-enforcement policy in a process-local,
immutable `PolicySnapshot` owned by `backend.services.policy_runtime`.

Each snapshot contains:

- a monotonically increasing process generation;
- a version and canonical SHA-256 digest;
- separate rule and decision-configuration digests;
- an activation timestamp; and
- an isolated compiled `PolicyEngine` plus decision-time configuration.

The snapshot also carries an explicit enforcement-availability state. Missing,
malformed, empty, duplicate, unsupported, or invalid-regex rules are never
represented as an empty permissive engine: startup remains observable, but
readiness is unavailable and enforcement fails closed. The signal pack has the
same controlled unavailable state. A normal valid pack with no detected
signals remains a benign evaluation; only unavailable configuration blocks.

## Activation semantics

`PUT /admin/rules` validates the complete YAML payload, compiles a candidate
engine, atomically replaces the configured rules file, and then swaps the
active snapshot under one process-local lock. A failed validation or file
replacement leaves the last-known-good in-memory snapshot active. Optional
`expected_policy_generation` enables optimistic conflict detection; a stale
update returns `409` instead of silently overwriting a newer update.

`PUT /admin/config` validates the complete candidate settings object before
activating decision-relevant configuration. Multi-field threshold changes are
applied from the validated candidate as one transition, so valid updates do
not fail because of an invalid intermediate ordering.

An analysis request captures one snapshot before its cache lookup and uses that
snapshot for rule evaluation, LLM decision thresholds, and policy metadata.
Requests already holding an older snapshot may finish with it; requests that
start after activation use the new snapshot.

If the active enforcement configuration is unavailable, `/analyze` refuses to
evaluate or reuse a cached result and enters the H3.5 sanitized failure-evidence
path. It returns a safe `ESCALATE` response only after durable evidence is
committed; if evidence cannot be committed it returns `503` with no fabricated
audit ID. The local Python SDK blocks directly and reports degraded health.

## Cache behavior

Analysis cache keys include tenant, application, request content/history, and
the active snapshot identity. A result produced under generation N therefore
cannot be reused under generation N+1. Old entries are retained only until
their normal TTL or eviction; they are unreachable by new requests and are
never used as a fallback after activation.

## Restart and scope

The rules file is the startup source of truth. A new process loads and compiles
the persisted rules atomically into its initial local snapshot. The generation
counter starts at one for each process; the canonical rules digest identifies
the persisted rule contents across restarts.

This is process-local atomicity. It does not provide a distributed multi-worker
commit protocol or coordinate policy snapshots between already-running
processes. A deployment with multiple workers must use a coordinated rollout
or a later distributed policy-activation design.

H2 operational failure-policy envelopes remain a separate policy format and
activation path. They are not converted into application enforcement rules by
this lifecycle.

## H3.4 signed-policy validity gate

The optional Rust core has a separate signed application `PolicyBundle`
lifecycle. Activation validates scope, signature, expiry, trusted-key state,
and key validity windows. After activation, every Rust/PyO3 inspection
revalidates the active bundle against the current clock and current local
trusted-key state. Expiry is an exclusive boundary: `now >= expires_at` is
invalid. Revocation, key-window expiry, and a not-yet-valid key produce a
distinct deny/error reason and cannot authorize a request.

The Python SDK remains the authoritative evaluator from H3.3. When a native
core is present, it checks the local signed-policy lifecycle status before
running the Python evaluator; an invalid or unavailable signed-policy status
fails closed. The signed Rust rules are not silently converted into the H3.2
YAML engine. This keeps the H2 operational envelope, H3.2 local application
snapshot, and signed application-policy verifier as explicit separate scopes.

This validity gate is process-local. A trusted-key revocation update reaches a
running process only through its configured local key update/restart path; no
distributed revocation stream or cross-worker atomic invalidation is claimed.
In-flight calls validate at decision start and may finish against that start
state. New calls cannot use an expired, revoked, or stale active signed policy.

The standalone loopback proxy adds a bounded startup revocation-freshness
window (default 300 seconds). It becomes degraded and refuses inspection after
that window because no distributed refresh mechanism exists. Restarting the
sidecar with the current trusted-key and revoked-key configuration is the
operational mitigation. This is a local safety gate, not a global revocation
propagation guarantee.
