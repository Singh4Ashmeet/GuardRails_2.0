# GuardAxis Rust core

## Status

The initial deterministic core is implemented locally under `rust/guardaxis-core`. It is intentionally independent of the FastAPI process, database, network, and filesystem. The current slice covers bounded input/output/tool inspection, fail-closed authorization normalization, signed policy activation, key-state rejection, expiry, scope, rollback, canonical JSON hashing, and baseline policy rules.

The PyO3 crate is under `rust/guardaxis-python`; the loopback-only authenticated proxy is under `rust/guardaxis-proxy`.

## Local verification

```powershell
cd D:\GuardAxis\rust
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Build the native module with:

```powershell
cd D:\GuardAxis\rust\guardaxis-python
maturin develop --release
```

The current PyO3 binding exposes `guardaxis_native.Core`. The Python SDK's
public input/output/tool enforcement is intentionally Python-authoritative:
the Rust core has a smaller baseline inspector and must not silently replace
the full YAML/signal/conversation/PII pipeline. Rust remains the verifier for
signed failure-policy envelopes and a separately testable low-level core.
Native availability is explicit in SDK health and is never presented as proof
of semantic parity by itself.

## Security boundary

The core does not possess private signing keys and does not fetch policy bundles. Callers provide a trusted public-key set and a signed bundle. Invalid, expired, out-of-scope, rolled-back, or revoked bundles are rejected while the previous local policy remains active.

The initial proxy transport is intentionally loopback-only HTTP with a required bearer token. It is not a remote production transport and must not be exposed beyond the host until an authenticated TLS or IPC boundary is implemented and tested.

## H3.4 active-policy lifecycle

The core revalidates an active signed application policy on every inspection.
`now >= expires_at`, revoked/compromised keys, and key validity-window
failures produce distinct fail-closed decisions. PyO3 exposes deterministic
activation and inspection-clock hooks plus trusted-key validity-window inputs
for isolated local deployments.

This is process-local lifecycle enforcement. It does not provide a distributed
revocation stream or cross-worker atomic invalidation. A worker must receive a
local key-state update or restart before it can observe a changed revocation
configuration.

