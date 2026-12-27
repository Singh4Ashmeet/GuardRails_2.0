# GuardAxis architecture status

GuardAxis has two connected planes:

- The local plane contains the Python-authoritative SDK, the Rust deterministic
  core, the PyO3 binding, and an authenticated loopback proxy with an explicit
  low-level Rust-core contract. The proxy is not currently semantic parity with
  the full SDK evaluator.
- The central plane contains FastAPI identity, tenant-scoped application lifecycle, event ingestion, analysis, analyst workflows, audit/hash-chain records, compliance export, SIEM outbox, OpenBao workflows, and readiness reporting.

The current Rust core and PyO3 path are implemented locally and covered by unit
and conformance checks. The proxy is intentionally loopback-only until a remote
authenticated transport, streaming behavior, isolation tests, policy
distribution, and cross-language differential gate are complete.

See `docs/IMPLEMENTATION_INVENTORY.json` for the authoritative implemented/partial/planned split.

