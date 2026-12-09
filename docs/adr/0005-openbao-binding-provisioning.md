# ADR-0005: Authoritative OpenBao Binding Provisioning

## Status

Implemented in the current tree; live OpenBao validation pending.

## Decision

Database binding metadata is descriptive configuration, never proof of a remote OpenBao resource. A binding remains non-active until a dedicated provisioning identity verifies the registered cluster, AppRole mount/accessor, Entity, alias, Role ID, policies, Transit mount/key, and a fresh runtime token. Runtime and provisioning credentials are separate. Secret IDs are delivered out of band and are not persisted in PostgreSQL or audit records.

Provisioning is idempotent and records only non-secret evidence. Generic lifecycle transitions and rotation cutover reject bindings without verified evidence.

## Verification boundary

Mocked transport and local database tests cover response validation and lifecycle guards. PostgreSQL 16 role/RLS tests require the CI disposable database. Actual OpenBao TLS provisioning, outage recovery, rotation, and historical decryption require the pinned `2.7.3` local harness. Skips are reported separately and do not constitute release evidence.

## Consequences

Existing active bindings are placed under a legacy-unverified hold by migration `0016_q2_binding_provisioning` and must be reverified. OpenBao resource cleanup is conservative: deterministic resources can be retried safely, while issued Secret IDs are revoked when delivery fails.
