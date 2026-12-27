# Audit and evidence integrity

GuardAxis has two hash-chained audit paths:

- `AuditLog` is the legacy conversation decision chain. Its scope is
  `(tenant_id, conv_id)` and its links use `prev_hash`, `audit_id`, `verdict`,
  and `score`.
- `AuditEvent` is the canonical v2 platform/tenant event chain. Platform events
  share one chain; tenant events have one chain per tenant and include a
  sequence number in the record.

## Failure evidence

The `/analyze` fail-safe path creates a sanitized `ESCALATE` decision with a
stable failure category, policy identity, and evidence status. It calls the
same audit writer as normal analysis and returns an audit ID only after the
transaction commits. The public response never includes an exception class,
stack trace, database diagnostic, or raw request message.

If that audit write or commit fails, the response has an empty `audit_id`,
`evidence_status=UNAVAILABLE`, and HTTP 503. The service does not fabricate an
ID or claim durable evidence.

## Concurrent append serialization

On PostgreSQL, both append paths acquire transaction-scoped advisory locks
before reading the current head:

- `audit_chain:legacy:<tenant_id>:<conv_id>` for `AuditLog`.
- `audit_chain:tenant:<tenant_id>` for tenant `AuditEvent`.
- `audit_chain:platform` for platform `AuditEvent`.

The lock is held by the caller's transaction through the head read, row insert,
and commit. Unrelated legacy conversations and tenants do not share a lock
key. SQLite remains dependent on its database writer serialization.

`verify_legacy_audit_chain()` verifies an ordered, scope-filtered legacy chain;
`verify_audit_event_chain()` verifies canonical and historical event chains.
Neither verifier mutates storage.

## Verification boundary

H3.5 unit/API tests cover sanitized failure evidence, commit-gated IDs, missing
evidence behavior, lock-key selection, and tamper detection. A disposable
PostgreSQL multi-process append test is now available as the opt-in
`backend/tests/test_h38_audit_multiprocess.py`. It requires explicit
loopback-only `GUARDAXIS_H38_ADMIN_DSN` and `GUARDAXIS_H38_APP_DSN` values plus
`GUARDAXIS_H38_DISPOSABLE=1`; it never falls back to application or production
settings.

Against a disposable PostgreSQL **16.16** container, two independent module
runs passed **2 tests each**. Each run used four spawned operating-system
processes and one `NullPool` connection per process, with two internal
repetitions of the concurrent scenarios. The tests verified:

- same tenant + conversation legacy appends serialize into a valid chain;
- different conversations and different tenants write independently;
- tenant `AuditEvent` appends receive contiguous per-tenant `chain_seq` values;
- canonical hash and previous-hash verification passes for every chain;
- rollback leaves no committed legacy row;
- a process terminated after flush leaves no partial committed row and the
  surviving writer creates the valid chain;
- the `guardaxis_app` runtime role is non-superuser/non-BYPASSRLS and sees only
  its selected tenant's audit rows; cross-tenant updates affect zero rows.

The disposable roles were `guardaxis_app` for all application writes and
`postgres` only for migration, seed, readback, and cleanup. The test does not
claim exactly-once delivery or distributed duplicate-delivery protection; it
verifies transaction atomicity, advisory-lock serialization, chain integrity,
and the tested RLS boundary.

The standalone proxy does not write durable `AuditLog` or `AuditEvent` records.
Its request ID and sanitized decision metadata are response-level correlation
fields only; they must not be described as durable proxy audit evidence.
