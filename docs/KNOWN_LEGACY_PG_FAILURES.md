# Known legacy PostgreSQL failures

Status: investigated in the H2.8 disposable PostgreSQL 16 environment,
2026-12-26. These are tracked separately from the H2 policy-scope decision.

## SIEM subprocess delivery

Test:

`backend/tests/test_phase1_3_5_6_siem_hardening.py::test_siem_worker_subprocess_lifecycle_and_db_recovery`

Initial result: failed because the worker repeatedly logged
`siem_outbox_claim_failed` with `ReplayRejectedError`; no UDP delivery was
observed.

Root cause: the H2 outbox payload is encrypted with
`SIEM_OUTBOX_ENCRYPTION_SECRET`. In the local `ENVIRONMENT=test` configuration,
when that variable is absent, each Python process generates its own ephemeral
secret. The subprocess therefore could not decrypt the parent process's row.

Resolution: the test now explicitly passes the parent test secret into the
worker environment. The test passes in the disposable PostgreSQL environment.
This preserves the production contract: non-local deployments must configure a
shared high-entropy secret; no fallback secret is introduced.

Classification: H2 test-environment integration defect, fixed without weakening
the delivery assertions.

## ORM nullability compatibility

Test:

`backend/tests/test_phase1_3_5_rls_compatibility.py::test_orm_nullability_matches_postgres_0005`

Result: failed because `audit_events.tenant_id` is `YES` in PostgreSQL while
the test expects `NO`.

Root cause: migration `0008_phase_q2_control_plane_audit` intentionally changes
`audit_events.tenant_id` to nullable so platform-scoped audit events can exist.
The H2 migration `0017` uses that platform audit table and does not change this
nullability. The ORM also models this column as nullable. The assertion is a
stale `0005` compatibility expectation, not an H2 registry or RLS regression.

Classification: pre-existing legacy migration/test contract mismatch, tracked
outside H2. The test remains unchanged and is not counted as passing.

## Reproduction

With disposable PostgreSQL DSNs loaded:

```powershell
python -m pytest -q -rs `
  backend/tests/test_phase1_3_5_6_siem_hardening.py::test_siem_worker_subprocess_lifecycle_and_db_recovery `
  backend/tests/test_phase1_3_5_rls_compatibility.py::test_orm_nullability_matches_postgres_0005
```

Current result: `1 passed, 1 failed`; the remaining failure is the documented
`audit_events.tenant_id` expectation.
