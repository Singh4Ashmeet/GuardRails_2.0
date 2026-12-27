# GuardAxis Operations

## Health Checks

- `GET /health`
- `GET /api/health`
- `GET /api/metrics`
- `GET /api/metrics/prometheus`

## Monitoring

Track:

- `guardaxis_verdicts_total`
- `guardaxis_analysis_latency_ms`
- `guardaxis_false_positive_rate`
- `guardaxis_llm_fallbacks_total`
- `guardaxis_analyst_queue_depth`

## Audit Review

Use:

- `GET /api/admin/export/audit-report`
- `POST /api/admin/audit-log/export`
- `GET /api/conversation/{conv_id}`

## Retention

Conversation deletion redacts message content but preserves the audit trail and audit hashes:

```bash
DELETE /api/admin/conversations/{conv_id}
```

## SIEM

Set `SIEM_ENABLED=true`, `SIEM_SPLUNK_HEC_URL`, and `SIEM_SPLUNK_HEC_TOKEN` to forward events. Durable application events are written to the PostgreSQL SIEM outbox. The legacy Redis compatibility queue is only allowed to use bounded in-memory buffering in local development; non-local Redis failure is surfaced as unavailable rather than silently losing durability across processes.

Admin user listings and audit exports are explicitly bounded. Audit export timestamps
must be ISO-8601 values, the end must not precede the start, and a single export
window cannot exceed 366 days.

## OpenBao binding operations

Binding metadata is not proof of a remote OpenBao configuration. Use the control-plane provisioning endpoint to verify the cluster identity, AppRole mount accessor, Entity and alias, Role ID, policies, Transit mount/key, and runtime token identity before activation. Generic lifecycle transitions cannot activate an unverified binding.

Provisioning credentials and runtime AppRole credentials are separate. Secret IDs are delivered out of band and are never stored in PostgreSQL, audit details, API responses, or logs. A failed delivery revokes the issued Secret ID where the OpenBao API permits it; deterministic remote resources remain retryable and the binding stays non-active until verification completes.

Release status: local mocked provisioning tests pass. Live OpenBao outage, rotation, historical decrypt, and recovery tests require the TLS harness and must be recorded as live results rather than inferred from skipped tests.

