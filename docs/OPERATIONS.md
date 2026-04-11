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

Set `SIEM_ENABLED=true`, `SIEM_SPLUNK_HEC_URL`, and `SIEM_SPLUNK_HEC_TOKEN` to forward events. If delivery fails, events are buffered through Redis or the in-memory fallback queue.

