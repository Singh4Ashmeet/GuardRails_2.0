# GuardAxis Troubleshooting

## Redis Connection Refused

Check Redis:

```bash
docker compose logs redis
```

GuardAxis falls back to in-memory sessions and SIEM buffering if Redis is unavailable.

## LLM Circuit Breaker Open

Check backend logs for `llm_circuit_failure` or `llm_circuit_short_circuit`. The backend remains deterministic and escalates safely while the circuit is open.

## SSE Stream Not Connecting

Verify the console sends `x-api-key` or `x-session-token`, and confirm CORS includes `http://localhost:5173`.

```bash
curl -N -H "x-api-key: guardaxis-dev-key" http://localhost:8000/api/alerts/stream
```

## Frontend Build Warning

The production build currently emits a chunk-size warning because Recharts and Redux are bundled into the main chunk. This is non-blocking for the demo and can be optimized with route-level dynamic imports later.

## Session Expired

Clear browser storage and log in again. Default session TTL is `3600` seconds and refreshes on validation.

