# GuardAxis standalone proxy

## Deployment contract

The current proxy is a local sidecar (deployment mode A), not a remote
security gateway. It binds only to a loopback address, uses HTTP on that local
socket, requires a bearer token for mutation and inspection routes, and refuses
to start if `GUARDAXIS_PROXY_BIND` resolves to a non-loopback address. No remote
TLS, gRPC, named-pipe, streaming translation, or upstream forwarding contract
is implemented or advertised.

The proxy uses `guardaxis-core` as an explicitly separate low-level Rust-core
contract. It is not the full Python SDK evaluator: the SDK remains the H3.3
authoritative evaluator for YAML rules, signals, conversation analysis, and
output guardrails. Proxy responses identify this boundary with
`evaluator=rust_core_proxy_v1` and `parity_contract=proxy_low_level_core_only`.
The proxy must not be presented as semantically equivalent to the SDK until a
differential proxy gate is implemented.

## Endpoints

- `GET /health` is liveness. It returns HTTP 200 with `status=alive` even when
  enforcement is unavailable; `enforcement_ready` reports the separate
  readiness fact.
- `GET /health/ready` is enforcement readiness. It returns HTTP 200 only when
  trusted keys exist, a signed application policy is active and valid, the
  evaluator mutex is available, and the process-local revocation snapshot is
  fresh. Otherwise it returns HTTP 503 with `status=not_ready` or `status=degraded`.
- `POST /v1/inspect` evaluates input, output, or tool requests only while ready.
  It returns HTTP 503 instead of an `ALLOW` when readiness is unavailable.
- `POST /v1/application-policy/activate` verifies and activates a scoped signed
  application `PolicyBundle`.
- `POST /v1/policy/activate` verifies the separate H2 failure-policy envelope;
  it does not make the enforcement proxy ready by itself.

Readiness is observational only. It does not activate policy, refresh keys, or
mutate policy state. Health responses include policy version/digest, check
categories, evaluator identity, and revocation scope, but never bearer tokens,
public-key bytes, private keys, stack traces, or exception details.

## Local run

```powershell
$env:GUARDAXIS_PROXY_TOKEN = "local-development-token"
$env:GUARDAXIS_TENANT_ID = "tenant-a"
$env:GUARDAXIS_APPLICATION_ID = "app-a"
cargo run --manifest-path D:\GuardAxis\rust\guardaxis-proxy\Cargo.toml
```

The proxy starts not-ready until a trusted key is configured through
`GUARDAXIS_TRUSTED_POLICY_KEYS` and a matching signed application policy is
activated. Optional controls are:

- `GUARDAXIS_PROXY_REVOCATION_MAX_AGE_SECONDS` (default 300); after this local
  startup snapshot age, readiness becomes `degraded` and inspection stops.
- `GUARDAXIS_PROXY_RATE_LIMIT_PER_MINUTE` (default 1000), enforced per process.
- `GUARDAXIS_REVOKED_POLICY_KEYS`, read with the trusted-key configuration at
  process startup.

Every response from an authenticated route carries an `X-Request-ID`. A valid
caller-supplied ID is bounded to 128 ASCII graphic characters; otherwise a
process-local ID is generated. Tenant and application attribution in an
inspection response comes only from startup configuration, never request
headers.

## Security and operational limits

The proxy has a 64 KiB request-body limit, a five-second request timeout, a
per-process rate limiter, constant-time bearer-token comparison, duplicate
Authorization-header rejection, fail-closed policy lifecycle checks, and
sanitized errors. It does not rotate bearer tokens, receive distributed key
revocations, persist audit evidence, write `AuditLog`/`AuditEvent`, or forward
requests upstream. Logs are limited to the listener startup message; durable
proxy-to-backend audit correlation is not implemented.

Revocation is process-local. The startup snapshot is considered fresh only for
the configured maximum age; there is no refresh stream or cross-worker
invalidation. Operational mitigation is to restart the sidecar after trusted
key changes and keep the sidecar unavailable until a fresh signed policy is
loaded.

## Verification status

The proxy unit/integration-style Rust tests cover liveness during dependency
outage, missing/expired/revoked/stale policy readiness, valid readiness,
secret-safe health responses, authorization and spoofed headers, fail-closed
invalid policy behavior, malformed and oversized requests, evaluator failure,
rate limiting, request IDs, and attribution. They do not prove remote transport
security, multi-process isolation, SDK semantic parity, or production
deployment readiness.
