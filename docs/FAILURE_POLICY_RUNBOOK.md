# GuardAxis Failure Policy Operations Runbook

This runbook covers generating Ed25519 signing keys, signing canonical failure policy bundles, registering them into PostgreSQL as `guardaxis_control_plane`, rotating/revoking keys, recovering from Last Known Good (LKG), and verifying `/health/ready`.

## Security & Trust Model

- **Runtime role (`guardaxis_app`) is read-only** on `failure_policy_bundles` and `failure_policy_state` (enforced by PostgreSQL grants and `ENABLE + FORCE ROW LEVEL SECURITY`).
- **Control-plane role (`guardaxis_control_plane`)** is the only role permitted to insert policy bundles, update `failure_policy_state`, and record platform `audit_events`.
- **Private signing keys must NEVER be stored** in PostgreSQL, the Git repository, or Render environment variables. Only the public key mapping (`FAILURE_POLICY_TRUSTED_KEYS`) is deployed to Render.
- **No `FAIL_OPEN` relaxation**: `postgresql`, `postgresql_wal`, and `redis` remain `mandatory=true`, `policy_mode=FAIL_CLOSED`.

---

## 1. Initial Policy Bootstrap (Fresh Deployment)

### Step 1: Generate an offline Ed25519 signing keypair

Run this on a trusted operator workstation (never on the Render runtime):

```bash
python -m scripts.failure_policy_cli keygen \
  --key-id prod-policy-2026-01 \
  --private-key-out ./secrets/prod-policy-2026-01.key
```

This writes the PKCS#8 PEM private key locally and prints JSON containing the `FAILURE_POLICY_TRUSTED_KEYS` entry to stdout (private key material is never printed). Restrict file permissions immediately:

- **Linux/macOS:** `chmod 600 ./secrets/prod-policy-2026-01.key`
- **Windows (PowerShell):**
  ```powershell
  icacls .\secrets\prod-policy-2026-01.key /inheritance:r /grant:r "$($env:USERNAME):(R)"
  ```

```text
FAILURE_POLICY_TRUSTED_KEYS=prod-policy-2026-01=<BASE64URL_32_BYTE_PUBLIC_KEY>
```

### Step 2: Sign a versioned policy bundle

Create a signed canonical bundle (version `1`, 90-day expiry by default):

```bash
python -m scripts.failure_policy_cli sign \
  --key-id prod-policy-2026-01 \
  --private-key-file ./secrets/prod-policy-2026-01.key \
  --version 1 \
  --expires-in-days 90 \
  --out ./artifacts/failure-policy-v1.json
```

### Step 3: Register the signed bundle in PostgreSQL (`guardaxis_control_plane`)

Use a `guardaxis_control_plane` PostgreSQL DSN with TLS (`?sslmode=require` for remote hosts), never `guardaxis_app`, `guardaxis_migrator`, or `postgres`. `register_signed_bundle()` explicitly verifies `current_user = 'guardaxis_control_plane'` before writing:

```bash
python -m scripts.failure_policy_cli register \
  --db-url "$CONTROL_PLANE_DATABASE_URL" \
  --trusted-keys "$FAILURE_POLICY_TRUSTED_KEYS" \
  --bundle-file ./artifacts/failure-policy-v1.json \
  --expected-database postgres
```

What this does atomically in one transaction:
1. Verifies the Ed25519 signature, canonical SHA-256 `bundle_digest`, key trust/revocation, monotonic `version`, and timezone-aware `expires_at` / `issued_at`.
2. Inserts the immutable row into `failure_policy_bundles`.
3. Updates `failure_policy_state`:
   - On first activation (`v1`): sets both `active_bundle_id` and `lkg_bundle_id` to `v1`.
   - On subsequent upgrades (`v2`, `v3`, ...): preserves the previous active bundle as `lkg_bundle_id` / `lkg_version` (e.g., `v2` active -> `v1` LKG; `v3` active -> `v2` LKG) and keeps `highest_accepted_version` strictly monotonic.
4. Appends a platform-scoped `audit_events` record (`event_type='failure_policy_activated'`).

### Step 4: Configure Render Environment & Restart Service

Set in Render (web service environment variables):
- `FAILURE_POLICY_TRUSTED_KEYS=prod-policy-2026-01=<BASE64URL_32_BYTE_PUBLIC_KEY>`
- Optional (only when revoking an old key): `FAILURE_POLICY_REVOKED_KEYS=<revoked_key_id>`

Trigger a manual restart or deploy on Render so `backend/main.py` lifespan startup runs `DurableFailurePolicyRegistry(..., read_only=True).recover()`.

### Step 5: Verify Status and `/health/ready`

Check DB state via CLI:

```bash
python -m scripts.failure_policy_cli status \
  --db-url "$CONTROL_PLANE_DATABASE_URL" \
  --trusted-keys "$FAILURE_POLICY_TRUSTED_KEYS"
```

Verify live endpoints:
- `GET /health` -> HTTP `200` (`{"status": "ok"}`)
- `GET /health/ready` -> HTTP `200` (`"status": "ready"`, `"policy_state": "recovered"`)

---

## 2. Policy & Key Rotation

1. **Routine policy update (same key):** Sign with `--version <current + 1>` and run `register` with `guardaxis_control_plane`, then restart/redeploy Render (or wait for restart) so startup recovery loads the new version.
2. **Key rotation (new key):**
   - Generate a new keypair (`prod-policy-2026-02`).
   - Add **both** keys to `FAILURE_POLICY_TRUSTED_KEYS` in Render (`prod-policy-2026-01=...,prod-policy-2026-02=...`) so the currently active bundle remains valid during rollout.
   - Sign and register a new bundle (`--version <current + 1>`) with the new key.
   - Restart Render and confirm `policy_state=recovered` on the new version.
   - Remove the old key from `FAILURE_POLICY_TRUSTED_KEYS` (or add it to `FAILURE_POLICY_REVOKED_KEYS` if compromised).

## 3. Key Revocation & Last Known Good (LKG) Recovery

- **Key revocation:** Add the compromised `key_id` to `FAILURE_POLICY_REVOKED_KEYS` on Render and restart. If the active bundle was signed by the revoked key, startup recovery automatically evaluates the `lkg_bundle_id`; if LKG is valid and not revoked/expired, it recovers LKG. If neither active nor LKG is valid, readiness fails closed (`HTTP 503`, `reason: "policy_registry_unavailable"`).
- **Remediation if active and LKG are both invalid/expired:** Sign a fresh bundle with a higher `--version` using a trusted non-revoked key, `register` it as `guardaxis_control_plane`, and restart Render.

---

## 4. Operational Boundaries & Monitoring Requirements

### PostgreSQL WAL Monitoring on Supabase
- `guardaxis_app` does **not** have `SUPERUSER` or `pg_monitor`, so `pg_catalog.pg_ls_waldir()` is denied by Supabase.
- `postgresql_wal` therefore executes non-privileged operational WAL probes (`pg_is_in_recovery()`, `pg_current_wal_lsn()`, `pg_stat_wal`) and reports `state="degraded"`, `reason="wal_capacity_unverified_operational_only"` (which still allows `ready=True` because WAL operation is verified, while capacity is unverified).
- **Mandatory external alert:** Operators must configure disk/WAL utilization alerts in the Supabase Dashboard (or Supabase Prometheus metrics) to detect storage pressure before disk exhaustion.

### Redis Durable vs. Ephemeral Boundary
- **Durable in PostgreSQL:** `siem_outbox`, `audit_events`, `compliance_exports`, `historical_key_references`, `failure_policy_bundles`, `failure_policy_state`.
- **Ephemeral in Redis:** analyst session tokens (`session:*`) and sliding-window rate-limit counters (`guardaxis:ratelimit:v1:*`).
- Redis uses bounded `socket_connect_timeout=2.0` and `socket_timeout=2.0`. In non-local environments, Redis unavailability marks `/health/ready` as `not_ready` (`FAIL_CLOSED`).
