# GuardAxis Compliance Evidence Retention Schema (Q2.1.3.5 Loop 2.7)

> **Status:** Loop 2.7 establishes the **PostgreSQL data model, RLS policies, immutability triggers, and legacy-hold protections only**. Runtime export registration, decrypt-only AppRole credentials, cleanup lifecycle gates, and DEK rewrap workers are **deferred to Loops 2.8–2.12** and are **not yet operational**.

## 1. Schema and Relationships

Migration `0014_phase_q2_compliance_retention` (revising `0013_phase_q2_reconcile`) introduces three tenant-scoped tables and two composite uniqueness constraints on `tenant_openbao_bindings`:

1. **`compliance_exports`** (Authoritative Export Manifest)
   - Records every v3 compliance export's cryptographic provenance (`tenant_id`, `conversation_id`, `envelope_version = 3`, `binding_id`, `cluster_id`, `transit_key_name`, `transit_key_version`, `purpose`, `content_digest`, `delivery_mode`, `artifact_storage_reference`, `created_by_analyst_id`, `created_at`, `supersedes_export_id`) and lifecycle state (`retention_state`, `retention_until`, `rewrap_state`, `rewrapped_at`).
   - Enforces cross-tenant & cross-cluster integrity via composite FK `(binding_id, tenant_id, cluster_id) -> tenant_openbao_bindings(id, tenant_id, cluster_id)` with `ON DELETE RESTRICT`.
   - Enforces `retention_until IS NOT NULL` (caller/policy-supplied; no hardcoded default duration).
   - Enforces `content_digest` as a 64-character lowercase SHA-256 hex digest.

2. **`historical_key_references`** (Per-Binding Aggregate & Lock Target)
   - Unique per `(tenant_id, binding_id, transit_key_version)`.
   - Tracks `active_export_count >= 0`, `max_retention_until`, `custody_state`, `legacy_untracked_hold`, and `last_reconciled_at`.
   - Enforces database-level safety: `eligible_for_cleanup` and `key_destroyed` are **forbidden** whenever `active_export_count > 0` or `legacy_untracked_hold = TRUE`.

3. **`rewrap_operations`** (Future-Compatible Rewrap Ledger)
   - Ledger for future DEK rewrap jobs (`status` in `pending`, `in_progress`, `verified`, `failed`), enforcing `source_binding_id <> target_binding_id`, `attempt_count >= 0`, `verified` requiring `verification_digest` + `completed_at`, `failed` requiring `failure_reason_code`, and a partial unique index `uq_rewrap_ops_active_export` allowing at most one `pending` or `in_progress` operation per `export_id`.
   - **No** DEK, wrapped DEK, token, AppRole `secret_id`, or plaintext evidence may be stored in any retention table.

## 2. Streamed-Only Scope & External Copies

- GuardAxis remains **streamed-export-only** in Loop 2.7 (`ck_compliance_exports_streamed_only_v27`: `delivery_mode = 'streamed' AND artifact_storage_reference IS NULL`). `server_retained` is reserved in `ck_compliance_exports_delivery_mode` for future loops.
- **External files cannot be rewrapped automatically:** Once a `.sealed.json` export is streamed to an external user, GuardAxis cannot observe or mutate that external copy. A database manifest never proves that external copies were updated or deleted.

## 3. Provenance Immutability

PostgreSQL trigger `trg_compliance_exports_immutability` (`fn_enforce_compliance_exports_immutability()`) runs `BEFORE UPDATE ON public.compliance_exports` and raises an exception if `id` or any of the 14 provenance columns (`tenant_id`, `conversation_id`, `envelope_version`, `binding_id`, `cluster_id`, `transit_key_name`, `transit_key_version`, `purpose`, `content_digest`, `delivery_mode`, `artifact_storage_reference`, `created_by_analyst_id`, `created_at`, `supersedes_export_id`) are modified. Only `retention_state`, `retention_until`, `rewrap_state`, and `rewrapped_at` may be updated.

## 4. Legacy Untracked Hold Semantics (Binding-Level)

- Pre-Loop-2.8 `v3` exports were streamed without database manifests and cannot be enumerated.
- Legacy protection is represented **at the binding level** via `tenant_openbao_bindings.legacy_untracked_hold` (and `legacy_hold_released_at`), independently of any Transit key version—no fabricated `transit_key_version` row is created.
- Migration `0014` sets `legacy_untracked_hold = TRUE` on all pre-existing `tenant_openbao_bindings` rows; newly created post-migration bindings default to `FALSE`.
- PostgreSQL trigger `trg_hist_key_refs_legacy_hold_guard` (`fn_enforce_hist_key_refs_legacy_hold()`) enforces:
  1. No `historical_key_references` row for a binding with `tenant_openbao_bindings.legacy_untracked_hold = TRUE` can enter `eligible_for_cleanup` or `key_destroyed`—protecting **every** Transit key version (`v1`, `v2`, ...) under that binding.
  2. An existing `legacy_untracked_hold = TRUE` on `historical_key_references` cannot be cleared by `UPDATE` or `ON CONFLICT DO UPDATE` upserts.
- `guardaxis_app` has `SELECT`-only access on `tenant_openbao_bindings` and cannot clear `legacy_untracked_hold`.
- **Mandatory invariants for future loops (2.8–2.10):**
  - New post-migration `HistoricalKeyReference` rows must explicitly set `legacy_untracked_hold=False`.
  - Upserts must preserve existing `True` holds.
  - Cleanup checks must be binding-wide (checking `tenant_openbao_bindings.legacy_untracked_hold` and all `historical_key_references` rows for that `binding_id`), never restricted to one Transit key version.
  - Releasing a binding-level legacy hold requires an explicit, audited control-plane operation (`guardaxis_control_plane` + Authorization Broker + `AuditEvent`) in a future loop.

## 5. Aggregate Reconciliation & Cleanup Safety

- `compliance_exports` is the **authoritative** source of truth; `historical_key_references` is an aggregate lock/lookup table.
- **A zero `active_export_count` is never sufficient** to authorize cleanup or key destruction: future cleanup logic (Loop 2.10) must lock both the binding and `historical_key_references` (`FOR UPDATE`), reconcile against `compliance_exports` (`retention_state IN ('active', 'retention_hold')` or `retention_until > NOW()`), and verify `legacy_untracked_hold = FALSE`.

## 6. PostgreSQL RLS Roles and Policies

All three tables have `ENABLE + FORCE ROW LEVEL SECURITY`, are owned by `guardaxis_migrator`, and revoke all privileges from `PUBLIC`:
- **`guardaxis_app`**: Tenant-isolated via `app.current_tenant_id` (`_TENANT_PREDICATE`). Has `SELECT, INSERT` on `compliance_exports`; `SELECT, INSERT, UPDATE` on `historical_key_references`; `SELECT` on `rewrap_operations`.
- **`guardaxis_control_plane`**: Cross-tenant control-plane policy (`USING (true)`). Has `SELECT` and column-restricted `UPDATE (retention_state, retention_until, rewrap_state, rewrapped_at)` on `compliance_exports`; `SELECT, INSERT, UPDATE` on `historical_key_references` and `rewrap_operations`.

## 7. Migration & Rollback Safety

- `0014_phase_q2_compliance_retention` is strictly additive and does not modify historical migrations.
- `downgrade()` checks `COUNT(*)` on `compliance_exports`, `historical_key_references`, and `rewrap_operations` and **refuses destructive downgrade** (`RuntimeError`) if any rows exist. Operators must explicitly archive and clear retention records before downgrading.

## 8. Deferred Work (Loops 2.8–2.12)

- **Loop 2.8**: Export manifest registration in `ComplianceExporter` and `export_id` binding in v3 AAD.
- **Loop 2.9**: Separate decrypt-only AppRole credentials and direct-custody historical binding resolution.
- **Loop 2.10**: Cleanup lifecycle state transitions, `FOR UPDATE` dependency gates, dual-control destruction, and fixing `control_plane.py` `previous_status`.
- **Loop 2.11**: OpenBao Transit rewrap API & `rewrap_operations` worker.
- **Loop 2.12**: End-to-end adversarial and disaster-recovery verification.
