# Skipped-test audit

Audit date: 2026-12-25 23:31 IST  
Command: `python -m pytest -q -rs backend/tests`  
Result: **254 passed, 95 skipped, 0 failed, 42 warnings**

Every skipped node in the scoped backend suite is accounted for below. These are
environment-gated integration tests. They are not counted as passing evidence for
production readiness.

## PostgreSQL and RLS prerequisites — 86 skips

| Test file and skip location | Nodes | Exact prerequisite/reason |
| --- | ---: | --- |
| `test_bootstrap_pg_roles_pg16.py:206,249,273,289,303,320,336,352,366,392,409` | 11 | `GUARDAXIS_TEST_PG16_DSN` is not set |
| `test_phase1_3_1_tenant_schema.py:348` | 1 | `GUARDAXIS_TEST_PG_DSN` is not set; live PostgreSQL schema verification skipped |
| `test_phase1_3_2_legacy_backfill.py:396` | 1 | `GUARDAXIS_TEST_PG_DSN` is not set; live PostgreSQL 0004 verification skipped |
| `test_phase1_3_3_auth_and_tenant_resolution.py:461` | 1 | `GUARDAXIS_TEST_PG_DSN` is not set; PostgreSQL SECURITY DEFINER verification skipped |
| `test_phase1_3_4_postgres_rls.py:30` | 1 | `GUARDAXIS_TEST_PG_MIGRATOR_DSN` / `GUARDAXIS_TEST_PG_APP_DSN` are not set; PostgreSQL 18 RLS suite skipped |
| `test_phase1_3_5_4_siem_outbox.py:41` | 2 | `GUARDAXIS_TEST_PG_MIGRATOR_DSN` / `GUARDAXIS_TEST_PG_APP_DSN` are not set; SIEM outbox suite skipped |
| `test_phase1_3_5_6_siem_hardening.py:39` | 2 | `GUARDAXIS_TEST_PG_MIGRATOR_DSN` / `GUARDAXIS_TEST_PG_APP_DSN` are not set; hardening suite skipped |
| `test_phase1_3_5_7_admin_authz.py:47` | 1 | `GUARDAXIS_TEST_PG_MIGRATOR_DSN` / `GUARDAXIS_TEST_PG_APP_DSN` are not set; admin authorization suite skipped |
| `test_phase1_3_5_rls_compatibility.py:47` | 2 | `GUARDAXIS_TEST_PG_MIGRATOR_DSN` / `GUARDAXIS_TEST_PG_APP_DSN` are not set; RLS compatibility suite skipped |
| `test_phase2_failure_policy_cli.py:266` | 1 | `GUARDAXIS_TEST_PG16_DSN` is not set |
| `test_phase2_failure_policy_registry.py:254` | 1 | `GUARDAXIS_TEST_PG_ADMIN_DSN` is required for PostgreSQL concurrency verification |
| `test_phase2_failure_policy_registry.py:300` | 1 | PostgreSQL admin and app DSNs are required for RLS verification |
| `test_phase_q2_binding_resolver.py:361` | 1 | `GUARDAXIS_TEST_PG16_DSN` is not set; PG16 RLS resolver test skipped |
| `test_phase_q2_compliance_retention_schema.py:563` | 1 | `GUARDAXIS_TEST_PG16_DSN` is not set; PG16 retention integration skipped |
| `test_phase_q2_control_plane_audit.py:363` | 1 | Live PostgreSQL DSNs are not set; adversarial tests skipped |
| `test_phase_q2_control_plane_audit.py:930` | 1 | `GUARDAXIS_TEST_PG16_DSN` is not set; PostgreSQL 16 broker integration skipped |
| `test_phase_q2_e2e_migration_pg16.py:31` | 9 | `GUARDAXIS_TEST_PG16_DSN` is not set |
| `test_phase_q2_export_manifest_registration.py:563` | 1 | `GUARDAXIS_TEST_PG16_DSN` is not set; concurrency/RLS test skipped |
| `test_phase_q2_openbao_bindings_schema.py:123` | 1 | PostgreSQL migrator, app, and control-plane DSNs are not set |
| `test_phase_q2_role_validation_pg16.py:31,82,87,116,129,140,159,180,271,343` | 49 | `GUARDAXIS_TEST_PG16_DSN` is not set |
| `test_phase_q2_tenant_compliance_export.py:580` | 1 | `GUARDAXIS_TEST_PG16_DSN` is not set; PG16 v3 export RLS test skipped |

## Redis prerequisites — 5 skips

| Test file and skip location | Nodes | Exact prerequisite/reason |
| --- | ---: | --- |
| `test_phase1_1_2_remediation.py:358` | 1 | Local Redis at `127.0.0.1:6379` did not accept unauthenticated commands |
| `test_phase1_2_rbac_and_guards.py:471` | 1 | `GUARDAXIS_TEST_AUTH_REDIS_DSN` is not set; authenticated Redis/Valkey unavailable |
| `test_phase1_3_3_auth_and_tenant_resolution.py:419` | 1 | `GUARDAXIS_TEST_AUTH_REDIS_DSN` is not set; authenticated Redis integration skipped |
| `test_phase2_increment4_rate_limiting.py:22,97` | 2 | Disposable Redis is required for Increment 4 tests |

## OpenBao prerequisites — 2 skips

| Test file and skip location | Nodes | Exact prerequisite/reason |
| --- | ---: | --- |
| `test_phase_q2_openbao_integration.py:129` | 1 | Local OpenBao 2.7.3 harness is not running or is sealed |
| `test_phase_q2_openbao_integration.py:201` | 1 | Local DPAPI OpenBao bootstrap token is unavailable |

## Mixed broker/database prerequisites — 2 skips

| Test file and skip location | Nodes | Exact prerequisite/reason |
| --- | ---: | --- |
| `test_phase_q2_control_plane_audit.py:941` | 1 | Configured Redis is unavailable; the exception is included in the test reason |
| `test_phase2_failure_policy_cli.py:225` | 1 | One required environment variable is not set; the test reports its variable name dynamically |

## Accounting

| Category | Skips |
| --- | ---: |
| PostgreSQL/RLS | 86 |
| Redis | 5 |
| OpenBao | 2 |
| Mixed broker/database | 2 |
| **Total** | **95** |

## Re-enable procedure

Use only disposable local services or an isolated CI environment. Populate the
specific `GUARDAXIS_TEST_*` DSNs and start Redis/OpenBao locally, then rerun the
same command with `-rs`. Do not point these tests at the Render production
database, production Redis, production OpenBao, or production policy/key
material. A future CI job should provision disposable PostgreSQL 16/18, Redis,
and OpenBao services and publish the resulting skip count as a release-gate
artifact.
