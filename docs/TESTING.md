# GuardAxis testing

## Baseline captured 2026-12-25

- `python -m pytest -q backend/tests`: 252 passed, 95 skipped, 0 failed.
- `npm run lint` in `frontend/`: passed.
- `npm run build` in `frontend/`: passed.
- `alembic heads`: one head, `0017_phase2_failure_policy_store`.
- Live `/health`, `/health/ready`, and `/demo`: HTTP 200.

## Rust verification

```powershell
cd D:\GuardAxis\rust
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The Rust core must be verified before the SDK or proxy is described as Rust-backed. Future CI adds PyO3 wheel validation, frontend unit tests, Playwright, license audit, and the shared conformance suite.

Production smoke checks remain non-destructive. No test reset, migration, cleanup, or data deletion is permitted against the live Supabase/Render environment.

