# CI security gate repair report

## Change

The H2.7 HTTP integration fixture intentionally uses `loop_scope="module"`.
The repository was pinning `pytest-asyncio==0.23.6`, which predates that
fixture argument. The release dependency is now pinned to
`pytest-asyncio==0.24.0` in `requirements.txt`; the developer extra in
`pyproject.toml` has the same minimum compatibility boundary. The fixture and
the H2.7 tests were not removed, weakened, or skipped.

## Evidence

The required gate was executed against fresh disposable infrastructure:

- PostgreSQL 16.16 with dedicated migrator, application, control-plane and
  broker roles;
- Redis 7 with the real Redis integration path enabled;
- OpenBao 2.7.3 with the repository TLS harness and tenant isolation policy;
- the complete workflow security-gate test list;
- `scripts/ci_require_no_skips.py` against the generated JUnit report.

Result: **134 passed, 0 failed, 0 errors, 0 skipped**.

The isolated failing suite was also run first: **5 H2.7 tests passed**.
The first local full-gate attempt was discarded after all disposable
containers stopped; the final run started with a new PostgreSQL data volume
and passed without interruption.

## Reproduction

```text
python -m pytest -q backend/tests/test_h27_http_integration.py -vv -ra
python scripts/ci_require_no_skips.py artifacts/security-gate-junit.xml
```

The GitHub Actions workflow remains the source of truth for CI provisioning;
no secrets or database URLs are printed by the harness.
