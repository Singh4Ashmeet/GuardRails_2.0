# SDK implementation report

GuardAxis now ships two explicit Python integration modes:

- `GuardAxisClient` / `AsyncGuardAxisClient`: a small HTTP-only client for the
  authenticated platform API;
- `GuardAxis` / `GuardAxisConfig`: the existing embedded middleware, available
  through the `embedded` extra.

The remote client has typed result models, application-key authentication,
bounded timeouts, bounded retries for safe GET operations, no automatic retry
for inspection or event mutations, sanitized exceptions, sync and async
resource cleanup, health, policy metadata, and event recording.

The package is defined in `pyproject.toml` as `guardaxis` version `0.5.0` and
builds both a wheel and source distribution. A clean virtual environment
imported the built wheel without the repository on `PYTHONPATH`. The optional
native PyO3 package remains separate and is not falsely bundled into the pure
Python wheel.

## Verification

- Remote SDK tests: 10 passed after error-path coverage was added.
- Built wheel: `guardaxis-0.5.0-py3-none-any.whl` and sdist built.
- Native PyO3 wheel: Windows CPython 3.13 wheel built and imported.
- Native conformance: 7 v1 cases passed.
- PyO3 tests: 3 passed.
- Rust workspace tests: 25 passed; Clippy passed with `-D warnings`.
- Backend suite: 301 passed; 100 optional environment-dependent tests
  remained skipped outside the required security gate.

No package-registry publication is claimed. Installation from the repository
release artifact is documented in `DEVELOPER_QUICKSTART.md`.
