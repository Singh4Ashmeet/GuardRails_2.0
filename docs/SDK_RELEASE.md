# SDK release checklist

## Release contents

- Package: `guardaxis`
- Version: `0.5.0`
- Python: 3.11, 3.12, and 3.13
- Required dependency: `httpx>=0.27,<1`
- Optional local middleware dependencies: `guardaxis[embedded]`
- Optional native acceleration: separate `guardaxis-native` PyO3 wheel when a
  compatible platform wheel is built

## Build and verify

```bash
python -m build --wheel --sdist
python -m venv .sdk-wheel-check
# activate the venv
python -m pip install dist/guardaxis-0.5.0-py3-none-any.whl
python -c "from guardaxis import GuardAxisClient, AsyncGuardAxisClient"
```

The release is not described as published to PyPI. The wheel and source
distribution are repository release artifacts until package identity and
publication credentials are deliberately configured.

## Security contract

Inspection and event POSTs are not blindly retried because they can create
durable evidence. Timeout, transport, authentication, malformed-response and
server errors are sanitized and should be handled fail-closed by the caller.
Application credentials are shown once by the workspace and are never
returned by metadata endpoints.
