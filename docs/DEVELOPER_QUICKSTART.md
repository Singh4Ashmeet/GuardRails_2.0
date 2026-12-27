# Developer quickstart

## 1. Create an application

1. Sign in at `https://guardrails-2-0.onrender.com/`.
2. Open **Developer** in the operator workspace.
3. Register an application name and lowercase slug.

Application records are tenant-scoped and are backed by the GuardAxis API.

## 2. Generate a credential

Select the application, enter a credential name, and choose **Generate
credential**. Copy the `gx_...` secret immediately. GuardAxis stores only a
hash and never returns the secret again. Revoke it from the same screen if it
is exposed.

## 3. Install the SDK

For the current repository release, build and install the wheel:

```bash
python -m pip install build
python -m build
python -m pip install dist/guardaxis-0.5.0-py3-none-any.whl
```

This remote client supports Python 3.11–3.13. The embedded middleware is
available with `guardaxis[embedded]`; native acceleration is optional and only
available where a compatible PyO3 wheel exists.

## 4. Make an inspection request

```python
from guardaxis import GuardAxisClient, GuardAxisError

with GuardAxisClient(
    api_key="gx_your_credential",
    application_id="your-application-id",
) as client:
    try:
        result = client.inspect(user_id="user_123", input="User content")
    except GuardAxisError:
        # Stop protected processing when no trustworthy decision is available.
        raise

    print(result.decision, result.audit_id)
    if result.blocked:
        raise PermissionError(result.reason)
```

The request uses the real `/api/analyze` contract. A successful response has a
decision and durable audit ID. The selected application’s Activity section
shows the corresponding evidence after the request is accepted.

## Supported integration shapes

- Basic synchronous Python: supported by `GuardAxisClient`.
- Async Python/FastAPI: supported by `AsyncGuardAxisClient`.
- Flask: use the synchronous client inside a request handler; do not put the
  credential in browser code.
- AI applications and tool agents: inspect before model/tool execution and
  continue only on `ALLOW`.
- Tool-call inspection: supported locally by embedded `GuardAxis`; a remote
  tool-specific endpoint is not claimed by this release.

## Troubleshooting

- `GuardAxisAuthError`: verify the credential is active and belongs to the
  selected application.
- `GuardAxisTimeoutError` or `GuardAxisNetworkError`: stop protected work and
  check platform readiness; do not blindly retry inspection.
- `GuardAxisServerError`: inspect `/health/ready` and the application activity
  evidence.
- Native policy synchronization errors: verify the optional native wheel and
  trusted public-key configuration; never replace signed verification with an
  unsigned fallback.
