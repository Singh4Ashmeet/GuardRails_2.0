# GuardAxis SDK guide

GuardAxis provides two Python integration modes:

1. `GuardAxisClient` and `AsyncGuardAxisClient` call the authenticated
   platform API for inspection, policy metadata, health, and evidence events.
2. `GuardAxis` with `GuardAxisConfig` is the embedded deterministic middleware
   for local input/output/tool enforcement. Install the package with the
   `embedded` extra for that mode.

The platform client is the recommended first integration for a new developer.
It requires an application credential, not an operator session token. Create
an application and credential in the Developer workspace, copy the credential
once, and store it in the host application's secret manager.

## Remote inspection

```python
from guardaxis import GuardAxisClient, GuardAxisError

with GuardAxisClient(
    api_key="gx_application_credential",
    application_id="application-id",
    base_url="https://guardrails-2-0.onrender.com",
) as client:
    try:
        result = client.inspect(user_id="user_123", input=user_input)
    except GuardAxisError:
        # Fail closed. Do not call the model or tools without a decision.
        raise

    if result.blocked:
        return result.reason
    return call_model(user_input)
```

Inspection is sent to the real `/api/analyze` endpoint and returns a decision,
risk score, policy metadata, request ID, and durable audit ID. `ALLOW`,
`REQUIRE_REVIEW`, and `BLOCK` are represented by `result.decision`; only
`ALLOW` should continue automatically.

Inspection POSTs are never retried automatically because they create audit
evidence. Health and policy GETs use bounded retries. Exceptions contain safe
generic messages and never include the credential or response body.

## Async usage

Use `AsyncGuardAxisClient` in an async application and close it with
`async with`. It exposes the same `inspect`, `health`, `sync_policy`, and
`record_event` methods as the synchronous client.

## Embedded middleware

The embedded mode keeps the deterministic decision point beside the AI
application and can operate without a remote GuardAxis call:

```bash
python -m pip install "guardaxis[embedded]"
```

```python
from guardaxis import GuardAxis, GuardAxisConfig

guard = GuardAxis(GuardAxisConfig(application_id="support-bot"))
decision = guard.inspect_input(user_message)
if decision.blocked:
    return "Request blocked"
```

The optional `guardaxis_native` PyO3 wheel adds native signed-policy support;
the Python evaluator remains authoritative. A native wheel is not claimed for
platforms where a compatible wheel has not been built.

## Policy, health, and events

`client.health()` reads public platform liveness. `client.sync_policy()` reads
the authenticated active signed policy and returns safe metadata only. Use
`client.record_event(...)` for bounded redacted evidence events. The API
enforces application and tenant scope from the credential; callers cannot
substitute another application ID.

## Security rules

- Keep application credentials server-side; never ship them to browsers.
- The credential secret is shown once by the Developer workspace.
- Revoke a leaked credential and generate a replacement.
- Treat timeout, network, authentication, and server errors as fail-closed for
  protected model/tool execution.
- Do not blindly retry inspection or other security-sensitive mutations.
