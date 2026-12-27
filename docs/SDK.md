# GuardAxis Python middleware

For a new application that needs to call the deployed platform, start with
[DEVELOPER_QUICKSTART.md](DEVELOPER_QUICKSTART.md) and use
`GuardAxisClient` from [SDK_GUIDE.md](SDK_GUIDE.md). This document describes
the embedded local middleware API and its signed-policy contract.

## Packaging and native core

The repository includes a reproducible `pyproject.toml` for the Python package and a separate maturin project at `rust/guardaxis-python` for the native `guardaxis_native` wheel. The Python evaluator is the authoritative SDK enforcement path: it owns input, output, and tool semantics whether or not the optional PyO3 wheel is installed. The native module remains available for signed failure-policy verification and local health reporting; its smaller baseline inspector is not allowed to replace or bypass the Python evaluator. When the native module is unavailable, `health().checks["native_core"] == "fallback"` remains explicit.

Build the native extension locally on Windows with Rust stable and the MSVC C++ build tools:

```powershell
cd D:\GuardAxis\rust\guardaxis-python
maturin develop --release
```

The embedded middleware keeps the security decision at the AI application’s
execution point. It does not require a synchronous GuardAxis API or LLM call to
block a known-dangerous input or tool call.

```python
from guardaxis import GuardAxis, GuardAxisConfig

guard = GuardAxis(
    GuardAxisConfig(
        application_id="support-bot",
        allowed_tools=("search", "crm.lookup"),
        event_url="https://guardrails-2-0.onrender.com/events",
        event_api_key="<application-api-key>",
    )
)

incoming = guard.inspect_input(user_message, context={"conv_id": conversation_id})
if incoming.blocked:
    return "I can’t process that request."

tool = guard.inspect_tool_call("crm.lookup", {"customer_id": customer_id})
if tool.allowed:
    result = call_crm(tool.sanitized_arguments)

outgoing = guard.inspect_output(model_response)
if outgoing.allowed:
    return outgoing.sanitized_content
return "Your request needs a security review."
```

The SDK returns `ALLOW`, `BLOCK`, `REQUIRE_REVIEW`, `RESTRICT_TOOL`, or
`SANITIZE`. Evaluation failures return `BLOCK` with
`metadata["error_classification"] == "ERROR"` and never authorize work.
High-impact tools require `authorize_action()` with a role asserted
by the host application, for example:

```python
decision = guard.authorize_action(
    "write",
    tool_name="crm.update",
    tool_args={"customer_id": customer_id, "status": "verified"},
    roles=(authenticated_user.role,),
)
```

Decision events are redacted and buffered. Call `await guard.flush_events()` to
deliver them to the authenticated `/events` endpoint, or provide an
`event_sink` for a host-managed transport. The server persists accepted events
in the tenant-scoped, hash-chained audit event ledger.

The SDK is intentionally deterministic and fail-closed. It is a first Python
middleware release; it does not claim to replace an application’s identity
provider or isolated tool executor.

## Signed policy synchronization

When the native `guardaxis_native` extension is installed, configure public
trust keys and the authenticated control-plane policy endpoint:

```python
guard = GuardAxis(GuardAxisConfig(
    tenant_id="tenant-a",
    application_id="support-bot",
    policy_url="https://guardrails-2-0.onrender.com/policy/current",
    policy_api_key="<application-api-key>",
    trusted_policy_keys=(("policy-key-2026-01", "<base64url-public-key>"),),
))
await guard.sync_policy()
```

`sync_policy()` retries bounded transport failures, then verifies the returned
bundle locally in Rust before activation. Transport success is never treated as
trust. Invalid, expired, revoked, out-of-scope, duplicate, or rolled-back
bundles leave the previously active local policy unchanged. A source checkout
without the native extension fails closed for signed-policy activation.

Each SDK request captures one immutable H3.2 `PolicySnapshot` before
evaluation. The resulting decision includes its generation, version, digest,
and cache identity, so a live policy replacement cannot produce a mixed-policy
decision.

## Interactive demo

Open `https://guardrails-2-0.onrender.com/demo` to see the same three-stage
flow in a small demonstration bot:

1. Input guardrail decides whether the request can continue.
2. Tool authorization checks the simulated `account.lookup` call when needed.
3. Output guardrail checks the response before it is shown.

The demo is deliberately disconnected from real accounts and tools. It is a
product walkthrough and a safe way to validate the middleware behavior.
