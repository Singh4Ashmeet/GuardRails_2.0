# GuardAxis Python middleware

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
`SANITIZE`. High-impact tools require `authorize_action()` with a role asserted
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

## Interactive demo

Open `https://guardrails-2-0.onrender.com/demo` to see the same three-stage
flow in a small demonstration bot:

1. Input guardrail decides whether the request can continue.
2. Tool authorization checks the simulated `account.lookup` call when needed.
3. Output guardrail checks the response before it is shown.

The demo is deliberately disconnected from real accounts and tools. It is a
product walkthrough and a safe way to validate the middleware behavior.
