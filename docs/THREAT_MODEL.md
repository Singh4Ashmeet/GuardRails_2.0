# GuardAxis threat model

## Assets

- Application credentials and tenant identity.
- Policy trust keys and policy versions.
- AI prompts, tool arguments, outputs, alerts, and audit evidence.
- Analyst sessions and privileged actions.

## Primary threats

- Prompt injection attempting to influence tool execution.
- Secret leakage through prompts, outputs, arguments, or logs.
- Cross-tenant access through identity or query mistakes.
- Policy tampering, rollback, expiry bypass, or revoked-key use.
- Audit truncation or ordering races.
- A compromised host application bypassing an in-process SDK.

## Current mitigations and gaps

The backend scopes human and machine identity, preserves RLS, hashes API credentials, redacts event payloads, and records privileged operations. The Rust core rejects invalid signatures, scope mismatch, expiry, rollback, revoked keys, and missing authorization evidence. A compromised host process can still bypass an embedded SDK; an independently controlled proxy is required for that threat. The proxy’s remote transport and the full evidence WAL are not complete.

