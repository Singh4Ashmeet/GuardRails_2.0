# GuardAxis SDK API reference

## `GuardAxisClient`

Constructor arguments:

- `api_key: str` — tenant-bound application credential.
- `application_id: str` — application ID created in the Developer workspace.
- `base_url: str` — GuardAxis URL; defaults to the production URL.
- `timeout: float` — bounded HTTP timeout in seconds, maximum 60.
- `max_retries: int` — bounded retries for safe GET operations, maximum 3.

Methods:

- `inspect(user_id, input, conversation_id=None, history=(), platform="generic")`
  — one real authenticated inspection request. No automatic retry.
- `health()` — returns `RemoteHealth` from `/health`.
- `sync_policy()` — returns `PolicySyncResult` from `/policy/current`.
- `record_event(event_type, payload=None, conversation_id=None)` — posts a
  redacted event to `/events`; no automatic retry.
- `close()` — closes the HTTP client. The client is also a context manager.

## `AsyncGuardAxisClient`

The async client has the same methods and supports `async with`. Network
timeouts and server errors become the same predictable SDK exception classes.

## Result models

`InspectionResult` fields include `decision`, `verdict`, `allowed`, `score`,
`confidence`, `reason`, `audit_id`, `request_id`, `policy_version`, and
`policy_digest`. `blocked` is true unless the decision is `ALLOW`.

`RemoteHealth` includes `status`, `version`, `build_commit`, and `ready`.

`PolicySyncResult` includes `bundle_id`, `failure_policy_version`,
`bundle_digest`, `source`, and `verified`.

## Exceptions

- `GuardAxisError` — request or response contract failure.
- `GuardAxisAuthError` — HTTP 401/403; credential or application scope issue.
- `GuardAxisNetworkError` — transport failure.
- `GuardAxisTimeoutError` — bounded timeout.
- `GuardAxisServerError` — HTTP 5xx response.

Exception messages are deliberately sanitized. They do not include API keys,
database URLs, or raw response bodies.
