# Developer workflow verification

The authenticated Developer workspace is backed by the existing tenant-scoped
application API and the following real routes:

- `GET /applications`
- `POST /applications`
- `GET /applications/{id}/developer-status`
- `GET /applications/{id}/credentials`
- `POST /applications/{id}/credentials`
- `DELETE /applications/{id}/credentials/{credential_id}`
- `GET /applications/{id}/activity`

The workspace has loading, empty, error, success, one-time-secret, copy, and
revocation states. It never fabricates application records, displays stored
credential hashes, or places an application secret in browser storage. The
backend test verifies application creation, one-time secret hashing, metadata
listing, developer status, activity visibility, revocation, and tenant-scoped
authorization.

The SDK quickstart and activity flow use the real `/api/analyze` and `/events`
contracts. The remote SDK maps `PASS`, `ESCALATE`, and `BLOCK` to
`ALLOW`, `REQUIRE_REVIEW`, and `BLOCK`; protected callers must stop on any
error or non-`ALLOW` decision.

The final browser credential-issuance journey requires a human operator
session and a disposable tenant credential. No production secret is available
to this repository automation, so no fabricated claim is made that a new
credential was issued in production. The API-backed routes and all local
workflow behavior are covered by tests and are ready for the operator
verification described in `DEVELOPER_QUICKSTART.md`.
