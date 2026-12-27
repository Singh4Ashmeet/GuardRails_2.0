# Developer workspace

The authenticated Developer workspace is a real API-backed onboarding surface,
not a documentation mockup.

It uses tenant-scoped application APIs to:

- list and create applications;
- list credential metadata without exposing hashes or secrets;
- generate a credential with a one-time secret reveal;
- revoke active credentials;
- display application enforcement state and policy generation;
- display bounded application-specific inspection and SDK event activity.

Operator session credentials and application credentials are separate. A user
session controls the workspace. The generated `gx_...` application credential
is used by the Python SDK and must remain server-side.

The workspace requires an authenticated human with the `ADMIN` role for
application and credential mutations. Tenant scoping is enforced by the
backend identity, database session context, and RLS contract; the frontend
does not decide visibility.
