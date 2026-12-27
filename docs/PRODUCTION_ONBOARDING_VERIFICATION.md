# Production onboarding verification

Current deployed commit: `95fc045e25f5a2f76f6c1b898c33f0788d47e65eb1`

## Acceptance matrix

| Step | Result | Evidence |
|---|---|---|
| Production commit identity | PASS | `/health` reports `95fc045`; Render deploy is live |
| Production readiness | PASS | `/health/ready` returns HTTP 200 and `ready` |
| SDK wheel installation outside repository | PASS | Clean venv installed `guardaxis==0.5.0` |
| Public SDK imports and metadata | PASS | Sync/async clients and version import successfully |
| Invalid credential rejection | PASS | Real production API returned sanitized `GuardAxisAuthError` |
| Login with authorized operator | BLOCKED | No authorized GuardAxis session is available; unrelated browser profiles were not used |
| Developer Workspace navigation | PASS | `/developer` serves the deployed SPA; authenticated interaction is BLOCKED |
| Application listing/creation | BLOCKED | Requires authorized operator session |
| Credential one-time display/copy | BLOCKED | Requires newly created dedicated application |
| Credential replacement/revocation | BLOCKED | Requires newly created dedicated application |
| Valid production inspection | BLOCKED | Requires application credential |
| Activity/evidence visibility | BLOCKED | Depends on valid inspection and operator session |
| Tenant isolation/RBAC production check | BLOCKED | Requires two authorized tenant contexts or a pre-approved test tenant |

## Exact remaining acceptance procedure

After an authorized operator session is available:

1. Sign in to `https://guardrails-2-0.onrender.com/` for the `guardaxis`
   organization.
2. Open **Developer** and record the empty/list state without assuming any
   existing application is disposable.
3. Create an application named `sdk-acceptance-<timestamp>` and record its
   returned ID.
4. Generate a credential, copy the one-time secret directly into a temporary
   environment variable, and verify the workspace never displays it again.
5. Install the tested wheel in a clean environment and run
   `examples/python-sdk-quickstart/app.py` with the application ID and secret.
6. Confirm a real `ALLOW`, `REQUIRE_REVIEW`, or `BLOCK` response and a durable
   audit ID from production.
7. Refresh the workspace and confirm the application activity contains only
   that application’s evidence.
8. Generate a replacement, verify the old secret is rejected, then revoke the
   replacement and verify it is rejected too.
9. Delete the dedicated acceptance application only after preserving the
   non-secret evidence needed for the acceptance report.

Do not substitute a user session token for an application credential. Do not
print the credential, persist it in source, or include it in a report.

## Scope conclusion

The deployed product, SDK artifact, API lifecycle, security gate, and failure
behavior are verified independently. Production authenticated onboarding is
not accepted yet because the only missing component is authorized access to
perform the destructive credential/application lifecycle against a dedicated
test tenant.
