# GuardAxis SDK acceptance report

Date: 2026-12-27

## Final status

**IMPLEMENTED — AUTHENTICATED ACCEPTANCE PENDING**

The implementation is deployed and independently verified, but the complete
production onboarding journey cannot be declared accepted without an
authorized operator session and a dedicated production application credential.
No account, application, credential, or successful production inspection was
fabricated.

## Deployed baseline

- Production: `https://guardrails-2-0.onrender.com/`
- Deployed implementation commit: `019abb4cc8629405102cd5ed0454fca3a06625d7`
- Current deployed commit: `95fc045e25f5a2f76e17b7d8e0c43f880258fd19`
- `/health`: HTTP 200, version `0.3.0`, build commit `95fc045`
- `/health/ready`: HTTP 200, status `ready`, recovered policy state
- `/developer`: HTTP 200 and serves the current fingerprinted frontend bundle
- GitHub Actions: all release jobs passed, including the gated Render deploy

## SDK artifact

- Package: `guardaxis`
- Version: `0.5.0`
- Wheel: `guardaxis-0.5.0-py3-none-any.whl`
- Wheel SHA-256: `4A0116FFE7FEE24EEF4B67601B94C14F15AD9275FAE976FA72A39C61787CF086`
- Source distribution SHA-256:
  `1A43870DB8BFDE6678DCBC73C93A3ABE7710252856B0D1C6D7D053B62862AF2A`
- Registry status: not published; no `pip install guardaxis` registry claim is
  made.

The wheel was installed into a clean virtual environment outside the
repository. `guardaxis 0.5.0`, `GuardAxisClient`, `AsyncGuardAxisClient`, and
the public error types imported successfully with no repository path on
`sys.path`.

## Production SDK checks

Using the clean installed wheel against the real production URL:

- public `health()` returned `status=ok`, version `0.3.0`;
- an invalid application credential was rejected as `GuardAxisAuthError`;
- invalid inspection and policy errors did not include the credential string;
- no valid credential was available, so no inspection mutation, event, or
  policy read was attempted with an unauthorized substitute.

## Browser/session access

No active browser session was available for GuardAxis. The available browser
profiles are documented for unrelated RAG_EVAL work and were not selected or
used. Selecting one would risk operating in the wrong account, so authenticated
production mutation checks are **BLOCKED**, not passed.

## Local security and lifecycle evidence

- Required security gate: 134 passed, 0 failed, 0 errors, 0 skipped.
- Backend suite: 301 passed; optional infrastructure-dependent tests were
  skipped outside the required gate.
- Application API lifecycle tests cover creation, one-time secret generation,
  hash-only persistence, metadata listing, developer status, activity,
  revocation, tenant scope, and machine-principal rejection.
- SDK tests cover sync/async behavior, auth/server/request errors, timeout,
  cleanup, sanitized errors, and no retry for inspection mutations.
- Rust tests, Clippy, native wheel, PyO3 tests, and conformance passed.

## Missing prerequisite for production acceptance

One of the following is required:

1. an existing authorized operator session for the `guardaxis` organization;
2. a human operator login performed in the deployed console; or
3. explicit authorization and credentials for a dedicated disposable operator
   account.

The authorized operator must then create a uniquely named acceptance
application, generate one credential, run the documented quickstart, verify
the activity record, revoke the credential, and verify that the same SDK
credential is rejected. The secret must be entered only into the operator’s
secure environment and must not be pasted into logs or chat.
