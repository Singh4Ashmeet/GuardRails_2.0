# GuardAxis policy scope model

Status: H2.8 reconciliation decision, 2026-12-26.

## Decision

GuardAxis uses a hybrid policy architecture at the product level, with a
deliberate platform-wide model for the H2 Failure Policy Registry:

1. The H2 Failure Policy Registry governs operational dependency behavior
   (`FAIL_CLOSED`, `BUFFER_AND_RETRY`, readiness, and recovery). Its active
   policy is a platform-wide signed baseline. `failure_policy_state` is a
   singleton and `failure_policy_bundles` has no tenant owner by design.
2. The broader product policy lifecycle described in the PRD/TRD can bind
   detection and application security rules to an application. That is a
   separate product capability and is not represented by the H2 operational
   Failure Policy Registry.

This reconciles the `0017_phase2_failure_policy_store` and
`PHASE_2_REQUIREMENTS.md` platform-wide decision with the PRD’s
per-application policy language. H2 must not present the operational Failure
Policy Registry as tenant-owned policy storage.

## Ownership and authorization

| Operation | Authorized principal/boundary | Enforcement |
| --- | --- | --- |
| Create/sign a bundle | Platform policy operator holding signing material | Operator-side signing CLI; private keys are never stored by runtime services |
| Register/activate a bundle | Control-plane service using `guardaxis_control_plane` and trusted public-key configuration | Registry signature, schema, expiry, revocation, monotonic-version and row-lock checks |
| Revoke a signing key | Platform configuration/key-custody operator | Trusted/revoked-key configuration; no tenant API exists for this operation |
| Read the active global bundle | Active tenant-bound application enforcement key | `GET /policy/current` and `/policy/bundles/{bundle_id}` require a validated API key and locally re-verify the signed bytes |
| Modify policy tables | Control-plane role only | PostgreSQL grants plus `ENABLE/FORCE ROW LEVEL SECURITY`; `guardaxis_app` has SELECT only |
| Recover after restart | Runtime enforcement process | Re-verify active bytes, then valid LKG, then compiled fail-closed baseline |

The retrieval API does not make tenant applications administrators. An active
application key is an enforcement-consumer credential, not a signing,
registration, activation, or revocation credential. Caller-supplied tenant and
application query parameters must match the identity derived from the API key;
they cannot change that identity.

## Distribution semantics

The current H2 distribution is global-to-enforcement, not public. Every active
application enforcement principal may receive the same platform-wide operational
policy. Global updates therefore affect all consumers after their next bounded
sync, subject to local signature, expiry, version, and scope verification.

The signed envelope permits optional `tenant_id` and `application_id` fields.
Those fields are signed consumer constraints, not ownership columns. A scoped
bundle may only be accepted by the matching enforcement identity, but H2 does
not provide independent per-tenant active/LKG pointers. Scoped bundles are
therefore not claimed as a tenant distribution feature in this milestone.

The response exposes only the signed bundle, bundle ID, version, digest, and
the fixed control-plane source label. It does not expose private signing keys,
database credentials, revoked-key secrets, or internal authorization state.

## Verified boundaries

Disposable PostgreSQL and HTTP tests demonstrate:

- control-plane registration/activation succeeds;
- runtime application principals can read the active global artifact;
- missing, invalid, revoked, and expired enforcement credentials are rejected;
- tenant/application parameter substitution is rejected;
- the runtime role cannot insert or update policy state or bundles;
- RLS hides tenant-B application rows from tenant-A runtime context;
- a separate process recovers active policy, valid LKG, or baseline after
  tampering/revocation.

The broader per-application security-policy binding remains outside H2’s
operational Failure Policy Registry and must receive its own storage,
authorization, RLS, rollout, and rollback design before it is declared
implemented.
