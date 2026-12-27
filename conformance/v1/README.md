# GuardAxis conformance vectors v1

This directory is reserved for language-neutral JSON vectors shared by the Rust core, PyO3 binding, and standalone proxy. The first executable core contract is covered by `guardaxis-core` unit tests; vector files are added as the transport and binding adapters stabilize.

Every vector will define:

- a bounded request;
- the expected normalized action and reason code;
- the policy version and canonical SHA-256 digest where applicable;
- the expected behavior for invalid signatures, expired bundles, scope mismatch, and conflicting authorization evidence.

No adapter may independently reimplement enforcement semantics.

