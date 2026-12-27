# H3.3 enforcement semantic parity

## Authoritative contract

The Python evaluator is authoritative for the public `GuardAxis` SDK methods:

- `inspect_input()` runs preprocessing, signals, the active YAML policy,
  conversation analysis, and deterministic aggregation.
- `inspect_output()` runs the same decision path and then applies output PII
  redaction/replacement guardrails.
- `inspect_tool_call()` runs bounded argument validation, sensitive-key and
  dangerous-command checks, the active policy, and the local tool allow/deny
  and high-impact restrictions.

The optional Rust/PyO3 core remains authoritative for signed failure-policy
envelope verification and its own low-level API. It is not an alternate SDK
evaluator. Installing or removing the native wheel therefore cannot change a
public SDK enforcement result.

## Decision normalization

`ALLOW` is the only authorizing result. `BLOCK`, `REQUIRE_REVIEW`, and
`RESTRICT_TOOL` are non-authorizing. An evaluator failure is represented as
`BLOCK` with `metadata.error_classification == "ERROR"` and
`metadata.fail_closed == true`; it is never converted to `ALLOW`.

Malformed input, malformed tool names/arguments, sensitive argument keys, and
dangerous command patterns fail closed before execution. Native `DENY` maps to
SDK `BLOCK`, while native `ERROR` remains distinct for direct low-level users.

## H3.2 snapshot identity

Every SDK inspection captures one immutable `PolicySnapshot` from
`backend.services.policy_runtime.policy_runtime` before evaluation. The
decision metadata carries `policy_generation`, `policy_version`,
`policy_digest`, and `policy_cache_identity`. A live policy replacement can
therefore affect the next request, but cannot mix rule/configuration state
within the current request.

## Verification

`backend/tests/test_h33_enforcement_parity.py` forces both native-available and
native-unavailable SDK construction. The native-available fixture deliberately
returns conflicting decisions and asserts that the public results remain
identical to the Python path across input, output, tool, malformed, and error
vectors. Rust workspace tests and the existing PyO3/conformance suites remain
separate low-level gates.

## H3.4 lifecycle gate

The Rust/PyO3 core also verifies signed application-policy and H2
failure-policy envelopes. When a native core has an active signed application
bundle, the SDK checks its local lifecycle status before evaluating the Python
snapshot. Expiry, revocation, key-window failure, or unavailable lifecycle
state returns a fail-closed `BLOCK` with
`error_classification == "INVALID_POLICY"`. The Rust rule set is not silently
substituted for the Python evaluator.

## H3.7 enforcement-configuration contract

The application-policy contract is explicit and separate from the H2 failure
policy envelope. The signed Rust/PyO3 `PolicyBundle` contains `bundle_id`,
`policy_version`, `tenant_id`, `application_id`, `expires_at`, `key_id`,
`rules`, and `signature`; it is verified by the Rust lifecycle APIs. The H3.2
YAML rules/signal packs remain the Python-authoritative evaluator inputs. H2
`FailurePolicyEnvelope` activation does not silently become an application
rule update.

At the Python enforcement boundary, unavailable or invalid rules/signals are a
distinct state. They cannot produce `PASS` or `ALLOW`; the SDK returns
`BLOCK`, while the API records a sanitized `ESCALATE` failure response with
durable evidence when possible. A valid configuration with no active threat
signals is still allowed to produce `PASS`.

## Proxy boundary

The standalone proxy is an explicitly separate low-level Rust-core contract,
identified in responses as `rust_core_proxy_v1` with
`proxy_low_level_core_only`. It is not currently the full Python-authoritative
SDK evaluator and must not be advertised as semantically equivalent. The proxy
requires a valid signed application policy before inspection, fails closed when
its evaluator or lifecycle state is unavailable, and carries policy digest,
tenant/application attribution, and request ID metadata. Differential proxy
verification against the Python SDK remains an external release gate.
