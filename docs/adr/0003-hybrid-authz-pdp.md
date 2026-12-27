# ADR-0003: Hybrid RBAC/ABAC/ReBAC PDP with Fail-Closed Normalization

**Status:** Accepted — normalized fail-closed slice implemented
**Date:** 2026-12-04

## Context
GuardAxis requires role-based, attribute-based, and relationship-based authorization without vendor lock-in to a single external engine.

## Decision
Use one deterministic PDP orchestrator combining modular RBAC, ABAC, and ReBAC evaluators normalizing to `ALLOW`, `DENY`, `NOT_APPLICABLE`, or `ERROR`. `ERROR` and missing required evidence resolve to `DENY`; explicit `DENY` overrides grants.

## Alternatives
- Single-engine lock-in (e.g., OPA-only or SpiceDB-only).

## Consequences
- Preserves clean replacement boundaries for ReBAC (e.g., OpenFGA or SpiceDB) as relationship graph depth grows.

## Security Implications
- Prevents implicit allow on evaluator failure and blocks LLM output or untrusted agent attributes from granting privileges.
- Single-use `ExecutionToken` binding prevents replay and argument substitution.

## Operational Implications
- Native Rust RBAC/ABAC avoids extra sidecar daemons initially; ReBAC service (OpenFGA/SpiceDB) is added only when needed.

## Cost / Licensing Implications
- Native evaluators are proprietary/internal; optional OpenFGA and SpiceDB are both `Apache-2.0` (OSI open-source, free, self-hostable).

## Verification Strategy
- Unit and integration tests injecting evaluator `ERROR`, missing evidence, conflicting `ALLOW`/`DENY`, and untrusted agent attribute claims.
