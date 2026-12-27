# ADR-0002: Signed Versioned Policy Bundles with Ed25519

**Status:** Accepted — verification slice implemented; distribution in progress
**Date:** 2026-12-04

## Context
Local SDKs and proxies must enforce centrally governed policies offline without trusting local disk or network transport.

## Decision
Compile central mandatory baselines and constrained local overlays into canonical JSON (RFC 8785) `PolicyBundle`s, hash with SHA-256, and sign with **Ed25519**. Local nodes enforce `policy_version > active_version`, scope binding, and `expires_at` before atomic activation, resolving conflicts by mandatory-first `(severity, priority, specificity, rule_id)`.

## Alternatives
- Unsigned YAML files (vulnerable to local tampering and silent rollback).
- RSA/ECDSA P-256 (larger signatures or slower verification than Ed25519).

## Consequences
- Rollback requires compiling and signing a new higher `policy_version`.
- Requires historical public-key retention and explicit key lifecycle states (`ACTIVE`, `RETIRING`, `REVOKED`, `COMPROMISED`).

## Security Implications
- Prevents policy tampering, cross-tenant bundle injection, and unauthorized version rollback.
- Invalid, expired, or compromised-key bundles are rejected while preserving `last_known_good` (or compiled-in fail-closed baseline if none exists).

## Operational Implications
- Central compiler must manage `key_id` rotation and distribute public-key/revocation manifests before signing with new keys.

## Cost / Licensing Implications
- `ed25519-dalek` and `sha2` are MIT / Apache-2.0 (free, zero external KMS fee).

## Verification Strategy
- Negative tests for tampered bundles, wrong `tenant_id`/`application_id`, expired bundles, `policy_version <= active_version` rollback, and `REVOKED`/`COMPROMISED` keys.

## H2 scope reconciliation

The H2 Failure Policy Registry is the platform-wide operational dependency
policy store defined by migration `0017` and `PHASE_2_REQUIREMENTS.md`. Its
singleton active/LKG state is not tenant-owned policy storage. Optional
`tenant_id` and `application_id` fields in the signed envelope are consumer
constraints verified by enforcement instances; they do not create per-tenant
registry state. Application-specific detection/security policy binding remains
a separate product capability and is not claimed as implemented by H2.
