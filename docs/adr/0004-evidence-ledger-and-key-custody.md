# ADR-0004: Risk-Based Evidence Durability, Hash Chaining & Key Custody

**Status:** Accepted — existing hash-chain slice retained; full ledger in progress
**Date:** 2026-12-04

## Context
Security evidence must survive crashes, serialize concurrent appends without forks, and detect tampering without requiring paid cloud KMS/HSM services.

## Decision
Scope hash chains per `(tenant_id, application_id)` serialized via PostgreSQL `ledger_heads ... FOR UPDATE` with `idempotency_key` deduplication. Require `LOCALLY_DURABLE` WAL `fsync` before dispatching critical/high-impact tool calls, RFC 8785 canonical SHA-256 hash chaining, and periodic Ed25519 `SignedCheckpoint`s. Support OS keyrings for standalone nodes and **OpenBao** (`MPL-2.0`) or optional PKCS#11 HSM for enterprise deployments.

## Alternatives
- Best-effort async logging (loses critical evidence on crash).
- Mandatory cloud KMS (violates free/self-hostable constraint).

## Consequences
- Critical tool calls incur local `fsync` latency; WAL buffer-full fails closed (`DENY`).
- Physical deletion emits `DeletionTombstone` commitments; backups age out per retention policy.

## Security Implications
- Detects modification, reordering, and truncation relative to trusted checkpoints; honestly documents DBA un-checkpointed tail and backup-erasure limitations.

## Operational Implications
- Requires monitoring WAL disk headroom, checkpoint lag, and OpenBao Raft snapshot backups.

## Cost / Licensing Implications
- OpenBao is `MPL-2.0` (OSI open-source, free, self-hostable); Valkey is `BSD-3-Clause`; PostgreSQL is `PostgreSQL License`. Zero mandatory paid services.

## Verification Strategy
- 50-way concurrent cross-process ledger append test, `SIGKILL` mid-WAL crash-recovery test, and independent checkpoint/tombstone verifier tests.
