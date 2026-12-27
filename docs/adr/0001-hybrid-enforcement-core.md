# ADR-0001: Hybrid Embedded SDK + Proxy Sharing One Rust Enforcement Core

**Status:** Accepted — partial implementation in progress
**Date:** 2026-12-04

## Context
GuardAxis must support both an in-process Python SDK and a language-agnostic standalone security proxy with identical enforcement semantics.

## Decision
Implement the deterministic enforcement, policy verification, and PDP core in **Rust** (`guardaxis-core`), exposed to Python via `PyO3` and to the standalone proxy via gRPC/IPC, validated by a shared conformance test suite (`conformance/v1/*.json`).

## Alternatives
- Pure Python core (GIL-bound, higher latency, cannot serve non-Python proxies without reimplementation).
- Go core (strong for proxy, awkward C-ABI embedding into Python).

## Consequences
- Requires Rust + `maturin` build toolchain in CI for native wheels.
- Eliminates semantic drift between SDK and Proxy.

## Security Implications
- Memory-safe deterministic execution free of GC pauses; isolates parsing and signature verification in a compact trusted core.
- Embedded SDK cannot defend against a fully compromised host process; high-isolation deployments require the standalone proxy on an independent host/network boundary.

## Operational Implications
- Multi-platform wheel builds (Linux `x86_64`/`aarch64`, Windows `x86_64`) and proxy binary packaging must be automated in CI.

## Cost / Licensing Implications
- Rust toolchain and core crates (`ed25519-dalek`, `sha2`, `PyO3`) are MIT / Apache-2.0 (OSI open-source, free, self-hostable).

## Verification Strategy
- Execute shared `conformance/v1/*.json` test vectors against both the PyO3 Python binding and the standalone gRPC/IPC proxy and assert bit-identical verdicts and canonical hashes.

## H3.3 amendment

The original target of one Rust evaluator for every surface is not the current
safe implementation: the Rust baseline inspector does not implement the full
Python YAML, signal, conversation, PII, and output-guardrail semantics. Until
those semantics are deliberately implemented and differentially verified in
Rust, the public Python SDK is explicitly Python-authoritative for input,
output, and tool enforcement. Rust remains the low-level conformance and
signed-policy verification core. Native availability must not change a public
SDK decision.
