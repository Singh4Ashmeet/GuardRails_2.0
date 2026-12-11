# GuardAxis — Technical Requirements Document (TRD)

**Version:** 1.0.2  
**Status:** Architecture Review Remediated (Ready for Phase 1.2; ADRs Remain Proposed)  
**Author:** Ashmeet Singh  
**Product:** GuardAxis — Security and Resilience Infrastructure for AI Applications  
**Copyright:** Copyright (c) 2026 Ashmeet Singh. All rights reserved.  
**Source of Truth:** [docs/PRD.md](PRD.md)

---

## 1. Document Control, Status, and Terminology

### 1.1 Classification of Statements
Every technical statement in this document is explicitly categorized:
- **Implemented:** Verified present in `D:\GuardAxis` at the time of authoring.
- **Confirmed Decision:** Agreed architectural direction from Section 3 of the architecture mandate.
- **Recommended:** Proposed architecture for areas delegated to engineering judgment; requires ADR sign-off before implementation.
- **Provisional Target:** Engineering target (latency, throughput, memory, RTO/RPO) requiring empirical benchmarking before SLA commitment.
- **Open Blocker:** Unresolved decision that blocks specific implementation phases.

### 1.2 Terminology
- **PDP (Policy Decision Point):** Deterministic authorization and policy evaluation engine returning normalized verdicts.
- **PEP (Policy Enforcement Point):** Interception boundary in the SDK, Proxy, or Execution Worker that enforces PDP verdicts.
- **Deterministic Core:** Compact, memory-safe enforcement, policy evaluation, and signature-verification engine shared by SDK and Proxy.
- **GuardAxis Platform:** Centralized FastAPI control plane, PostgreSQL ledger, Redis state store, and React operator workspace.
- **Tamper-Evident:** Detectable modification, reordering, or truncation relative to trusted cryptographic hashes and signed checkpoints (not absolute physical immutability).

---

## 2. Executive Technical Overview

GuardAxis provides **defense-in-depth runtime security and operational resilience** for AI applications (chatbots, RAG systems, tool-calling agents, and multi-agent workflows).

The target architecture pairs:
1. **Local Enforcement Plane (Embedded Python SDK + Standalone Security Proxy):** Both share a single deterministic enforcement core (leading candidate: **Rust** via PyO3 bindings and local gRPC/IPC service) to evaluate signed policy bundles, enforce RBAC/ABAC/ReBAC authorization, mediate tool execution, and buffer tamper-evident security events locally without requiring synchronous cloud connectivity on every request.
2. **Centralized Control & Evidence Plane (GuardAxis Platform):** Compiles and signs policy bundles, manages federated multi-principal identity and revocations, orchestrates asynchronous LLM/ML enrichment, ingests hash-chained security evidence with signed checkpoints, and provides an operator investigation workspace.

All core components use **free, open-source, self-hostable software**. No paid cloud service, commercial database, or proprietary KMS/HSM is mandatory.

---

## 3. Relationship to PRD and Scope

This TRD translates [docs/PRD.md](PRD.md) (v1.0) into concrete component boundaries, versioned data contracts, failure policies, cryptographic controls, and phased implementation gates. It covers the full **GuardAxis Security & Resilience Core** through **Production Readiness** without modifying existing code or beginning implementation.

---

## 4. Current Repository and Implementation Baseline

Verified directly against `D:\GuardAxis` (not assumed from docs):

| Area | Implemented Baseline (Verified in Repo) | Current Gaps / Limitations |
|---|---|---|
| **Config & Migrations** | `config/settings.py` (`pydantic-settings`, fail-closed defaults), `config/rules.yaml`, `config/signals.yaml`, `alembic.ini`, `backend/migrations/env.py`, revisions `0001_baseline_schema` → `0002_phase1_1_auth_hardening` | No `.gitignore` at repo root; `backend/db/database.py` creates async engine at import time; `compliance_exporter` instantiates `SecurityEnvelope` at module import time |
| **Auth & Identity** | `backend/security/passwords.py` (Argon2id via `pwdlib[argon2]`), `backend/security/provisioning.py` (CLI admin provisioning), `backend/routers/auth.py` (mandatory password login, no auto-bootstrap), `backend/middleware/auth.py` & `rbac.py` (human `session` vs. machine `api_key` separation, conflicting credential rejection), `backend/security/auth.py` (`hmac.compare_digest` API-key check) | Single-tenant only (`AnalystUser`, `UserRole`); no OIDC/SAML/JWKS federation; no ABAC/ReBAC; `AnalystSession` SQL table unused |
| **Sessions & Admin** | `backend/services/redis_manager.py` (SHA-256-hashed session tokens, absolute expiry, fail-closed `SessionStoreUnavailableError` → HTTP 503), `backend/routers/admin.py` (canonical role allowlist `ADMIN`/`ANALYST`/`AUDITOR`, transactional role replacement, password-reset session revocation, `pg_advisory_xact_lock` on PostgreSQL / process-local `asyncio.Lock` on SQLite) | SQLite multi-worker deployment not blocked at startup; `PUT /admin/rules` only checks `isinstance(parsed, dict)` without rule schema validation |
| **Detection Pipeline** | `backend/routers/analyze.py`, `backend/pipeline/` (`Preprocessor`, `SignalExtractor`, `PolicyEngine`, `ConversationAnalyzer`, `LLMClassifier` via Ollama, `DecisionAggregator`, `RiskTaxonomy`, `OutputGuardrails`, `FeedbackLoopPlanner`) | No standalone Python SDK or HTTP proxy; no tool-call inspection; `PolicyEngine` / `SignalExtractor` silently return empty lists on `FileNotFoundError` |
| **Resilience & Audit** | `backend/services/circuit_breaker.py` (LLM circuit breaker), `backend/db/audit.py` (`AuditLog` hash chain), `backend/services/compliance_export.py` (PDF + AES-256-GCM sealed export), `backend/services/siem_forwarder.py` (Splunk HEC / Syslog) | `_compute_content_hash` in `backend/db/audit.py` hashes only `prev_hash + audit_id + verdict + score` (no canonical full-record hash or signed checkpoints); no Failure Policy Registry; no durable WAL/DLQ |
| **Frontend** | `frontend/` (React 18, Redux Toolkit, Tailwind CSS, Recharts, Vite) with hardcoded demo credentials removed (`App.jsx`, `services/api.js`) | `frontend/node_modules` not installed locally; `vite build` unverified in workspace |

---

## 5. Architecture Principles and Constraints

1. **Deterministic Enforcement First:** Hard rules, authorization, and tool-call gates execute synchronously in the deterministic core; LLM classification is strictly advisory and asynchronous or circuit-broken.
2. **Shared Core Semantics:** Embedded SDK and Standalone Proxy must execute the identical compiled policy/authorization core and pass the same conformance suite.
3. **Explicit Failure Policies:** Every dependency failure maps to a signed Failure Policy Registry entry—never silent `ALLOW`.
4. **FOSS & Self-Hostable:** PostgreSQL, Redis/Valkey, Rust/Python/TypeScript, OpenBao (optional), OpenTelemetry, and Prometheus-compatible tooling. Zero mandatory paid services.
5. **Honest Boundaries:** Network partitions, stale revocations, and local-disk durability limits are explicitly bounded and surfaced in evidence metadata.

---

## 6. System Context and Trust Boundaries

```mermaid
flowchart TB
    subgraph TB1["Trust Boundary 1: Untrusted External / Model Plane"]
        EndUser["End User / External Caller"]
        LLMExt["External / Local LLM Provider"]
        ExtTools["External Tools / APIs"]
    end

    subgraph TB2["Trust Boundary 2: Application Host Process / Local Node"]
        HostApp["AI Application (Chatbot / RAG / Agent)"]
        SDK["GuardAxis Embedded SDK (PEP + Native Core)"]
        Proxy["GuardAxis Local Security Proxy (PEP + Native Core)"]
        LocalWAL["Local Durable WAL & Policy Cache"]
        ExecWorker["Isolated Execution Worker"]
    end

    subgraph TB3["Trust Boundary 3: GuardAxis Central Platform"]
        API["Platform Control Plane API (FastAPI)"]
        AuthZ["Identity, Policy Compiler & Signer"]
        PG[("PostgreSQL Primary Ledger")]
        Redis[("Redis / Valkey Sessions & Push")]
        AsyncAI["Isolated Async AI Analysis Workers"]
        Console["Protected Operator Console (React)"]
    end

    subgraph TB4["Trust Boundary 4: External Enterprise Systems"]
        IdP["Enterprise IdP (OIDC / SAML / SCIM)"]
        SIEM["SIEM / Webhooks"]
    end

    EndUser -->|"Untrusted Prompt"| HostApp
    HostApp -->|"In-Process Call"| SDK
    HostApp -->|"Local HTTP/gRPC"| Proxy
    SDK --> LocalWAL
    Proxy --> LocalWAL
    SDK -->|"Mediated Tool Dispatch"| ExecWorker
    Proxy -->|"Mediated Tool Dispatch"| ExecWorker
    ExecWorker --> ExtTools
    HostApp -->|"Inspected Prompt"| LLMExt
    LLMExt -->|"Untrusted Output / Tool Proposal"| HostApp
    SDK <-->|"mTLS / Signed Sync & Events"| API
    Proxy <-->|"mTLS / Signed Sync & Events"| API
    API --> AuthZ
    API --> PG
    API --> Redis
    API --> AsyncAI
    Console -->|"HTTPS + Session"| API
    IdP -->|"OIDC/SAML/SCIM"| AuthZ
    API -->|"Buffered Export"| SIEM
```

**Trust Boundary Rules:**
- **TB1 → TB2:** All user prompts, LLM outputs, and LLM-proposed tool arguments are untrusted; LLM output never grants permissions or overrides mandatory deny rules.
- **TB2:** Host application memory is not trusted to enforce central tenant governance; local SDK/Proxy verifies central Ed25519 signatures on policy bundles and snapshots before activation. Execution workers run isolated from model credentials.
- **TB3:** Central Platform is authoritative for tenant boundaries, policy signing, identity/revocation, and checkpointed evidence.
- **TB4:** Enterprise IdP assertions map via `(issuer, subject)`—never email alone.

---

## 7. High-Level Architecture

```mermaid
flowchart LR
    subgraph LocalNode["Local Enforcement Node (SDK or Proxy)"]
        Adapters["Framework / Provider / HTTP Adapters"]
        Norm["Event Normalizer (v1)"]
        Core["Deterministic Core (Rust / Native)"]
        PDP["Local PDP (RBAC + ABAC + ReBAC)"]
        PolicyCache["Signed Policy Bundle & Snapshot Store"]
        WAL["Risk-Based Evidence WAL"]
    end

    subgraph Platform["GuardAxis Central Platform"]
        Ingest["Event & Evidence Ingest API"]
        Compiler["Policy Compiler & Signer"]
        Sync["Push/Pull Sync & Revocation Hub"]
        Ledger[("PostgreSQL Evidence & Audit Ledger")]
        Checkpointer["Checkpoint Signer"]
        Enrich["Async Detection & Evaluation"]
        UI["Operator Console"]
    end

    Adapters --> Norm --> Core
    Core <--> PDP
    PolicyCache --> PDP
    Core --> WAL
    WAL -->|"Batch / Sync"| Ingest
    Ingest --> Ledger --> Checkpointer
    Compiler -->|"Signed Bundle"| Sync
    Sync -->|"Push/Pull"| PolicyCache
    Ledger --> Enrich
    Ledger --> UI
```

---

## 8. Component Architecture and Responsibilities

| Component | Responsibility | Inputs | Outputs | Failure Behavior | Verification |
|---|---|---|---|---|---|
| **Adapters** | Intercept framework/LLM/HTTP calls; normalize to canonical event | Raw framework/HTTP request/response | `NormalizedEvent (v1)` | Fail closed on critical interceptors; bypass never allowed for protected tool calls | Adapter conformance tests |
| **Deterministic Core** | Input/output/tool inspection, rule matching, PDP orchestration, signature verification | `NormalizedEvent`, `PolicyBundle`, `AuthzSnapshot` | `AuthzDecision`, `EvidenceRecord` | Fail closed (`DENY`) on evaluation error or corrupt bundle | Cross-language conformance suite |
| **Policy Compiler & Signer** | Compile central baseline + local overlays, detect conflicts, sign bundle | Policy YAML/JSON, overlay, signing key | Signed `PolicyBundle (v1)` | Reject compilation on schema/conflict/mandatory-override violation | Negative compiler tests |
| **Sync & Revocation Hub** | Distribute policy bundles, authz snapshots, and revocations via push + pull | Platform mutations, node sequence cursors | Signed deltas / full snapshots | Node enforces staleness TTL; rejects gaps until snapshot recovery | Partition & gap-recovery tests |
| **Execution Mediator** | Validate short-lived execution tokens; dispatch to isolated workers | `ExecutionToken`, canonical tool args | `ExecutionResult` (`SUCCEEDED`/`FAILED`/`UNKNOWN`) | Reject replay/arg mismatch; mark timeout as `UNKNOWN` | Replay & timeout tests |
| **Evidence Ledger & Checkpointer** | Persist hash-chained records; sign periodic checkpoints | `EvidenceRecord` batches | `SignedCheckpoint (v1)` | Backpressure / reject critical dispatch if WAL full | Tamper/truncation verifier |

---

## 9. Runtime and Deployment Topology

```mermaid
flowchart TB
    subgraph Dev["Local Dev / Single-Node"]
        DevApp["Python App + Embedded SDK"]
        DevAPI["FastAPI (1 worker) + SQLite"]
        DevLLM["Local Ollama"]
        DevApp --> DevAPI
        DevApp --> DevLLM
    end

    subgraph Prod["Self-Hosted Production Topology"]
        LB["TLS Reverse Proxy (Nginx / Caddy)"]
        Proxies["GuardAxis Proxy Sidecars / Embedded SDKs"]
        Workers["Isolated Tool Execution Workers"]
        API1["Platform API Worker 1..N (FastAPI)"]
        PGP[("PostgreSQL Primary + Streaming Replica")]
        RedisP[("Redis / Valkey Cluster / Sentinel")]
        KMS["OpenBao / OS Keyring (Signing Keys)"]

        LB --> Proxies
        Proxies --> Workers
        Proxies <--> API1
        API1 --> PGP
        API1 --> RedisP
        API1 --> KMS
    end
```

- **Local Development:** Single-process FastAPI + SQLite (`ENVIRONMENT=development`) + local Ollama; SQLite must never run with multiple workers.
- **Self-Hosted Production:** Multi-worker FastAPI behind TLS, PostgreSQL (with `pg_advisory_xact_lock` for admin/policy serialization), Redis/Valkey (fail-closed sessions and push pub/sub), isolated execution workers, and OS keyring or OpenBao for signing keys.

---

## 10. Middleware SDK Architecture (Planned)

- **Priority Language:** Python 3.11+ (`guardaxis` package, wrapping the native deterministic core via PyO3).
- **Capabilities:** `inspect_input()`, `inspect_output()`, `inspect_tool_call()`, `authorize_action()`, `emit_event()`, `health()`.
- **Offline Operation:** Enforces last-known-good signed `PolicyBundle` and `AuthzSnapshot` within explicit `max_offline_ttl_seconds` and `max_revocation_staleness_seconds`. Critical/high-impact operations fail closed when freshness expires.

```mermaid
sequenceDiagram
    participant App as AI Application
    participant SDK as GuardAxis Python SDK
    participant Core as Native Deterministic Core
    participant WAL as Local Durable WAL
    participant Plat as Central Platform

    App->>SDK: inspect_input(prompt, ctx)
    SDK->>Core: evaluate(NormalizedEvent, PolicyBundle)
    Core-->>SDK: Decision(ALLOW/BLOCK/REQUIRE_REVIEW)
    SDK->>WAL: append(EvidenceRecord) [sync if critical]
    SDK-->>App: InspectionResult
    WAL--)Plat: async batch sync (at-least-once)
```

---

## 11. Security Proxy Architecture (Planned)

- **Role:** Language-agnostic local HTTP/gRPC sidecar or gateway (`guardaxis-proxy`) for non-Python apps or centralized egress control.
- **Shared Core:** Embeds the exact same deterministic core library as the Python SDK—zero duplicated security logic.
- **Streaming Handling:** Buffers configurable token/chunk windows for deterministic PII/secret redaction and hard-block rules before flushing downstream; surfaces explicit stream termination on mid-stream `BLOCK`.

```mermaid
sequenceDiagram
    participant App as Host App (Any Language)
    participant Proxy as GuardAxis Security Proxy
    participant Core as Shared Deterministic Core
    participant LLM as Upstream LLM / Tool API

    App->>Proxy: POST /v1/chat/completions (or tool call)
    Proxy->>Core: inspect_and_authorize(NormalizedEvent)
    alt DENY / BLOCK
        Core-->>Proxy: Decision(BLOCK, rationale)
        Proxy-->>App: 403 GuardAxis Policy Block
    else ALLOW
        Core-->>Proxy: Decision(ALLOW)
        Proxy->>LLM: Forward request
        LLM-->>Proxy: Response / Stream
        Proxy->>Core: inspect_output(chunk/body)
        Proxy-->>App: Inspected Response
    end
```

---

## 12. Integration and Adapter Architecture

- **Layered Adapters:**
  1. **Framework Adapters:** (e.g., LangChain, LlamaIndex, FastAPI middleware) hook into prompt construction and tool-runner callbacks.
  2. **Provider Adapters:** Normalize OpenAI-compatible, Anthropic-compatible, and Ollama payloads (building on existing `backend/pipeline/provider_adapters.py`).
  3. **Universal HTTP/API Proxy:** Intercepts HTTP/JSON traffic at network boundary.
  4. **Custom Adapter API:** Typed Python/gRPC interface for proprietary agent loops.
- **Limitations & Threat Boundary (Honest Coverage):**
  - **Embedded SDK vs. Compromised Host:** Because the embedded SDK runs inside the host application process, it **cannot** protect against a fully compromised host OS or application process (an attacker with arbitrary code execution or process memory write access on the host can bypass or patch the SDK).
  - **Independently Controlled Proxy:** Protecting against a compromised application process requires deploying the standalone GuardAxis Security Proxy on an **independently controlled network/process boundary** (with egress firewalling so the app cannot bypass the proxy).
  - **Enforceable vs. Advisory Interception:** Framework adapters and proxy hooks are enforceable only on traffic routed through them; direct out-of-band sockets, `subprocess` calls, or unmediated tool invocations outside the adapter/proxy/worker boundary remain unprotected unless blocked by OS/network controls.
  - Streaming tool-call arguments are buffered until complete JSON argument parsing before `inspect_tool_call` authorizes execution.

---

## 13. Event and Operation Normalization Contracts (Proposed Schemas)

All schemas carry an explicit `schema_version` (`"1.0"`). Unknown major versions are rejected fail-closed.

### 13.1 Normalized Security Event (`NormalizedEvent v1.0`)
```json
{
  "schema_version": "1.0",
  "event_id": "evt_01J...",
  "correlation_id": "req_01J...",
  "occurred_at": "2026-12-04T15:00:00Z",
  "tenant_id": "org_123",
  "application_id": "app_456",
  "principal": {"type": "agent", "id": "agent_support", "delegated_by": "usr_789"},
  "operation": "tool_call",
  "target": {"tool_name": "wire_transfer", "arguments_canonical_sha256": "e3b0c44..."},
  "payload_summary": {"redacted_text": "...", "pii_types": ["CARD"]},
  "adapter": {"name": "langchain_v0.3", "mode": "sdk"}
}
```
- **Validation:** Reject missing `tenant_id`, `application_id`, `principal.id`, or `operation`; enforce max payload size (`MAX_MESSAGE_LENGTH`).

---

## 14. Enforcement-Core Design

- **Recommendation:** Implement the deterministic enforcement core in **Rust** (`guardaxis-core` crate) compiled to:
  1. A native Python extension (`PyO3` + `maturin`) for the embedded Python SDK.
  2. A standalone local daemon (`guardaxis-proxy` / `guardaxis-core-svc`) exposing gRPC over Unix domain sockets / Windows named pipes (or loopback mTLS).
- **Rationale:** Memory safety without GC pauses, predictable sub-millisecond regex/rule/signature verification (`ring` or `ed25519-dalek` + `sha2`), and identical semantics across SDK and Proxy.
- **Alternatives & Trade-offs:** Pure Python core (simpler build, but slower, GIL-bound, and cannot serve non-Python proxies without duplication) or Go core (good for proxy, harder/higher-overhead C-ABI embedding into Python).
- **Conformance:** Both bindings execute a shared JSON-driven conformance test suite (`conformance/v1/*.json`) and must return bit-identical decision codes and canonical hashes.

---

## 15. Inspection and Detection Pipeline

- **Synchronous Deterministic Stage:** Input sanitization, PII tokenization, regex/signal extraction, hard policy rules, and authorization check.
- **Asynchronous / Circuit-Broken Enrichment Stage:** Multi-turn behavioral scoring and LLM classification (`LLMClassifier` + `LLMCircuitBreaker`).
- **Invariant:** Async results can create alerts, raise conversation risk for *subsequent* turns, or trigger post-hoc incident review, but **cannot retroactively authorize or undo an already-dispatched action**. High-risk actions must wait synchronously or enter `REQUIRE_REVIEW`.

---

## 16. Policy Model, Compiler, and Distribution

### 16.1 Policy Hierarchy & Deterministic Conflict Resolution
1. **Central Mandatory Baseline** (`mandatory: true` rules; cannot be weakened or overridden by local overlays or human approval).
2. **Tenant / Application Policy** (scoped by `tenant_id`, `application_id`).
3. **Constrained Local Overlay** (may only tighten—never weaken—mandatory rules).

**Reconciled Deterministic Precedence Algorithm** *(reconciles PRD priority-number ordering with TRD action severity):*
1. Evaluate all matching rules and partition into `mandatory` and `non_mandatory` sets.
2. Within `mandatory` rules, select the winning primary action by strict severity order: `DENY` / `BLOCK` > `REQUIRE_REVIEW` > `RESTRICT_TOOL` > `FLAG` > `SANITIZE` > `ALLOW`.
3. Break ties within equal severity by: (a) **lowest `priority` integer**, (b) **highest specificity** (exact `tool_name` / `resource_id` > prefix > wildcard), and (c) **lexicographical `rule_id`**.
4. If no mandatory rule resolves to `DENY` / `BLOCK` / `REQUIRE_REVIEW`, evaluate `non_mandatory` rules using the same `(severity, priority, specificity, rule_id)` tuple. **Any `mandatory` obligation (`RESTRICT_TOOL`, `FLAG`, `SANITIZE`, `LOG_EVIDENCE`) is unconditionally preserved and merged even when a `non_mandatory` rule returns `ALLOW`.**
5. **Compatible Obligations:** Non-conflicting obligations (e.g., `FLAG` + `RESTRICT_TOOL` + `LOG_EVIDENCE`) are combined in `obligations[]` (deduplicated, strictest parameter bounds win on `RESTRICT_TOOL` such as minimum `max_amount`). Incompatible actions (e.g., `ALLOW` vs. `BLOCK`, or `SANITIZE` vs. `BLOCK`) resolve to the stricter action.
6. **Sanitization Safety:** `SANITIZE` is applied **only** when `supports_sanitization == true` and deterministic transformation succeeds; on sanitizer error or ambiguity, fail closed to `REQUIRE_REVIEW` or `BLOCK`.
7. **Explanation Output:** Every decision emits `matched_policies[]` (rule IDs, priority, mandatory flag, and human-readable rationale).
8. *(PRD Clarification Note: PRD Section 4.C should be read as applying lowest-priority-number tie-breaking within equal action severity so `ALLOW` with priority `1` can never override a `BLOCK` rule.)*
9. **Acceptance Criteria (Phase 4):** Deterministic unit tests verify mandatory `RESTRICT_TOOL` + `FLAG` + `SANITIZE` survive non-mandatory `ALLOW`, compatible obligations merge deterministically, and incompatible actions resolve to the stricter verdict.

### 16.2 Signed Policy Bundle (`PolicyBundle v1.0` — Proposed Schema)
```json
{
  "schema_version": "1.0",
  "bundle_id": "bnd_01J...",
  "tenant_id": "org_123",
  "application_id": "app_456",
  "policy_version": 42,
  "issued_at": "2026-12-04T15:00:00Z",
  "expires_at": "2026-12-05T15:00:00Z",
  "canonical_sha256": "abc123...",
  "key_id": "key_ed25519_2026_12",
  "signature_alg": "Ed25519",
  "signature_b64": "...",
  "rules": [],
  "failure_policy_version": 7
}
```
- **Activation Invariants:** Verify `signature_b64` against pinned/trusted public key for `key_id`, verify `tenant_id`/`application_id`, verify `expires_at > now`, verify `policy_version > current_active_version` (rollback requires a newly compiled, newly signed higher `policy_version`), stage to temp file, `fsync`, and atomically swap pointer while preserving `last_known_good`.

```mermaid
flowchart LR
    Compile["Policy Compiler"] --> Validate["Schema & Mandatory-Constraint Check"]
    Validate --> Sign["Sign Canonical SHA-256 (Ed25519)"]
    Sign --> Dist["Push / Pull Distribution"]
    Dist --> Verify["Local Verify (Sig + Scope + Version > Active + Expiry)"]
    Verify -->|Valid| Atomic["Atomic Swap + Keep Last-Known-Good"]
    Verify -->|Invalid| Reject["Reject & Keep Last-Known-Good + Emit Evidence"]
```

---

## 17. Identity and Federation

- **Principal Types:** `organization`, `application`, `human`, `agent`, `service_account`, `execution_worker`.
- **Federation:** OIDC / OAuth 2.0 (JWT + JWKS with pinned `iss`, `aud`, `exp`, `nbf`), SAML 2.0 (XML signature + assertion expiry), and SCIM 2.0 (deprovisioning).
- **Identity Mapping Rule:** External human identities map strictly by `(issuer, subject)` tuple—never by mutable `email` alone.
- **Explicit Delegation:** An `agent` principal never inherits a `human` principal's full permissions implicitly; delegation requires an explicit, scoped, time-bounded delegation token (`delegated_by`, `allowed_scopes`, `max_risk_tier`).

---

## 18. Authentication and Session Security

- **Implemented Baseline (Phase 1.1–1.1.3):** Argon2id password hashing (`pwdlib[argon2]`), constant-time API-key verification (`hmac.compare_digest`), SHA-256-hashed session tokens, fail-closed Redis (`HTTP 503`), password-reset session invalidation (`revoke_user_sessions` + `password_updated_at`), and strict human vs. machine separation.
- **Target Hardening (Phase 1.2+):** Hardware-backed WebAuthn/MFA for `ADMIN` operators, per-application scoped API keys with prefix + hash storage (replacing CSV `API_KEYS` env list), and automated key-expiry rotation.

---

## 19. Authorization Architecture

### 19.1 Hybrid PDP + PEP Orchestration
```mermaid
flowchart LR
    PEP["PEP (SDK / Proxy / Execution Mediator)"] --> Req["AuthzRequest (v1.0)"]
    Req --> Orch["Deterministic PDP Orchestrator"]
    Orch --> RBAC["RBAC Module"]
    Orch --> ABAC["ABAC Module"]
    Orch --> ReBAC["ReBAC Module"]
    RBAC --> Norm["Normalize: ALLOW / DENY / NOT_APPLICABLE / ERROR"]
    ABAC --> Norm
    ReBAC --> Norm
    Norm --> Resolver["Deterministic Conflict Resolver"]
    Resolver -->|"DENY / ERROR -> DENY"| Resp["AuthzResponse (v1.0) + Explanation"]
```

- **Evaluation Rules:**
  1. Any module returning `ERROR` is treated as `DENY` (never implicit allow).
  2. Explicit `DENY` overrides any `ALLOW` or human approval on mandatory prohibitions.
  3. Missing required evidence (`evidence_required: true`) forces `DENY`.
  4. LLM outputs and untrusted agent-supplied attributes cannot grant permissions.
- **Engine Selection:** Keep module interfaces engine-agnostic. Recommended starting point: native Rust RBAC + ABAC evaluators in `guardaxis-core` (zero external daemon overhead) with an optional **OpenFGA / SpiceDB** (Apache-2.0) adapter for ReBAC graph queries when relationship depth justifies it. OPA/Cedar remain evaluated candidates if declarative policy authoring expands.
- **Offline ReBAC Behavior:** When the central ReBAC service is unreachable or the node is offline, `AuthzSnapshot` may carry bounded, signed, application-scoped ReBAC tuples for low/medium-risk checks within `rebac_max_stale_seconds`. **High-risk / destructive ReBAC-gated operations must fail closed (`DENY`) offline** unless a fresh online ReBAC evaluation succeeds. Any ReBAC evaluator `ERROR` or stale snapshot beyond `rebac_max_stale_seconds` resolves to `DENY` (verified by Phase 8 negative tests).

### 19.2 Authorization Request & Response (`AuthzRequest / AuthzResponse v1.0` — Proposed)
```json
// AuthzRequest v1.0
{
  "schema_version": "1.0",
  "request_id": "req_01J...",
  "tenant_id": "org_123",
  "application_id": "app_456",
  "principal": {"type": "agent", "id": "agent_1", "roles": [], "delegated_by": "usr_789"},
  "action": "tool:execute",
  "resource": {"type": "tool", "id": "wire_transfer", "risk_tier": "high"},
  "context": {"policy_version": 42, "authz_snapshot_seq": 901, "offline": false}
}
```
```json
// AuthzResponse v1.0
{
  "schema_version": "1.0",
  "request_id": "req_01J...",
  "decision": "DENY",
  "obligations": ["REQUIRE_HUMAN_APPROVAL"],
  "matched_policies": ["POL-MANDATORY-HIGH-RISK-TOOL"],
  "reason": "High-risk tool requires mediated execution and human approval.",
  "policy_version": 42,
  "authz_snapshot_seq": 901
}
```

---

## 20. Tool Authorization and Execution

```mermaid
stateDiagram-v2
    [*] --> PROPOSED: Model proposes tool call
    PROPOSED --> AUTHORIZED: PDP ALLOW + short-lived single-use token
    PROPOSED --> DENIED: PDP DENY / BLOCK
    PROPOSED --> HELD: REQUIRE_REVIEW (Human approval pending)
    HELD --> AUTHORIZED: Approved + revalidated
    HELD --> DENIED: Rejected / Expired
    AUTHORIZED --> DISPATCHED: Durable evidence written + worker invoked
    DISPATCHED --> SUCCEEDED: Worker confirms success
    DISPATCHED --> FAILED: Worker confirms deterministic failure
    DISPATCHED --> UNKNOWN: Timeout / Transport loss (reconciliation required)
```

### Execution Authorization Token (`ExecutionToken v1.0` — Proposed)
- **Canonicalization & Argument Hash:** Canonicalize `{"tool_name": tool_name, "arguments": arguments}` using **RFC 8785 (JSON Canonicalization Scheme)** and compute lowercase hex `SHA-256` (`arguments_canonical_sha256`).
- **Binding & Signing:** Token binds `token_id` (`jti`, UUIDv7/CSPRNG), `operation_id`, `tenant_id`, `application_id`, `principal_id`, `tool_name`, `arguments_canonical_sha256`, `policy_version`, `issued_at`, and `expires_at` (`<= 30s` TTL, `clock_skew_leeway <= 5s`), signed with Ed25519 (or HMAC-SHA256 for ephemeral same-host worker pairs).
- **Atomic Single-Use `jti` Consumption:**
  - *Multi-worker / Central Mode:* Execution worker atomically consumes `jti` via Valkey/Redis `SET replay:jti:<jti> 1 EX <ttl> NX` (or PostgreSQL `INSERT INTO consumed_execution_tokens(jti, expires_at) ... ON CONFLICT DO NOTHING RETURNING jti`).
  - *Single-Node Offline Mode (Default Local Store):* Embedded/standalone local workers default to a local **SQLite** `consumed_execution_tokens(jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)` store using `BEGIN IMMEDIATE` + `INSERT INTO consumed_execution_tokens ... ON CONFLICT DO NOTHING` (alternatively a co-located local Valkey instance). Local SQLite replay protection assumes a single host filesystem with `synchronous=FULL` / WAL enabled; expired rows are pruned periodically after `expires_at + clock_skew_leeway`. Local SQLite replay protection is **single-node only** and does not protect across separate hosts.
- **Anti-Substitution & Replay Failure:** Worker recomputes `arguments_canonical_sha256` and rejects on any mismatch, expired token, or missing/unavailable replay store (**fail closed** — never execute mediated tools without an active replay store).
- **Acceptance Criteria (Phase 6):** Concurrent multi-worker/thread replay test where 10 parallel workers present the same `ExecutionToken` proves **exactly 1** consumes `jti` and executes, while 9 fail closed.
- **`UNKNOWN` State:** When a remote tool call times out, the state transitions to `UNKNOWN` (never assumed `FAILED`), triggering downstream idempotency-key reconciliation before any retry.

---

## 21. Human Approval Workflows (Planned)

- Triggered when `AuthzResponse` returns `REQUIRE_REVIEW` for high-impact operations.
- Held operations are stored in PostgreSQL with `expires_at` (fail-closed on expiry).
- **Mandatory Revalidation:** Approval records who approved (`approver_id`, role checked via RBAC) and *what* was approved (`arguments_canonical_sha256`). Before dispatch, the PEP **revalidates** that the policy bundle, revocation state, and canonical arguments have not changed; approval cannot override a mandatory `DENY`.

---

## 22. Execution Isolation

- **Risk-Based Isolation:**
  - *Low-risk read-only tools:* Local in-process or local worker adapter.
  - *Sensitive/destructive tools:* Isolated worker process with stripped environment (no model/platform secrets), OS sandboxing (Linux `seccomp`/namespaces/cgroups or Windows Job Objects + restricted tokens), or rootless container / gVisor / Firecracker microVM where host OS supports it.
- **Platform Limitation:** Firecracker/gVisor are Linux-only; Windows hosts fall back to Job Objects / container isolation, which provide weaker kernel-boundary isolation than microVMs.
- **Credential Rule:** Model prompts and LLM contexts **never** receive raw downstream tool credentials; credentials are injected only inside the isolated execution worker after `AUTHORIZED` token verification.

---

## 23. Authorization Synchronization and Revocation

```mermaid
sequenceDiagram
    participant Admin as Admin / IdP
    participant Plat as Platform Sync Hub
    participant Push as Redis Pub/Sub / WebSocket
    participant Node as Local SDK / Proxy

    Admin->>Plat: Revoke user / Update role (seq=902)
    Plat->>Plat: Persist to PostgreSQL + Sign Delta
    Plat--)Push: Push SyncEvent(seq=902)
    Push--)Node: Deliver SyncEvent(seq=902)
    Node->>Node: Check seq == local_seq + 1
    alt Gap Detected (local_seq < 901)
        Node->>Plat: Pull Signed AuthzSnapshot
        Plat-->>Node: Signed Snapshot (seq=902)
    end
    Node->>Node: Persist & Atomic Activate -> Ack
```

- **Hybrid Consistency:** Central PostgreSQL is authoritative; local nodes hold signed `AuthzSnapshot (v1.0)` + incremental `SyncEvent (v1.0)` deltas with monotonic `sequence_number`.
- **At-Least-Once + Idempotency:** Nodes persist state before acknowledging; duplicate `sequence_number` events are no-ops.
- **Bounded Staleness & Partitions:**
  - Connected nodes target rapid push propagation (provisional target `< 5s`).
  - Disconnected nodes enforce separate TTLs for policy (`policy_max_stale_seconds`), revocation (`revocation_max_stale_seconds`), and bounded ReBAC snapshot tuples (`rebac_max_stale_seconds`, carrying `snapshot_seq` and `expires_at`). High-impact and ReBAC-gated high-risk operations fail closed when freshness is exceeded.

---

## 24. Failure Policy Registry

Signed, versioned configuration (`FailurePolicy v1.0` — Proposed) distributed inside `PolicyBundle`, paired with a compiled-in **immutable fail-closed baseline** in `guardaxis-core`:

```json
{
  "schema_version": "1.0",
  "failure_policy_version": 7,
  "rules": {
    "redis_session_store": {"mode": "FAIL_CLOSED", "http_status": 503},
    "policy_signature_invalid": {"mode": "FAIL_CLOSED", "keep_last_known_good": true},
    "llm_classifier": {"mode": "CIRCUIT_BREAK_FALLBACK", "fallback": "deterministic_rules_and_signals"},
    "siem_forwarder": {"mode": "BUFFER_AND_RETRY", "max_buffer": 10000, "drop_policy": "drop_oldest_noncritical"},
    "critical_evidence_wal": {"mode": "FAIL_CLOSED_ON_FULL"}
  }
}
```

- **Bootstrap & Failure Handling:**
  - *Missing / Corrupted / Unparseable / Expired / Unknown-Version / Invalid-Signature Registry:* Never fail open. Revert immediately to the compiled-in **fail-closed baseline** (all security-critical paths `DENY`/HTTP `503`; keep valid `last_known_good` only if its own signature & expiry remain valid) and emit a `failure_policy_fallback` evidence event.
  - *Signing-Key Compromise / Platform Outage:* Reject new bundles signed by `REVOKED`/`COMPROMISED` keys; enforce bounded offline TTL; hold or deny high-risk actions.
  - *Recovery:* New signed registry with `failure_policy_version > active_version` is verified and atomically activated.
- **Non-Overridable Baseline Restrictions:** Application config cannot disable signature verification, weaken `redis_session_store` to fail-open in non-local envs, disable `critical_evidence_wal` fail-closed behavior, or allow LLM output to grant permissions.

---

## 25. Fault Isolation and Process Supervision

- Separate failure domains: (1) compact deterministic core, (2) isolated execution workers, (3) async LLM analysis workers, (4) telemetry/SIEM exporters, (5) evidence WAL/ledger writer.
- Bounded in-memory queues with explicit backpressure, per-dependency bulkheads, and OS/container process supervision (systemd / container restart policies with liveness & readiness probes).

---

## 26. Resilience and Recovery Design

```mermaid
stateDiagram-v2
    [*] --> HEALTHY
    HEALTHY --> DEGRADED: Noncritical dep fails (LLM / SIEM)
    HEALTHY --> FAIL_CLOSED: Critical dep fails (Auth Redis / PG / Full Critical WAL)
    DEGRADED --> RECOVERING: Health probe passes
    FAIL_CLOSED --> RECOVERING: Dependency restored
    RECOVERING --> HEALTHY: Validation gates pass (schema + sig + ping)
    RECOVERING --> FAIL_CLOSED: Validation fails
```

- **Held Operations:** Operations held during `FAIL_CLOSED` or `REQUIRE_REVIEW` are never auto-released upon recovery; they must be revalidated against current policy and revocation state.

---

## 27. Evidence Architecture

Two separate pipelines:
1. **Operational Observability Pipeline:** Metrics, structured app logs, distributed traces (OpenTelemetry / Prometheus). *Never* authoritative security evidence.
2. **Security Evidence Pipeline:** Authoritative, hash-chained `EvidenceRecord`s capturing every authorization decision, policy version, principal/delegation context, execution token, outcome, revocation, and failure-state transition.

---

## 28. Evidence Data Model and Event Lifecycle

### 28.1 Evidence Record (`EvidenceRecord v1.0` — Proposed Schema)
```json
{
  "schema_version": "1.0",
  "record_id": "evd_01J...",
  "sequence_no": 1042,
  "tenant_id": "org_123",
  "application_id": "app_456",
  "durability_state": "LOCALLY_DURABLE",
  "event_type": "tool_authorization",
  "correlation_id": "req_01J...",
  "policy_version": 42,
  "principal_id": "agent_1",
  "decision": "ALLOW",
  "prev_hash": "0000...",
  "record_hash": "9f86d08..."
}
```
- **Durability Progression:** `LOCALLY_DURABLE` (fsynced to local WAL) → `CENTRALLY_DURABLE` (committed to PostgreSQL) → `CHECKPOINTED` (included in a signed checkpoint) → `VERIFIED` (hash chain + signature verified).

---

## 29. Evidence Durability and Write-Ahead Logging (Planned)

- **Critical / High-Impact Operations:** Must achieve `LOCALLY_DURABLE` (WAL append + `fsync`) **before** dispatching the tool or returning `AUTHORIZED`. If the local WAL is full or unwritable, the operation fails closed (`DENY`).
- **Standard-Risk Operations:** Buffered in bounded local WAL and shipped asynchronously in batches to the central platform. Buffer overflow triggers explicit backpressure/rejection—never silent discard of required evidence.

---

## 30. Hash-Chain, Ledger Concurrency, and Checkpoint Design

- **Chain Scope & Partitioning:** Each hash chain is scoped **per `(tenant_id, application_id)`** (justified to isolate lock contention, retention tombstones, and checkpoint verification per application while partitioning `evidence_records` by `(tenant_id, created_at)`).
- **Atomic Sequence Allocation & Fork Prevention:**
  - A dedicated `ledger_heads(tenant_id, application_id, last_sequence_no, head_hash, updated_at)` table holds the authoritative chain tip.
  - Every central append runs inside a single PostgreSQL transaction:
    1. Check idempotency: `INSERT` or lookup `(tenant_id, application_id, idempotency_key)` — duplicate ingestion returns the already-committed `(record_id, sequence_no)` without advancing the chain.
    2. Acquire `SELECT last_sequence_no, head_hash FROM ledger_heads WHERE tenant_id = :t AND application_id = :a FOR UPDATE` (serialized across all API nodes/processes).
    3. Compute `sequence_no = last_sequence_no + 1` and `record_hash = SHA256(head_hash || canonical_json(record))`.
    4. Insert `evidence_records` (unique `(tenant_id, application_id, sequence_no)`) and update `ledger_heads` atomically on `COMMIT`.
- **Sequence-Gap Detection & Crash Recovery:** Checkpointer verifies contiguous `sequence_no` under `FOR SHARE`/`FOR UPDATE` snapshot, treating committed `DeletionTombstone` ranges `[deleted_start_seq..deleted_end_seq]` as authorized gaps; any unexplained gap or partial local WAL write triggers halt/alert (`chain_gap_detected`) and re-sync from `last_sequence_no`.

```mermaid
sequenceDiagram
    participant W1 as API Worker 1
    participant W2 as API Worker 2
    participant PG as PostgreSQL (ledger_heads + evidence_records)

    par Concurrent Append Requests
        W1->>PG: BEGIN + Check idempotency_key
        W2->>PG: BEGIN + Check idempotency_key
    end
    W1->>PG: SELECT ... FROM ledger_heads FOR UPDATE (Lock Acquired)
    W2->>PG: SELECT ... FROM ledger_heads FOR UPDATE (Blocks)
    W1->>PG: INSERT evidence_records(seq=N+1) + UPDATE ledger_heads
    W1->>PG: COMMIT (Lock Released)
    PG-->>W2: Lock Acquired (reads seq=N+1, head_hash=H_n+1)
    W2->>PG: INSERT evidence_records(seq=N+2) + UPDATE ledger_heads
    W2->>PG: COMMIT
```

- **Target Upgrade over Current Baseline:** Current `backend/db/audit.py` hashes only `prev_hash + audit_id + verdict + score` without `ledger_heads` locking or checkpoints. The target design canonicalizes the **entire** `EvidenceRecord` (RFC 8785) and signs periodic `SignedCheckpoint (v1.0)` summaries.
- **Honest Limitation:** Hash chains + signed checkpoints detect modification, reordering, and truncation *relative to a trusted checkpoint*; they do **not** prevent an attacker with root/DBA access from dropping un-checkpointed tail records or prove that unintercepted external side effects were captured.
- **Testable Acceptance Criteria:** 50 concurrent cross-process appends to the same `(tenant_id, application_id)` produce contiguous `sequence_no` `1..50` with zero forks, zero duplicates on retry, and 100% valid hash chain verification.

---

## 31. Signing-Key Custody, Rotation, and Recovery

- **Key Lifecycle States:**
  - `ACTIVE`: Signs new bundles/checkpoints and verifies signatures.
  - `RETIRING`: Does **not** sign new artifacts; remains valid for verifying recent in-flight/historical artifacts during overlap window.
  - `REVOKED`: Rejected immediately for any new signatures; historical verification permitted **only** for artifacts timestamped/checkpointed strictly before `revoked_at`.
  - `COMPROMISED`: Rejected immediately for all new signatures; historical artifacts signed after `compromise_suspected_at` are flagged `UNTRUSTED_AFTER_COMPROMISE` and excluded from trusted verification until re-attested.
- **Provider-Independent Signing Interface (`SigningProvider`):**
  - *Standalone / Local:* OS-protected key storage (Windows CNG / DPAPI or Linux kernel keyring / strict-mode file). **Limitation:** OS keyrings are node-bound and non-portable unless explicitly backed up with offline recovery shares.
  - *Self-Hosted Enterprise:* **OpenBao** (MPL-2.0, free/self-hostable) Transit/KV or optional customer PKCS#11 HSM.
  - *Paid Cloud KMS/HSM:* Never mandatory; optional adapter only.
- **Rotation, Compromise & Recovery:**
  - *Normal Rotation:* Introduce new `ACTIVE` key, transition prior key to `RETIRING`, distribute updated public keyset, then archive to historical `signing_keys`.
  - *Emergency / Trust-Root Rotation:* Dual-sign trust-root rollover manifest with offline recovery root key; push `REVOKED`/`COMPROMISED` key list immediately.
  - *Risk-Tiered Status-List (CRL) Freshness:* Standard/low-risk offline nodes enforce `crl_max_age_seconds` (e.g., `<= 3600s`); after `crl_max_age_seconds` expires without sync, nodes **reject new policy bundles** and **fail closed on high-risk/sensitive operations**. High-risk operations on connected nodes require fresh online key-status validation; `REVOKED`/`COMPROMISED` keys are never trusted for new signatures while historical verification before `revoked_at` remains intact.
  - *OpenBao Backup & Recovery:* Periodic encrypted Raft storage snapshots (`bao operator raft snapshot save`) + offline Shamir/recovery key custody stored outside the database host.

---

## 32. Evidence Retention, Export, and Deletion

- **Physical Deletion vs. Retained Commitments:**
  - *Precondition:* Physical deletion of any sequence range `[S..E]` is **permitted only after a valid `SignedCheckpoint` covers `>= E`** (ensuring an immutable-in-signature anchor exists before rows are removed).
  - *Physically deleted:* Expired `payload_summary`, raw/redacted message bodies, and expired `evidence_records` rows not under legal hold.
  - *Retained cryptographic commitments:* Historical `SignedCheckpoint`s and a `DeletionTombstone` record appended to the active hash chain (`tombstone_id`, `tenant_id`, `application_id`, `deleted_start_seq`, `deleted_end_seq`, `deleted_range_start_prev_hash`, `deleted_range_end_hash`, `checkpoint_id`, `retention_policy_version`, `actor_id`, `deleted_at`).
- **Post-Deletion Verification:** The verifier loads `SignedCheckpoint`s, retained `evidence_records`, and `DeletionTombstone`s; it bridges `deleted_start_seq..deleted_end_seq` using `deleted_range_start_prev_hash` → `deleted_range_end_hash` anchored by `checkpoint_id`, distinguishing authorized retention deletion from unexplained truncation.
- **Acceptance Criteria (Phase 7):** Post-deletion verification tests prove (a) deletion fails closed if no `SignedCheckpoint` covers the range, (b) valid deletion + tombstone passes chain verification, and (c) un-tombstoned row deletion fails verification as `CHAIN_TRUNCATED`.
- **Legal-Hold vs. Privacy-Deletion Policy (Proposed):**
  - When `legal_hold = true`, automated retention deletion is blocked and a `DeletionDeferred` audit event is recorded until the hold is released.
  - **Prerequisite:** Conflicts between statutory/regulatory legal holds and privacy erasure requests (e.g., GDPR Article 17) must be governed by tenant legal counsel review and configured legal-hold overrides—GuardAxis does not make a universal legal determination.
- **Backup & Replica Limitation:** A `DeletionTombstone` **does not prove that all physical copies were erased** from streaming replicas, WAL archives, or backups. Backups age out on their configured retention window (or require per-tenant crypto-shredding if immediate unrecoverability is required).

---

## 33. Observability and Monitoring

- **Health Contract (`HealthStatus v1.0` — Proposed):**
  - `GET /health` (liveness: process up) and `GET /health/ready` (readiness: checks PostgreSQL, Redis when configured, active policy bundle signature/expiry, and WAL capacity).
  - Status enum: `HEALTHY`, `DEGRADED`, `FAIL_CLOSED`.
- **Instrumentation:** OpenTelemetry (traces/metrics, Apache-2.0) + Prometheus `/metrics/prometheus` (`prometheus-client`, already implemented). Never log raw prompts, PII, passwords, session tokens, API keys, or DSN credentials.

---

## 34. Data Storage Architecture

```mermaid
erDiagram
    ORGANIZATION ||--o{ APPLICATION : owns
    ORGANIZATION ||--o{ USER : has
    ORGANIZATION ||--o{ SECURITY_POLICY : defines
    ORGANIZATION ||--o{ EVIDENCE_RECORD : stores
    APPLICATION ||--o{ APPLICATION_CREDENTIAL : authenticates
    APPLICATION ||--o{ SECURITY_EVENT : emits
    USER ||--o{ USER_ROLE : assigned
    ROLE ||--o{ USER_ROLE : grants
    SECURITY_EVENT ||--o| ALERT : triggers
    ALERT }o--o| INCIDENT : grouped_into
    EVIDENCE_RECORD }o--|| SIGNED_CHECKPOINT : anchored_by
```

- **Central Primary Store:** **PostgreSQL 16–18** (`asyncpg` + SQLAlchemy 2.0 + Alembic).
- **Local Edge/Node Store:** Bounded local WAL files + SQLite (for local dev/single-node metadata only; never multi-worker in production).
- **Indexes & Uniqueness:** Composite `(tenant_id, ...)` indexes on all multi-tenant tables; unique `(tenant_id, email)` or `(tenant_id, issuer, subject)`; unique `(tenant_id, sequence_no)` on `evidence_records`.

---

## 35. Tenant Isolation

- **Defense-in-Depth Principle:** PostgreSQL Row-Level Security (RLS) is **defense-in-depth**, never a substitute for trusted server-side identity, RBAC, and explicit `tenant_id` authorization checks in the application layer.
- **PostgreSQL RLS Enforcement Design:**
  1. **Restricted App Role:** Application connects as non-superuser `guardaxis_app` with `NOBYPASSRLS` (verified at startup/CI).
  2. **Separate Owner / Migration Role:** Schema migrations run as `guardaxis_migrator` (table owner); `guardaxis_app` does not own tenant tables. The migrator has only `SET TRUE`, `INHERIT FALSE`, `ADMIN FALSE` membership in the two NOLOGIN function-owner roles required for ownership transfer; it has no application, broker, or control-plane membership.
  3. **Forced RLS:** Every tenant-scoped table (`tenant_id VARCHAR(64) NOT NULL`) enables `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` and `ALTER TABLE ... FORCE ROW LEVEL SECURITY`, with predicate:
     `tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::varchar(64)` (in `USING` and `WITH CHECK`).
  4. **Transaction-Scoped Context & Pool Safety:** Every request and background-worker transaction executes `SELECT set_config('app.current_tenant_id', :tenant_id, true)` (transaction-local `is_local=true`, cleared automatically on `COMMIT`/`ROLLBACK`). If `:tenant_id` is absent, empty, or malformed, `set_config` is not called (or rejects before query), and `NULLIF(..., '')` evaluates to `NULL`, causing `tenant_id = NULL` to **fail closed (0 rows returned / writes rejected)**.
  5. **Raw SQL Protection:** Direct `text()` SQL outside the tenant-scoped DAL wrapper is prohibited in application routers/services.
  6. **Acceptance Criteria (Phase 1.3):** Negative PostgreSQL integration tests verify: (a) unset/empty/malformed `app.current_tenant_id` returns 0 rows and blocks writes, (b) wrong `tenant_id` cannot read/update/delete another tenant's rows, (c) pooled connection reuse after `COMMIT` and `ROLLBACK` does not leak prior tenant context, (d) background workers enforce `set_config` per job, and (e) `guardaxis_app` has `rolbypassrls = false`.
- **Alternative:** Separate database-per-tenant (stronger physical isolation, higher connection-pool and migration overhead; reserved for future dedicated-tier enterprise option).

---

## 36. API Architecture, Operator Workflows, and Transport Security

- **Human Operator Endpoints (`/auth/*`, `/admin/*`, `/analyst/*`, `/alerts/stream`, `/internal/analytics/summary`):** Authenticated via `require_human_operator_identity` + granular `require_permission` / `require_any_role`, plus object-level ownership (`_ensure_assignment_access` formalized across cases, incidents, and evidence exports).
- **Incident Management & Investigation Workflows:**
  - *Incident Grouping:* Correlates alerts by `(tenant_id, application_id, conv_id)` or configurable time/actor window into `incidents` with `severity` (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`) and status (`OPEN`/`TRIAGING`/`RESOLVED`).
  - *Assignment, Notes & Timelines:* `AssignmentQueue` (`least_loaded`, `round_robin`, `manual`) assigns cases to active analysts; append-only `investigation_notes` record analyst rationale; unified event timeline joins `SecurityEvent`, `AnalystAction`, and `EvidenceRecord` ordered by `occurred_at`.
- **SSE Alert Delivery & Reconnect:** `/alerts/stream` emits sequential `id:` event IDs with periodic heartbeats; on reconnect, `Last-Event-ID` replays bounded missed events from Redis/PostgreSQL after re-validating the active human session.
- **Background Worker Queues, DLQ & Idempotent Jobs:** Async tasks (SIEM, exports, async LLM) use PostgreSQL `FOR UPDATE SKIP LOCKED` (or Valkey/Redis Streams) with `idempotency_key`, bounded retries (`exponential_backoff + jitter`), and a `dead_letter_jobs` table after `max_attempts`.
  - *DLQ Security & Replay:* Only `ADMIN` operators may inspect or replay `dead_letter_jobs` (`require_any_role("ADMIN")`), emitting an `admin_dlq_replay` audit event. Stored DLQ payloads minimize PII/secrets and encrypt sensitive payloads at rest (`AES-256-GCM`). Replaying a DLQ job **must** revalidate current `tenant_id`, active user/identity, revocation state, and current policy, and preserve original `idempotency_key` checks (never bypassing authorization).
- **Session Refresh, CORS, CSRF, SSRF & Sealed Exports:**
  - *Sessions:* Sliding refresh bounded by absolute `expires_at` (`min(refresh_ttl, expires_at - now)`).
  - *CORS & CSRF:* Explicit origin allowlist (`ALLOWED_CORS_ORIGINS`, never `*` with credentials); `Authorization: Bearer` header auth is CSRF-resistant, and any future cookie transport must enforce `SameSite=Lax`/`Strict` + CSRF token.
  - *SSRF Protection:* Outbound SIEM/webhook URLs require `https://` in production, resolve DNS and block RFC1918/loopback/link-local/cloud-metadata (`169.254.169.254`) IPs, disable HTTP redirects (or re-validate), and enforce strict timeouts.
  - *Sealed Exports (`AES-256-GCM`):* `ComplianceExporter` resolves `EXPORT_ENCRYPTION_SECRET` lazily from validated settings and embeds `key_id` in envelope `aad` to support dual-key decryption during rotation.
- **Machine / SDK Endpoints (`/analyze`, `/v1/events/ingest`, `/v1/sync/*`, `/metrics*`):** Authenticated via scoped machine API key / mTLS, restricted to machine permissions.
- **Rate Limiting:** Move from in-memory-only `InMemoryRateLimiter` (`backend/security/rate_limiter.py`) to Redis/Valkey-backed sliding-window rate limiting across workers.

---

## 37. Secrets and Credential Management

- Environment-injected secrets or OpenBao/OS keyring; zero hardcoded keys.
- `ENCRYPTION_SECRET` and `EXPORT_ENCRYPTION_SECRET` must be persistent in non-local environments (key rotation requires dual-key decryption window for historical sealed artifacts).
- `compliance_exporter` should resolve secrets lazily or via validated startup config rather than import-time empty-string capture.

---

## 38. Security Threat Model (STRIDE)

| Threat Scenario | STRIDE | Target / Boundary | Mitigation | Residual Risk |
|---|---|---|---|---|
| Prompt injection / social engineering | Tampering / Elevation | TB1 → TB2 | Deterministic `PolicyEngine` + `SignalExtractor` independent of LLM | Novel obfuscated prompts not covered by rules |
| LLM output grants permissions / tool args | Elevation of Privilege | TB1 → TB2 | LLM output untrusted; PDP evaluates canonical args & policies | Over-permissive tool schemas |
| Replay or argument substitution on tool call | Spoofing / Tampering | TB2 → Worker | Single-use `ExecutionToken` bound to `arguments_canonical_sha256` + jti cache | Clock skew if TTL too wide |
| Compromised app/agent identity | Spoofing / Elevation | TB2 → TB3 | Machine principals restricted; explicit scoped delegation; `(issuer, subject)` mapping | Stolen host API key before revocation |
| Policy rollback attack | Tampering | TB3 → TB2 | Reject `policy_version <= active_version` + Ed25519 signature check | Compromised signing key |
| Stale authorization during partition | Elevation | TB3 ↔ TB2 | Bounded `revocation_max_stale_seconds`; high-risk ops fail closed | Low-risk ops within stale window |
| Tenant data leakage | Information Disclosure | TB3 (PG) | Server-derived `tenant_id` + DAL enforcement + PostgreSQL RLS | Bug in raw SQL bypassing RLS |
| Compromised worker / SSRF | Elevation / Disclosure | Worker → TB4 | Stripped worker env, OS sandbox, outbound allowlist/SSRF block | Kernel exploit on shared host |
| DBA tampering / evidence truncation | Repudiation / Tampering | TB3 (PG) | Hash-chained records + externalized signed checkpoints | Un-checkpointed tail loss by DBA |
| Signing-key compromise | Spoofing / Tampering | Key Custody | Key rotation, emergency revocation, historical pubkey retention, manual approval | Signatures forged prior to revocation |
| Resource exhaustion / DoS | Denial of Service | TB1 → TB2/TB3 | Bounded queues, rate limiting, max payload length, circuit breakers | Distributed volumetric flood |
| Supply-chain compromise | Tampering | Build / Deps | Pinned lockfiles, `pip-audit`/`npm audit`, SBOM, signed releases | Zero-day in upstream dependency |

---

## 39. Privacy and Data Protection

- PII tokenization (`Preprocessor`) prior to external LLM prompts.
- Configurable payload redaction in `EvidenceRecord` and retention-driven redaction (`DELETE /admin/conversations/{conv_id}` preserves audit hashes while redacting message bodies).

---

## 40. Performance, Benchmarking, and Durability Requirements (Provisional Targets)

*All metrics below are **provisional engineering targets**, not measured benchmarks:*

- **Benchmark Assumptions & Methodology:**
  - *Reference Environment:* 4-vCPU x86_64 Linux container, 8 GB RAM, local NVMe SSD (`ext4` with `data=ordered` barriers enabled), Python 3.11 + Rust `--release` build.
  - *Workload & Concurrency:* 100 concurrent clients, 1 KB average message payload, 200-rule compiled `PolicyBundle`.
  - *Cold vs. Warm:* Report cold-start (first bundle load/compile) separately from steady-state warm percentiles (`p50`, `p95`, `p99` over `>= 10,000` requests after 60s warmup).
- **WAL Durability & Crash-Consistency Assumptions:**
  - Critical WAL durability assumes `fsync` / `FlushFileBuffers` flushes to **dedicated local NVMe storage** with write-cache barriers intact (`ext4` `data=ordered`). **Virtualized/cloud block storage** (EBS/network volumes) and **Windows NTFS** often exhibit `15–50 ms` p95/p99 `fsync` latency under concurrent load; deployments must benchmark their target storage and **must never weaken `fsync` durability** merely to hit the `< 10 ms` local-NVMe target.
  - Mandatory crash-consistency test: `SIGKILL` mid-WAL-write + restart must either recover intact records or cleanly truncate the uncommitted partial tail frame without corrupting prior records.

| Metric | Provisional Target | Notes |
|---|---|---|
| Embedded SDK deterministic overhead | `< 10 ms` p95 | Rust native core (`inspect_input` + local PDP) |
| Local Security Proxy overhead | `< 15 ms` p95 | Excluding upstream LLM latency |
| PDP authorization evaluation | `< 5 ms` p95 | In-memory compiled policy/snapshot |
| IPC / gRPC local call overhead | `< 2 ms` p95 | Unix domain socket / Windows named pipe |
| Streaming chunk inspection overhead | `< 5 ms` / chunk | Configurable buffer window |
| Critical WAL `fsync` write latency | `< 10 ms` p95 *(local NVMe)* | Dedicated local NVMe with barriers; virtualized/cloud storage measured separately |
| Platform ingest throughput | `>= 1,000 events/sec/node` | Batched async ingestion |
| Revocation propagation (connected) | `< 5 s` p95 | Redis/Valkey Pub/Sub or WebSocket push |
| Recovery time (Redis/LLM restored) | `< 30 s` | Health gate + circuit half-open probe |

---

## 41. Deployment and Installation

- **Self-Hosted Docker / Compose:** Platform API + PostgreSQL + Redis + optional Ollama + optional OpenBao + React static bundle behind TLS reverse proxy.
- **Standalone / Dev:** Single-process FastAPI + SQLite (`ENVIRONMENT=development`, enforce `workers == 1` startup guard when SQLite is configured).

---

## 42. Configuration and Environment Management

- Preserve `config/settings.py` (`pydantic-settings`) fail-closed validation; add explicit startup validation rejecting multi-worker SQLite and schema-validating `PUT /admin/rules` YAML via `PolicyEngine` schema before writing to disk.

---

## 43. Upgrade, Migration, and Rollback Strategy

- Forward-only Alembic migrations (`0001_baseline_schema` → `0002_phase1_1_auth_hardening` → future `0003+`).
- Zero-downtime expand/contract pattern for schema changes; tested upgrade/downgrade cycles on disposable PostgreSQL and SQLite before release.
- Policy rollback uses a newly compiled, newly signed higher `policy_version` (never downgrading version numbers).

---

## 44. Backup and Disaster Recovery

- Automated `pg_dump` / WAL archiving (`pgBackRest` or `wal-g`, FOSS) for PostgreSQL; encrypted backups of `signing_keys` public metadata and OpenBao raft/storage snapshots.
- **Provisional Targets:** RPO `< 5 minutes` (with WAL archiving), RTO `< 30 minutes`.

---

## 45. Testing and Verification Strategy

- Unit, integration, cross-language conformance (`conformance/v1/*.json` shared between SDK and Proxy), PostgreSQL cross-process concurrency tests, failure-injection tests, and frontend build/E2E gates.

---

## 46. Security Validation and Adversarial Testing

- Mandatory negative tests for every critical requirement: auth bypass, privilege escalation, replay/argument substitution, policy rollback rejection, stale revocation rejection, SQLi/SSRF, tenant boundary crossing, and evidence chain tamper/truncation detection.

---

## 47. Software Supply-Chain Security

- Commit root `.gitignore`, pin all Python (`requirements.txt` / `uv.lock`) and Node (`package-lock.json`) dependencies, run `pip-audit` and `npm audit` in CI, generate CycloneDX SBOMs, and verify Rust `cargo audit`.

---

## 48. Technology Selection and Rationale

| Component / Tech | Purpose | Alternatives | License (Verified Type) | Self-Hostable / OS | Mandatory? | Cost |
|---|---|---|---|---|---|---|
| **Rust (`guardaxis-core`)** | Deterministic core, PyO3 SDK, local proxy | Go, pure Python | Apache-2.0 / MIT (OSI) | Yes / Linux, Windows, macOS | Recommended (Phase 3+) | Free |
| **Rust Crypto (`ed25519-dalek`, `sha2`)** | Ed25519 signing & SHA-256 hashing | `ring` (ISC-style/OpenSSL-derived) | MIT OR Apache-2.0 (OSI) | Yes / Cross-platform | Recommended (Phase 3+) | Free |
| **Python 3.11 + FastAPI** | Platform API, AI adapters, Python SDK | Go, Node.js | MIT (OSI) | Yes / Cross-platform | Mandatory (Platform) | Free |
| **Python Security (`pwdlib[argon2]`, `cryptography`)** | Argon2id & AES-256-GCM | `argon2-cffi` (MIT) | `pwdlib`: MIT; `cryptography`: Apache-2.0 OR BSD-3-Clause (OSI) | Yes / Cross-platform | Mandatory (Platform) | Free |
| **TypeScript + React** | Operator console | Vue, Svelte | MIT (OSI) | Yes / Browser | Mandatory (Console) | Free |
| **PostgreSQL 16–18** | Primary relational & evidence ledger | MySQL, CockroachDB | PostgreSQL License (OSI) | Yes / Cross-platform | Mandatory (Prod) | Free |
| **SQLite** | Local dev & single-process edge metadata | DuckDB, embedded KV | Public Domain | Yes / Cross-platform | Optional (Dev/Edge) | Free |
| **Valkey** *(Recommended)* | Sessions, rate limits, replay cache, push | Redis <=7.2 (BSD-3), Redis 7.4+ (Source-Available) | **BSD-3-Clause (OSI)** | Yes / Linux, Windows (Docker) | Mandatory (Multi-worker) | Free |
| **Redis** *(Legacy/Optional)* | Alternative to Valkey | Valkey | **<=7.2: BSD-3 (OSI); >=7.4: RSALv2 / SSPLv1 (Source-Available)** | Yes / Linux, Windows (Docker) | Optional (Prefer Valkey) | Free self-hosted |
| **OpenFGA / SpiceDB** *(ReBAC Option)* | Graph relationship authorization | Custom SQL ReBAC | Both **Apache-2.0 (OSI)** | Yes / Cross-platform | Optional (Phase 8+) | Free |
| **OpenBao** | Self-hosted signing-key custody | OS keyring, HashiCorp Vault (BSL) | **MPL-2.0 (OSI)** | Yes / Linux, Windows | Optional | Free |
| **OpenTelemetry + Prometheus** | Traces & metrics | Jaeger, StatsD | Apache-2.0 (OSI) | Yes / Cross-platform | Recommended | Free |

---

## 49. Licensing and Cost Constraints

- GuardAxis original source, docs, and architecture are proprietary (`Copyright (c) 2026 Ashmeet Singh. All rights reserved.`; see [LICENSE](../LICENSE)).
- **OSI Open-Source vs. Source-Available Governance:** Default infrastructure selections (**Valkey**, **PostgreSQL**, **OpenBao**, **OpenFGA**, **SpiceDB**, **FastAPI**, **React**) use OSI-approved permissive or weak-copyleft licenses (`MIT`, `Apache-2.0`, `BSD-3-Clause`, `PostgreSQL`, `MPL-2.0`). Source-available dependencies (e.g., **Redis 7.4+ under RSALv2/SSPLv1**) are **never mandatory**—Valkey (`BSD-3-Clause`) is the recommended default so self-hosters and commercial distributions face no SSPL/BSL restrictions. No paid cloud service is required.

---

## 50. Failure Matrix (Critical Subsystems)

| Subsystem | Trigger | Detection | Security Impact | Availability Impact | Required Behavior | Recovery | Evidence |
|---|---|---|---|---|---|---|---|
| **Redis Sessions** | Unreachable / timeout | Exception in `RedisManager` | High (revocation blind) | Auth/sessions pause | Fail closed (`HTTP 503`) | Health check → restore | `redis_session_*_failed` |
| **PostgreSQL** | Connection loss | Pool / query error | High | Writes/auth pause | Fail closed (`503`), rollback | Reconnect + `pg_isready` | Health transition |
| **Policy Bundle** | Bad sig / expired / rollback | Ed25519 / version check | Critical | None (LKG kept) | Reject bundle, keep LKG | Push valid higher-ver bundle | `policy_rejected` |
| **LLM Classifier** | Timeout / 5xx | `LLMCircuitBreaker` | Low (advisory only) | None | Circuit `OPEN` → rules/signals | Half-open probe | `llm_circuit_open` |
| **Critical WAL** | Disk full / I/O error | `fsync` / write error | Critical (evidence loss) | Critical tool calls blocked | Fail closed (`DENY`) | Free disk / rotate WAL | Local error + health `FAIL_CLOSED` |
| **SIEM Forwarder** | HEC/Syslog down | HTTP/socket timeout | Low | None | Bounded buffer + retry | Drain on reconnect | `siem_buffer_overflow` |

---

## 51. Implementation Roadmap (Dependency-Aware)

1. **Phase 1.2 — Complete RBAC, Rules Validation & Startup Guards:** Per-endpoint permissions, `PUT /admin/rules` schema validation, SQLite multi-worker guard, `.gitignore`, lazy `compliance_exporter` secret lookup. *(Deps: Phase 1.1.3)*
2. **Phase 1.3 — Multi-Tenant & Application Identity Model:** `Organization`, `Application`, scoped `ApplicationCredential`, `tenant_id` DAL + PostgreSQL RLS. *(Deps: 1.2)*
3. **Phase 2 — Failure Policy Registry & Resilience Primitives:** Signed Failure Policy Registry, Redis-backed distributed rate limiter, health readiness gates. *(Deps: 1.3)*
4. **Phase 3 — Deterministic Enforcement Core (Rust) & Conformance Suite:** `guardaxis-core` crate, PyO3 bindings, canonical JSON, Ed25519 verification, shared conformance tests. *(Deps: 2)*
5. **Phase 4 — Policy Compiler, Signing & Distribution:** Compiler, mandatory baseline + overlay precedence, atomic activation, `OpenBao`/OS key custody. *(Deps: 3)*
6. **Phase 5 — Python Middleware SDK & Security Proxy:** Embedded SDK, standalone proxy, framework/provider adapters, normalized event v1. *(Deps: 3, 4)*
7. **Phase 6 — Tool Execution Mediation, Isolation & Human Approval:** Short-lived `ExecutionToken`, `UNKNOWN` reconciliation, isolated workers, approval revalidation. *(Deps: 4, 5)*
8. **Phase 7 — Evidence Ledger, WAL & Signed Checkpoints:** Local WAL, full canonical hash chain, periodic signed checkpoints, retention tombstones. *(Deps: 3, 4)*
9. **Phase 8 — Federation, Sync & Platform Governance UI:** OIDC/SAML/SCIM, push/pull `AuthzSnapshot` sync, expanded React workspace. *(Deps: 1.3, 4, 7)*
10. **Phase 9 — Production Readiness & Adversarial Validation:** Load/chaos testing, supply-chain gates, external security assessment. *(Deps: All)*

---

## 52. Acceptance Criteria and Definition of Done

A phase exits only when: (1) all contracts/migrations are versioned and tested, (2) positive, negative security, and failure-mode tests pass, (3) SDK & Proxy pass identical conformance tests (Phases 3+), (4) zero secrets/DSNs appear in logs/errors, and (5) independent security review approves.

**Mandatory Phase-Specific Security Exit Gates (Planned Tests — Not Yet Executed):**
- **Phase 1.2:** Per-endpoint RBAC negative tests (`ANALYST`/`AUDITOR`/machine rejected on privileged endpoints), `PUT /admin/rules` invalid YAML rejection test, SQLite multi-worker startup guard test, lazy `compliance_exporter` secret test.
- **Phase 1.3:** PostgreSQL RLS negative tests (`set_config` unset/empty/malformed → 0 rows, wrong `tenant_id` blocked, pooled connection reuse after `COMMIT`/`ROLLBACK` isolated, worker `set_config`, `guardaxis_app` `rolbypassrls = false`).
- **Phase 2:** Failure Policy Registry corrupt/expired/invalid-signature fallback tests + DLQ `ADMIN`-only replay, payload encryption, and pre-replay policy/revocation revalidation tests.
- **Phase 3–4:** Shared `conformance/v1/*.json` bit-identical SDK/Proxy tests, mandatory `RESTRICT_TOOL`/`FLAG`/`SANITIZE` preservation against non-mandatory `ALLOW`, and `REVOKED`/`COMPROMISED` signing-key rejection tests.
- **Phase 6:** Concurrent 10-worker `ExecutionToken` replay test (exactly 1 succeeds) + offline local SQLite `jti` store fail-closed test when unavailable.
- **Phase 7:** 50-way concurrent cross-process ledger append test (0 forks), `SIGKILL` mid-WAL crash-consistency test, and post-deletion `SignedCheckpoint` + `DeletionTombstone` verification tests.
- **Phase 8:** Stale ReBAC snapshot (`> rebac_max_stale_seconds`), high-risk offline ReBAC fail-closed (`DENY`), and ReBAC evaluator `ERROR` → `DENY` negative tests.

---

## 53. Risks, Assumptions, and Open Decisions

- **Open Blockers Requiring Decision Before Phase 3/4:**
  1. Confirm **Rust + PyO3** (`guardaxis-core`) build/CI toolchain support on target Windows + Linux environments.
  2. Confirm **OpenFGA / SpiceDB** vs. custom lightweight ReBAC store for Phase 8 graph authorization.
  3. Define exact legal-hold vs. GDPR/privacy deletion conflict resolution policy.
- **Assumptions:** Production deployments run on Linux containers with PostgreSQL and Redis/Valkey; Windows is supported for development and single-node deployments with documented sandbox limitations.

---

## 54. Architecture Decision Records (ADR) Index

See [docs/adr/README.md](adr/README.md) for the active ADR index:
- [ADR-0001: Hybrid Embedded SDK + Proxy Sharing One Rust Enforcement Core](adr/0001-hybrid-enforcement-core.md) (**Proposed**)
- [ADR-0002: Signed Versioned Policy Bundles with Ed25519](adr/0002-signed-policy-bundles.md) (**Proposed**)
- [ADR-0003: Hybrid RBAC/ABAC/ReBAC PDP with Fail-Closed Normalization](adr/0003-hybrid-authz-pdp.md) (**Proposed**)
- [ADR-0004: Risk-Based Evidence Durability, Hash Chaining & Key Custody](adr/0004-evidence-ledger-and-key-custody.md) (**Proposed**)

---

## 55. Glossary and References

- **OWASP API Security Top 10 (2023)** & **OWASP Top 10 for LLM Applications**.
- **RFC 8785** (JSON Canonicalization Scheme — candidate for canonical hashing).
- [docs/PRD.md](PRD.md), [README.md](../README.md), [LICENSE](../LICENSE).

## 56. Q2.1.3.8 release verification boundary

Migration head: `0017_phase2_failure_policy_store`. Migration `0016_q2_binding_provisioning` adds non-secret provisioning evidence and marks pre-existing active bindings as `legacy_unverified`; migration `0017_phase2_failure_policy_store` adds durable signed Failure Policy artifacts and active/LKG pointers. Runtime resolution requires verified OpenBao evidence.

The release audit separates implemented, tested locally, tested in CI, and requires live OpenBao. A skipped live test is not a pass. PostgreSQL 16 RLS, ownership, authorization-broker, retention, export-manifest, binding-lock, and rewrap checks require the disposable PostgreSQL CI job or an equivalent isolated environment. OpenBao provisioning, runtime AppRole, rotation, outage recovery, and historical decrypt require the TLS OpenBao 2.7.3 harness.

No production-readiness or compliance-certification claim is made until those live gates and an independent security review are complete.
