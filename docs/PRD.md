# GuardAxis — Product Vision & Product Requirements Document

**Version:** 1.0  
**Status:** Product baseline with implementation inventory (2026-12-25)
**Author:** Ashmeet Singh  
**Copyright:** Copyright (c) 2026 Ashmeet Singh. All rights reserved.

---

## 1. Product Identity

**GuardAxis** is a security and resilience platform for AI-powered applications. It combines developer-integrated runtime security middleware with a centralized security operations and governance platform.

GuardAxis consists of two complementary products:

### A. GuardAxis Middleware (Initial SDK Priority: Python)
- Developer-integrated security SDK embedded directly in AI application pipelines.
- Local request and input inspection (prompt injection, social engineering, PII/sensitive data).
- AI output inspection and safe output guardrails.
- Tool and function-call inspection prior to execution.
- Local deterministic policy enforcement (`ALLOW`, `BLOCK`, `FLAG`, `REQUIRE_REVIEW`, `RESTRICT_TOOL`, `SANITIZE`).
- Threat detection and structured security event generation.
- Safe, predictable local operation when the central GuardAxis Platform is unreachable.

### B. GuardAxis Platform
- Centralized security management and governance plane.
- Protected application registration and machine credential management.
- Human operator authentication and role-/permission-based authorization.
- Versioned security policy and rule management.
- Real-time threat monitoring, alerting, and incident investigation.
- Tamper-evident evidence management and compliance exports.
- Tamper-evident, hash-chained audit logs.
- External integrations (SIEM, webhooks, notification providers, LLM providers).
- System health, dependency status, and operational observability.

### Long-Term Target
Broad coverage across AI-powered systems, including customer-facing chatbots, Retrieval-Augmented Generation (RAG) pipelines, autonomous/semi-autonomous AI agents, and general LLM-backed applications.

---

## 2. Product Principles

1. **Secure by default:** Fail-closed defaults for authentication, secrets, CORS, and authorization; no unauthenticated admin bootstrap or hardcoded production credentials.
2. **Resilient by design:** Dependency failures (LLM providers, Redis, SIEM, external webhooks) must never crash host applications or silently disable security controls.
3. **Verifiable by evidence:** Every security decision, policy change, and analyst action produces tamper-evident, hash-chained audit records.
4. **Least privilege:** Strict separation between human operator principals and machine/SDK API-key principals; explicit permission checks on every route.
5. **Fail closed for security-critical operations:** Authentication, session validation, authorization, and missing production encryption secrets fail closed (rejecting requests rather than downgrading security).
6. **Graceful degradation for noncritical dependencies:** Noncritical telemetry, SIEM forwarding, or optional LLM enrichment degrade deterministically (e.g., circuit-broken fallback to deterministic rules and signals).
7. **Local enforcement independent of centralized availability:** GuardAxis Middleware must enforce local deterministic policies without requiring round-trip cloud connectivity on every request.
8. **Detection and enforcement must be separate:** Detection signals and scores inform policy evaluation, while policy rules determine enforcement actions.
9. **No silent fallback to insecure behavior:** Disabled Redis or missing configuration must never silently revert to permissive defaults or unauthenticated access.
10. **No fabricated security metrics or claims:** Dashboards, exports, and documentation must report only observed measurements and verified capabilities.

---

## 3. Target Users

| Persona | Core Needs | Primary Workflows |
|---|---|---|
| **AI Application Developers** | Drop-in Python SDK, low latency, predictable local fallbacks, clear enforcement verdicts | Integrate Middleware SDK, inspect inputs/outputs/tool calls, configure local fallback policies, test failure modes |
| **Security Analysts** | Prioritized alert queue, full conversation & signal context, clear rationale, fast triage | Review live SSE alerts, inspect multi-turn risk progression, submit `ALLOW` / `ESCALATE` / `BLOCK` decisions, document false positives |
| **Security Administrators** | Controlled user provisioning, role management, policy & threshold governance, key rotation | Provision operators, manage roles (`ADMIN`, `ANALYST`, `AUDITOR`), update detection rules, configure SIEM/encryption |
| **Security Auditors** | Tamper-evident audit trails, sealed evidence artifacts, read-only oversight | Query audit logs, export PDF audit reports, export sealed conversation evidence packages |
| **Platform Operators** | Dependency health visibility, latency/error telemetry, safe deployment & migration | Monitor `/health` and `/metrics*`, manage PostgreSQL/Redis/LLM circuit breakers, run Alembic migrations |

---

## 4. Functional Requirements

### A. Identity and Access Security
- **Human authentication:** Email + password login with Argon2id hashing and constant-time verification; no login-time account creation or self-assigned roles.
- **Machine identity separation:** API keys authenticate machine principals (`principal_type="machine"`) with explicit, restricted machine permissions—never inheriting human `ADMIN`, `ANALYST`, or `AUDITOR` roles.
- **Session lifecycle:** Cryptographically random session tokens stored as SHA-256 hashes, with enforced expiration, sliding refresh bounded by absolute TTL, explicit logout revocation, and automatic invalidation on password reset or account deactivation.
- **API-key security:** Constant-time comparison (`hmac.compare_digest`), key rotation support, and zero secret logging.
- **RBAC & permission-based authorization:** Canonical human roles (`ADMIN`, `ANALYST`, `AUDITOR`) mapped to explicit permissions, plus object-level ownership checks (e.g., analyst assignment access).
- **Tenant isolation:** Server-side `Organization` and `Application` scoping is enforced at query and authorization boundaries; application lifecycle APIs are now available for the tenant-scoped workflow.
- **Credential rotation, revocation & admin audit trails:** Protected last-active-administrator invariants and audit events for user creation, role changes, password resets, and deactivations.

### B. AI Threat Detection
- **Deterministic detection:** Regex, keyword, and structural rules (`PolicyEngine`) evaluated deterministically before or alongside probabilistic models.
- **Prompt injection & suspicious input patterns:** Detection of instruction overrides, roleplay disguises, obfuscation, and policy probing.
- **Sensitive information exposure detection:** PII/credential tokenization and combination detection (`CARD`, `PHONE`, `EMAIL`, `ACCOUNT`, `AADHAAR`).
- **Tool misuse detection:** Pre-execution inspection of AI agent tool/function names, arguments, and privilege boundaries exists in the Python SDK and the first Rust core slice; broader policy coverage remains in progress.
- **Behavioral anomaly & multi-turn detection:** Cross-turn sequential extraction and risk progression scoring (`ConversationAnalyzer`).
- **ML-based & LLM-assisted analysis:** Optional LLM classification with circuit breaking and deterministic fallback. **LLM-assisted detection is advisory only and is never an authorization authority.**
- **Risk scoring, explanations & evaluation:** Composite scoring with human-readable signal/rule explanations and false-positive/false-negative tracking via analyst feedback.

### C. Policy Enforcement
- Supported enforcement actions: `ALLOW`, `BLOCK`, `FLAG`, `REQUIRE_REVIEW`, `RESTRICT_TOOL`, and `SANITIZE` (only when explicitly supported and safe).
- **Policy lifecycle:** Schema-validated policy definitions, version identifiers, deterministic conflict resolution (highest-severity / lowest-priority-number wins), per-application policy binding, full audit history, and safe rollback.

### D. Resilience and Failure Management
Every critical dependency must have an explicit, documented behavior in a **Failure Policy Registry**:

| Dependency | Failure Mode | Expected Behavior |
|---|---|---|
| **PostgreSQL** | Unreachable / query error | Fail closed on auth/writes; surface controlled 503/error health state; roll back partial transactions |
| **Redis** | Configured but unreachable | Fail closed on human session creation/validation/revocation (HTTP 503); never silently fall back to memory in production |
| **LLM Providers** | Timeout / 5xx / unreachable | Circuit breaker opens (`CLOSED` → `OPEN` → `HALF_OPEN`); deterministic fallback to rules + signals |
| **Background Workers & Queues** | Worker crash / backlog | Idempotent job keys, bounded retries with exponential backoff, dead-letter queue for poison events |
| **SIEM / Webhooks / Integrations** | Endpoint down / timeout | Bounded timeouts, buffered retry queue, no blocking of inline AI request path |
| **Configuration & Secrets** | Missing or malformed | Fail fast at startup in non-local environments; never use static fallback encryption keys |

### E. Event and Evidence Pipeline
- Standardized `SecurityEvent` schema with unique event IDs and request correlation IDs.
- Durable storage, tamper-evident hash chaining (`prev_hash` / `content_hash`), PII redaction, retention workflows that preserve audit hashes, authorized export (`ADMIN`/`AUDITOR`), and full auditability.

### F. Incident Management
- Real-time alerts (SSE), incident grouping by conversation/application, severity classification, analyst assignment (`least_loaded`, `round_robin`, `manual`), investigation notes, sealed evidence attachment, event timeline, resolution tracking, and response recommendations.

### G. Observability
- Health and telemetry for API, PostgreSQL, Redis, queues, LLM providers, and external integrations.
- Metrics for detection latency, event processing latency, error rates, circuit breaker state, and authentication/authorization failures (JSON and Prometheus formats).

### H. External Integrations
- SIEM forwarding (Splunk HEC, Syslog), outbound webhooks, generic REST APIs, notification providers, and pluggable LLM provider adapters (e.g., Ollama).

---

## 5. Security Requirements

- **Authentication & authorization:** Argon2id passwords, fail-closed sessions, separated machine/human principals, RBAC + object-level checks.
- **Secrets & cryptography:** Environment-injected secrets, AES-256-GCM authenticated encryption for sealed payloads (`SecurityEnvelope`), SHA-256 hash chaining for audit integrity.
- **Input & transport safety:** Strict Pydantic validation, SQL injection prevention via parameterized SQLAlchemy ORM queries, SSRF protection for outbound webhooks/integrations, bounded rate limiting, explicit CORS allowlists, CSRF protections where cookie auth is used, secure file/YAML validation, and sanitized error responses (never exposing stack traces, credentials, or DSNs).
- **Supply chain & testing:** Pinned dependencies, regular dependency auditing, and mandatory negative security regression tests.
- **Standards alignment:** Informed by **OWASP API Security Top 10** and **OWASP Top 10 for LLM Applications**. GuardAxis does not claim formal compliance certification (e.g., SOC 2, ISO 27001, PCI-DSS) without independent assessment.

---

## 6. Non-Functional Requirements

*(All quantitative figures below are **proposed engineering targets**, not measured production benchmarks.)*

- **Performance:** Proposed target of `< 25 ms` p95 overhead for local deterministic middleware inspection (excluding external LLM calls).
- **Reliability:** Zero unhandled exceptions on dependency outages; graceful degradation on noncritical telemetry.
- **Scalability:** Stateless API tier backed by PostgreSQL (with `pg_advisory_xact_lock` serialization for critical mutations) and Redis.
- **Maintainability:** Modular routers, services, and pipeline layers with typed interfaces and Alembic schema migrations.
- **Privacy:** PII tokenization before LLM prompts and configurable retention redaction.
- **Deployment flexibility:** Local development, self-hosted Docker/containerized deployments, and future managed cloud hosting.

---

## 7. Product Experience

### Public Website (Planned)
- Product overview, Middleware + Platform architecture, capabilities, Python SDK documentation, integrations catalog, and getting-started guide.

### Protected Analyst Workspace
- **Sections:** Overview, Applications, Alerts, Incidents, Detection, Policies, Evidence, Integrations, System Health, Audit Logs, and Administration.
- **Design principles:** Professional dark-first cybersecurity UI, restrained visual language, real functional controls backed by live APIs, honest empty/loading/error states, and zero fabricated telemetry or decorative placeholders.

---

## 8. Data Model (Conceptual)

Core conceptual entities (with server-side tenant isolation across `Organization` and `Application`):

- `Organization`, `User`, `Role`, `Permission`
- `Application`, `ApplicationCredential`
- `SecurityPolicy`, `DetectionRule`, `DetectionResult`
- `SecurityEvent`, `Alert`, `Incident`, `Evidence`
- `Integration`, `AuditRecord`, `BackgroundJob`

*(Note: Currently implemented ORM models in `backend/db/models.py` cover single-tenant `AnalystUser`, `UserRole`, `AnalystSession`, `Conversation`, `Message`, `AuditLog`, `AnalystAction`, `ConversationAssignment`, and `AuditEvent`.)*

---

## 9. Middleware and Platform APIs (Conceptual SDK Workflow)

> **Note:** The Python SDK interface below is implemented in `guardaxis/` with a Python-authoritative evaluator. The optional PyO3 path remains available for low-level Rust conformance and signed policy verification, but native availability cannot change public input, output, or tool enforcement decisions. Full native semantic parity remains a separate future implementation effort.

```python
# Conceptual illustrative workflow (not yet implemented)
from guardaxis_sdk import GuardAxisClient

guard = GuardAxisClient(
    policy_path="guardaxis.yaml",
    platform_url="https://guardaxis.internal",
    api_key=os.environ["GUARDAXIS_API_KEY"],
    fallback_mode="deterministic",  # local enforcement when platform is unreachable
)

input_decision = guard.inspect_input(user_message, context={"conv_id": conv_id})
if input_decision.action == "BLOCK":
    return safe_refusal(input_decision.reason)

tool_decision = guard.inspect_tool_call(tool_name, tool_args)
output_decision = guard.inspect_output(model_response)
guard.emit_event_async(input_decision, output_decision)
```

---

## 10. Deployment

- **Local development:** FastAPI + SQLite (single-process dev only) + optional local Redis + Ollama + Vite React dev server.
- **Self-hosted deployment:** Multi-worker FastAPI behind TLS reverse proxy, **PostgreSQL** (required for multi-worker concurrency), **Redis** (required for shared sessions/rate limits), persistent storage for sealed evidence/logs, local or private LLM providers, and secret manager / environment-injected keys.
- **Future managed hosting:** Multi-tenant control plane with isolated tenant data planes.
- **Connectivity invariant:** Middleware local policy enforcement must operate without requiring synchronous cloud connectivity on every AI request.

---

## 11. Development Roadmap

| Phase | Focus | Status |
|---|---|---|
| **Phase 1: Security Foundation** | Config/Alembic reconstruction (0.1/0.2), Argon2id auth, human/machine separation, session hardening, last-admin lock (1.1–1.1.3), full endpoint RBAC & tenant groundwork (1.2+) | **In Progress (1.1.3 complete; 1.2+ planned)** |
| **Phase 2: Resilience Foundation** | Failure Policy Registry, durable queues, dead-letter handling, timeouts/retries | **Planned** (circuit breaker & basic fallback exist) |
| **Phase 3: Middleware MVP** | Standalone Python SDK (`inspect_input`, `inspect_output`, `inspect_tool_call`, local policy) | **Planned** |
| **Phase 4: Detection Engine** | Expanded injection/tool-misuse/behavioral detectors & evaluation harness | **Partially Implemented** (pipeline exists; SDK/tool detectors planned) |
| **Phase 5: Central Platform** | Multi-tenant apps, incident grouping, expanded analyst workspace | **Partially Implemented** (single-tenant console & queue exist) |
| **Phase 6: Integrations** | Production SIEM, webhooks, notifications, multi-provider LLM adapters | **Partially Implemented** (Splunk HEC/Syslog & Ollama exist) |
| **Phase 7: Production Readiness** | Load/chaos testing, frontend build/CI, security assessment, hardening | **Planned** |

---

## 12. MVP Acceptance Criteria

1. Developer integrates GuardAxis Middleware into an AI application.
2. Middleware inspects an interaction (input/output/tool call).
3. Detection identifies suspicious behavior.
4. Policy engine deterministically determines an action.
5. Application receives and enforces the decision locally.
6. A structured security event is generated.
7. The event reaches the GuardAxis Platform reliably.
8. An authenticated analyst investigates the resulting alert.
9. Tamper-evident evidence and audit history are preserved.
10. The application continues operating safely during dependency failures.

---

## 13. Non-Goals

GuardAxis does **not** initially aim to:
- Replace enterprise SIEMs, WAFs, or general-purpose IAM systems.
- Guarantee 100% detection of all novel prompt injection attacks.
- Train a proprietary foundation model.
- Support every programming language and AI framework on day one (Python is first).
- Automatically block every suspicious interaction without human review options.
- Claim regulatory or compliance certification without formal independent assessment.

---

## 14. Success Metrics

*(Targets below are proposed engineering goals, not measured results.)*

- **Security:** 0 critical/high auth or privilege-escalation defects; 100% of security-critical endpoints covered by negative tests.
- **Detection:** Measurable precision/recall and false-positive rate tracked via analyst feedback datasets.
- **Reliability:** Zero host application crashes during simulated Redis, LLM, or SIEM outages.
- **Developer Experience:** Middleware integration in under 15 minutes for a Python LLM/chatbot app.
- **Operations:** Mean time to triage (MTTT) tracked from alert creation to analyst resolution.

---

## 15. Definition of Done

Every critical feature in GuardAxis requires:
1. Implementation matching security and resilience principles.
2. Threat model review.
3. Positive functional tests.
4. Negative security tests (auth, RBAC, injection, boundary checks).
5. Failure-mode and recovery tests.
6. Observability (structured logs and metrics without secret exposure).
7. Updated documentation.
8. Independent security review.
9. Verified acceptance criteria.

## 16. OpenBao integration release boundary

Implemented: tenant binding provisioning and server-side verification are required before activation; runtime resolution remains tenant-scoped; Secret IDs are delivered out of band; and v3 envelopes retain binding and Transit-key identity for historical decryption.

Tested locally: focused lifecycle, resolver, provisioning, migration, and frontend checks. Tested in CI: disposable PostgreSQL 16 migration/security jobs and the backend suite as configured by `.github/workflows/ci.yml`.

Requires live OpenBao: actual TLS provisioning, AppRole authentication, outage recovery, rotation cutover, and historical decrypt against the pinned harness. These are release gates and are not claimed as passed when the harness is absent.
