# GuardAxis

**Security and resilience infrastructure for AI applications.**

GuardAxis combines a centralized platform for threat detection, policy enforcement, investigation, and resilient operations with an embedded developer-integrated AI security middleware SDK.

---

## Why GuardAxis Exists

AI-powered applications—chatbots, RAG pipelines, and tool-using agents—face threats that traditional WAFs and IAM systems do not address: prompt injection, multi-turn social engineering, sensitive data exfiltration, and unsafe tool invocation. At the same time, security controls must not become a single point of failure when an LLM provider, cache, or external integration degrades.

GuardAxis separates **local deterministic enforcement** from **centralized security operations**, ensuring applications fail closed on security-critical paths and degrade gracefully on noncritical dependencies.

---

## Core Capabilities

- **Deterministic + LLM-Assisted Threat Detection:** Multi-stage pipeline combining PII tokenization (`Preprocessor`), regex/programmatic social-engineering signals (`SignalExtractor`), deterministic hard rules (`PolicyEngine`), multi-turn risk progression (`ConversationAnalyzer`), and circuit-broken LLM classification (`LLMClassifier`).
- **Hardened Identity & Access Control:** Argon2id password authentication (`pwdlib[argon2]`), strict human vs. machine (`x-api-key`) principal separation, SHA-256-hashed session tokens with fail-closed Redis handling, canonical role validation (`ADMIN`, `ANALYST`, `AUDITOR`), and last-active-administrator protection (`pg_advisory_xact_lock` across PostgreSQL processes; process-local `asyncio.Lock` for single-process SQLite).
- **Tamper-Evident Audit & Compliance Exports:** Hash-chained `audit_log` and `audit_events` records, PDF audit reports (`reportlab`), and AES-256-GCM sealed conversation evidence artifacts (`SecurityEnvelope`).
- **Operator Triage & Observability:** Assignment queue, live SSE alert stream (`/alerts/stream`), Splunk HEC / Syslog forwarding (`SIEMForwarder`), and JSON/Prometheus metrics.
- **Embedded Middleware:** The `guardaxis` Python package performs local input/output inspection, tool-call inspection and authorization, bounded redacted event buffering, and offline health checks. Events can be delivered to the authenticated `/events` endpoint and stored in the tenant audit chain.
- **Shared deterministic core:** `rust/guardaxis-core` owns the first Rust enforcement slice; `rust/guardaxis-python` exposes it through PyO3/maturin, and `rust/guardaxis-proxy` provides an authenticated loopback transport over the same core.
- **Product surfaces:** Public product/trust routes, an authenticated `/developer` workspace backed by application APIs, and the existing security operations console share one visual system.
- **Interactive Demo Bot:** Visit `/demo` to run messages through the real middleware and see input, tool, and output decisions in one trace. The demo uses no real account data or external tools.

---

## Architecture: Middleware + Platform

```mermaid
flowchart LR
    App["AI Application / Agent"] --> MW["GuardAxis Middleware SDK"]
    MW -->|Local Policy & Signal Check| Decision["ALLOW / BLOCK / FLAG / REQUIRE_REVIEW"]
    MW -->|Async Security Events| API["GuardAxis Platform API (FastAPI)"]
    API --> Pipe["Detection & Guardrail Pipeline"]
    Pipe --> DB["PostgreSQL / SQLite (Audit & Assignments)"]
    API --> Redis["Redis (Hashed Sessions & Rate Limits)"]
    Pipe -->|Circuit Breaker| LLM["Local / External LLM (Ollama)"]
    API --> SIEM["SIEM / Webhooks (Splunk HEC / Syslog)"]
    API --> UI["Protected Operator Console (React)"]
```

---

## Target Integrations & Use Cases

- **Use cases:** Banking/fintech conversational assistants, enterprise RAG systems, customer support bots, and tool-calling AI agents.
- **Integrations:** Splunk HEC, Syslog, Ollama (local LLM inference), PostgreSQL (`asyncpg`), Redis, and Prometheus-compatible scraping.

---

## Implementation Status

### Implemented in Repository
- **Platform API & Pipeline:** FastAPI backend (`backend/main.py`), detection & guardrail pipeline (`backend/pipeline/`: `Preprocessor`, `SignalExtractor`, `PolicyEngine`, `ConversationAnalyzer`, `LLMClassifier`, `DecisionAggregator`, `RiskTaxonomy`, `OutputGuardrails`), hash-chained tamper-evident audit logs, assignment queue, PDF & AES-256-GCM sealed evidence exports, and SIEM forwarder.
- **Security & Identity Foundation (Phases 0.1–1.1.3):** Reconstructed `config/settings.py`, `config/rules.yaml`, `config/signals.yaml`, Alembic migration chain (`0001_baseline_schema` → `0002_phase1_1_auth_hardening`), Argon2id passwords, human/machine principal separation, SHA-256 session tokens, fail-closed Redis error handling, constant-time API-key checks, and last-admin serialization (`pg_advisory_xact_lock` for multi-worker PostgreSQL; process-local `asyncio.Lock` for single-process SQLite only).
- **Operator Console:** React + Redux Toolkit + Tailwind CSS frontend (`frontend/`) with login, alert list, conversation viewer, analyst decision panel, metrics dashboard, and compliance export controls.

### Current backend completion
- **Middleware vertical slice:** The `guardaxis` package now provides local `inspect_input`, `inspect_output`, `inspect_tool_call`, `authorize_action`, `emit_event`, `emit_event_async`, `flush_events`, and `health` operations. See [docs/SDK.md](docs/SDK.md).
- **Platform event ingestion:** Authenticated SDK events are persisted through `POST /events` in the tenant-scoped hash-chained audit event ledger.
- **Application lifecycle:** Tenant-scoped application listing, registration, suspension, one-time credential reveal, and credential revocation are available under `/applications` and `/api/applications`.
- **Native enforcement slice:** Rust core tests, PyO3 compatibility, v1 conformance vectors, and a local authenticated proxy smoke test pass on Windows. The proxy remains loopback-only and the native path is explicit in SDK health.

### In Progress / Planned (See [docs/PRD.md](docs/PRD.md))
- Application lifecycle APIs and tenant scoping are implemented; broader endpoint review, policy distribution, and evidence durability remain in progress.
- **Phase 2–3:** Failure Policy Registry, durable dead-letter event queues, and the standalone **GuardAxis Python Middleware SDK** (the SDK and event-ingest slice are implemented; see [docs/SDK.md](docs/SDK.md)).
- **Remaining milestones:** Remote proxy transport, policy distribution, evidence WAL/checkpoints, frontend browser coverage, multi-platform wheels, and legal review. See the implementation inventory for the verified status.
- The current technical status is tracked in [docs/IMPLEMENTATION_INVENTORY.json](docs/IMPLEMENTATION_INVENTORY.json) and [docs/IMPLEMENTATION_LEDGER.md](docs/IMPLEMENTATION_LEDGER.md).

---

## Technology Stack

- **Backend:** Python 3.11, FastAPI `0.111.0`, SQLAlchemy `2.0.30` (async), Alembic `1.13.1`+, Pydantic v2 / `pydantic-settings`, `pwdlib[argon2]`, `cryptography`, `redis`, `httpx`, `reportlab`, `prometheus-client`.
- **Database & Cache:** PostgreSQL (`asyncpg`) for multi-worker production; SQLite (`aiosqlite`) for single-process local development; Redis for session and rate-limit state.
- **Frontend:** React `18.3.1`, Redux Toolkit, Tailwind CSS, Recharts, Vite `5.2.10` (`frontend/package.json`).

---

## Installation & Development Setup

### Prerequisites
- Python **3.11** (verified runtime for pinned FastAPI/Starlette compatibility)
- Node.js & npm (for `frontend/`)
- Optional: PostgreSQL and Redis for production-like testing

### Backend Setup

```bash
py -3.11 -m venv venv311
venv311\Scripts\pip install -r requirements.txt
venv311\Scripts\alembic upgrade head
venv311\Scripts\python -m backend.security.provisioning --email admin@guardaxis.local --role ADMIN
venv311\Scripts\uvicorn backend.main:app --reload
```

### Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

*(Production build: `npm run build` inside `frontend/`.)*

---

## Configuration

Configuration is managed via [config/settings.py](config/settings.py) using environment variables or a local `.env` file. Security-sensitive defaults fail closed:

- `API_KEYS` / `DEV_API_KEY`: empty by default (machine routes reject requests until configured).
- `ALLOW_LOCAL_TEST_BYPASS` / `AUTO_BOOTSTRAP_ANALYSTS`: `false` by default (forbidden in non-local environments).
- `DATABASE_URL`: defaults to a local temp SQLite database for single-process development; set `postgresql+asyncpg://...` for multi-worker deployments.
- `REDIS_DSN`: defaults to `redis://localhost:6379/0`; configured Redis outages fail closed with HTTP `503`.
- `ENCRYPTION_SECRET` / `EXPORT_ENCRYPTION_SECRET`: required via environment in non-local environments (no static fallback keys).

---

## Testing

Run the backend test suite and check migration head using Python 3.11:

```bash
py -3.11 -m pytest backend/tests -q
py -3.11 -m alembic heads
```

*(Note: Frontend `npm run build` requires running `npm install` in `frontend/` first.)*

---

## Documentation

- **Product Vision & PRD:** [docs/PRD.md](docs/PRD.md)
- **Technical Requirements Document (TRD):** [docs/TRD.md](docs/TRD.md)
- **Deployment Guide:** [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- **Operations Runbook:** [docs/OPERATIONS.md](docs/OPERATIONS.md)
- **Troubleshooting Guide:** [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)
- **Demo Script:** [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md)
- **Python Middleware SDK:** [docs/SDK.md](docs/SDK.md)
- **Developer quickstart:** [docs/DEVELOPER_QUICKSTART.md](docs/DEVELOPER_QUICKSTART.md)
- **SDK guide and API reference:** [docs/SDK_GUIDE.md](docs/SDK_GUIDE.md) · [docs/SDK_API_REFERENCE.md](docs/SDK_API_REFERENCE.md)
- **Developer workspace:** [docs/DEVELOPER_WORKSPACE.md](docs/DEVELOPER_WORKSPACE.md)
- **SDK acceptance:** [docs/SDK_ACCEPTANCE_REPORT.md](docs/SDK_ACCEPTANCE_REPORT.md) · [production onboarding verification](docs/PRODUCTION_ONBOARDING_VERIFICATION.md)

## OpenBao integration release status

Implemented: authoritative binding provisioning, remote Entity/AppRole/alias/policy/Transit verification, non-secret provisioning evidence, verified-before-activation guards, tenant-scoped runtime resolution, and v3 tenant-aware envelope support.

Tested locally: focused lifecycle, resolver, schema, client, provisioning, migration, and frontend checks. Requires live infrastructure: PostgreSQL 16 role/RLS execution and a running TLS OpenBao 2.7.3 harness for real provisioning, runtime AppRole, rotation, outage, and historical decrypt tests. Skipped tests are not counted as passed. Production readiness and compliance certification remain unclaimed pending those runs and independent review.

---

## Security Reporting

To report a security vulnerability or licensing inquiry, contact the project owner through the official channels published on the repository (`Singh4Ashmeet/GuardRails_2.0`). Do not open public issues with exploit details, credentials, or sensitive payloads.

---

## License & Copyright

Copyright (c) 2026 Ashmeet Singh. All rights reserved.

GuardAxis is proprietary software owned by Ashmeet Singh. See [LICENSE](LICENSE) for full terms. Third-party dependencies remain subject to their respective open-source licenses.
