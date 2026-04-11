# GuardAxis Day 3

GuardAxis is an AI-powered social engineering defense layer for banking chatbots. Day 3 turns the Day 2 backend into a pilot-ready operator platform with a React analyst console, session-aware RBAC, analyst assignments, compliance exports, Redis-backed session fallbacks, richer metrics, SIEM forwarding hooks, and a safer LLM circuit breaker.

## What Changed

- Real-time operator console in [`frontend`](C:\Users\Ashmeet Singh AI\OneDrive\Desktop\GUARD-AXIS\frontend)
- Session login flow plus RBAC for `ADMIN`, `ANALYST`, and `AUDITOR`
- Conversation assignment queue with bulk decision support
- Compliance exports:
  - PDF audit report
  - sealed evidence export
- Day 3 services:
  - Redis manager with in-memory fallback
  - LLM circuit breaker
  - SIEM forwarder
  - Prometheus-style metrics output
- New backend routes:
  - `/auth/*`
  - `/admin/*`
  - enhanced `/analyst/*`
  - enhanced `/metrics`

## Local Startup

### Backend

```bash
python -m venv venv311
venv311\Scripts\pip install -r requirements.txt
venv311\Scripts\uvicorn backend.main:app --reload
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

### Docker Compose

```bash
docker compose up --build
```

Services:

- Backend: `http://localhost:8000`
- Frontend: `http://localhost:5173`
- SQLite DB file: created automatically under your local temp directory in `GuardAxis/guardaxis.sqlite3`
- Redis: `localhost:6379`

Local runs no longer require Postgres.

## Console Workflow

1. Open the console and create a session with an operator email.
2. Review live alerts from `/alerts/stream`.
3. Open a conversation to inspect signals, rules, and reasoning trace.
4. Submit `ALLOW`, `ESCALATE_FURTHER`, or `BLOCK` from the analyst panel.
5. Generate PDF or sealed evidence exports from the compliance module.

## Security Notes

- `/analyze` remains API-key protected and deterministic on hard blocks.
- Operator endpoints accept either a session token or the existing machine API key.
- Response sealing is opt-in through `x-guardaxis-encrypt`.
- Redis is optional at runtime; the platform fails soft to in-memory session and queue storage.

## Tests

Backend tests:

```bash
venv311\Scripts\pytest backend\tests -q
```

Day 3 adds tests for:

- operator session/RBAC behavior
- assignment workflow
- compliance export generation
- LLM circuit breaker behavior
- `/api` endpoint contract compatibility

Current verification:

- Backend: `51 passed, 1 warning`
- Frontend: `npm run build` succeeds
- Frontend audit: `0 vulnerabilities`

## Additional Runbooks

- Deployment: [`docs/DEPLOYMENT.md`](C:\Users\Ashmeet Singh AI\OneDrive\Desktop\GUARD-AXIS\docs\DEPLOYMENT.md)
- Operations: [`docs/OPERATIONS.md`](C:\Users\Ashmeet Singh AI\OneDrive\Desktop\GUARD-AXIS\docs\OPERATIONS.md)
- Troubleshooting: [`docs/TROUBLESHOOTING.md`](C:\Users\Ashmeet Singh AI\OneDrive\Desktop\GUARD-AXIS\docs\TROUBLESHOOTING.md)
- Demo script: [`docs/DEMO_SCRIPT.md`](C:\Users\Ashmeet Singh AI\OneDrive\Desktop\GUARD-AXIS\docs\DEMO_SCRIPT.md)
