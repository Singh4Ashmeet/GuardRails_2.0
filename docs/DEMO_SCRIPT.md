# GuardAxis Demo Script

## Setup

1. Start the stack with `docker compose up --build`.
2. Open `http://localhost:5173`.
3. Log in as `admin@guardaxis.local`.

## Flow

1. Submit a risky banking chatbot message to `/api/analyze`.
2. Show the live alert in the operator console.
3. Open the alert and review signals, rules, stage, and risk score.
4. Submit a `BLOCK` decision with a short analyst comment.
5. Show the updated metrics dashboard.
6. Generate the PDF audit report.
7. Export sealed conversation evidence.

## Backup Talking Points

- Hard rules override the LLM and remain deterministic.
- Conversation intelligence raises risk across turns.
- RBAC separates admin, analyst, and auditor permissions.
- Redis is used when available, but the system fails soft if Redis is down.
- SIEM forwarding is structured and buffered.
