from __future__ import annotations

from fastapi.testclient import TestClient


def test_sdk_event_ingest_requires_tenant_bound_application_key(client: TestClient) -> None:
    response = client.post(
        "/events",
        headers={"x-api-key": "test-api-key"},
        json={
            "event_id": "evt_12345678",
            "event_type": "decision",
            "occurred_at": "2026-12-25T00:00:00Z",
            "application_id": "app-local",
            "payload": {"password": "must-not-persist"},
        },
    )

    assert response.status_code == 403
    assert "tenant-bound" in response.json()["detail"]


def test_sdk_event_ingest_rejects_invalid_event_type() -> None:
    from backend.routers.events import EventIngestRequest
    from pydantic import ValidationError

    try:
        EventIngestRequest(
            event_id="evt_12345678",
            event_type="Decision With Spaces",
            occurred_at="2026-12-25T00:00:00Z",
            application_id="app-local",
        )
    except ValidationError:
        return
    raise AssertionError("invalid event type was accepted")
