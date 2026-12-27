from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from backend.db.database import Base, get_tenant_db
from backend.db.models import ApplicationApiKey, Organization
from backend.middleware.auth import require_operator_identity
from backend.middleware.rbac import build_role_context
from backend.routers.applications import require_application_admin
from backend.security.auth import hash_api_key


@pytest.fixture
def application_session_factory():
    engine = create_async_engine(
        "sqlite+aiosqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    async def setup():
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            session.add(Organization(id="org-app", slug="org-app", name="Application Org"))
            await session.commit()
        return engine, factory

    engine, factory = asyncio.run(setup())
    try:
        yield factory
    finally:
        asyncio.run(engine.dispose())


def test_application_lifecycle_uses_one_time_secret_and_scopes_to_tenant(client, application_session_factory):
    actor = build_role_context(
        analyst_id="analyst-admin",
        email="admin@example.com",
        roles=["ADMIN"],
        auth_type="session",
        tenant_id="org-app",
    )

    async def override_tenant_db():
        async with application_session_factory() as session:
            yield session

    client.app.dependency_overrides[get_tenant_db] = override_tenant_db
    client.app.dependency_overrides[require_operator_identity] = lambda: actor
    client.app.dependency_overrides[require_application_admin] = lambda: actor

    created = client.post("/applications", json={"name": "Support Bot", "slug": "support-bot"})
    assert created.status_code == 201
    application = created.json()
    assert application["slug"] == "support-bot"
    assert "secret" not in application

    credential = client.post(
        f"/applications/{application['id']}/credentials",
        json={"name": "local-development"},
    )
    assert credential.status_code == 201
    credential_body = credential.json()
    assert credential_body["secret"].startswith("gx_")
    assert "will not display" in credential_body["warning"]

    async def read_key():
        async with application_session_factory() as session:
            return (
                await session.execute(select(ApplicationApiKey))
            ).scalars().one()

    stored = asyncio.run(read_key())
    assert stored.key_hash == hash_api_key(credential_body["secret"])
    assert stored.key_hash != credential_body["secret"]

    listed = client.get("/applications")
    assert listed.status_code == 200
    assert listed.json()[0]["credential_count"] == 1

    credentials = client.get(f"/applications/{application['id']}/credentials")
    assert credentials.status_code == 200
    assert credentials.json()[0]["key_prefix"] == credential_body["key_prefix"]
    assert "secret" not in credentials.json()[0]

    status_payload = client.get(f"/applications/{application['id']}/developer-status")
    assert status_payload.status_code == 200
    assert status_payload.json()["application"]["id"] == application["id"]

    activity = client.get(f"/applications/{application['id']}/activity")
    assert activity.status_code == 200
    assert activity.json()["activity"]

    revoked = client.delete(
        f"/applications/{application['id']}/credentials/{credential_body['id']}"
    )
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"

    listed_after_revoke = client.get("/applications")
    assert listed_after_revoke.json()[0]["credential_count"] == 0


def test_application_admin_dependency_rejects_machine_principal():
    from fastapi import HTTPException
    from backend.middleware.rbac import build_machine_context

    with pytest.raises(HTTPException) as error:
        asyncio.run(require_application_admin(build_machine_context(tenant_id="org-app")))
    assert error.value.status_code == 403

