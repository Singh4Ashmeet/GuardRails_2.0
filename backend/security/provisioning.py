"""
Explicit, auditable operator provisioning for GuardAxis.

Replaces login-time automatic ADMIN bootstrap. Intended for explicit CLI/startup
administration rather than public HTTP login endpoints.
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.logging_utils import log_event
from backend.db.database import async_session_factory, init_db, set_tenant_context
from backend.db.models import (
    AnalystUser,
    Application,
    Organization,
    OrganizationMembership,
    UserRole,
)
from backend.middleware.rbac import validate_role
from backend.security.passwords import hash_password

logger = logging.getLogger(__name__)


async def resolve_organization(
    db: AsyncSession,
    *,
    organization_slug: str | None = None,
    organization_id: str | None = None,
) -> Organization:
    """Resolve an existing active organization from an explicit identifier."""
    slug = organization_slug.strip().lower() if organization_slug else ""
    org_id = organization_id.strip() if organization_id else ""
    if not slug and not org_id:
        raise ValueError("Explicit organization_slug or organization_id is required for provisioning.")

    stmt = select(Organization)
    if org_id:
        stmt = stmt.where(Organization.id == org_id)
    if slug:
        stmt = stmt.where(Organization.slug == slug)
    org = (await db.execute(stmt)).scalar_one_or_none()
    if org is None:
        raise ValueError("Specified organization does not exist.")
    if org.status != "active":
        raise ValueError("Specified organization is not active.")
    return org


async def provision_organization(
    db: AsyncSession,
    *,
    slug: str,
    name: str,
    organization_id: str | None = None,
) -> Organization:
    """Explicitly create an organization."""
    normalized_slug = slug.strip().lower()
    if not normalized_slug:
        raise ValueError("Organization slug is required.")
    existing = (
        await db.execute(select(Organization).where(Organization.slug == normalized_slug))
    ).scalar_one_or_none()
    if existing is not None:
        raise ValueError(f"Organization already exists for slug {normalized_slug!r}.")

    kwargs: dict[str, object] = {
        "slug": normalized_slug,
        "name": name.strip() or normalized_slug,
        "status": "active",
    }
    if organization_id:
        kwargs["id"] = organization_id.strip()
    org = Organization(**kwargs)
    db.add(org)
    await db.commit()
    await db.refresh(org)
    log_event(logger, logging.INFO, "organization_provisioned", organization_id=org.id, slug=org.slug)
    return org


async def provision_application(
    db: AsyncSession,
    *,
    organization_slug: str | None = None,
    organization_id: str | None = None,
    slug: str,
    name: str,
    application_id: str | None = None,
) -> Application:
    """Explicitly create an application bound to one organization."""
    org = await resolve_organization(
        db,
        organization_slug=organization_slug,
        organization_id=organization_id,
    )
    await set_tenant_context(db, org.id)
    normalized_slug = slug.strip().lower()
    if not normalized_slug:
        raise ValueError("Application slug is required.")
    existing = (
        await db.execute(
            select(Application)
            .where(Application.tenant_id == org.id)
            .where(Application.slug == normalized_slug)
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise ValueError(f"Application {normalized_slug!r} already exists in organization {org.slug!r}.")

    kwargs: dict[str, object] = {
        "tenant_id": org.id,
        "slug": normalized_slug,
        "name": name.strip() or normalized_slug,
        "status": "active",
    }
    if application_id:
        kwargs["id"] = application_id.strip()
    app = Application(**kwargs)
    db.add(app)
    await db.commit()
    await db.refresh(app)
    log_event(
        logger,
        logging.INFO,
        "application_provisioned",
        organization_id=org.id,
        application_id=app.id,
    )
    return app


async def count_active_org_admins(db: AsyncSession, *, tenant_id: str) -> int:
    """Count active ADMIN members within a specific organization."""
    stmt = (
        select(func.count(func.distinct(AnalystUser.id)))
        .select_from(AnalystUser)
        .join(OrganizationMembership, OrganizationMembership.analyst_id == AnalystUser.id)
        .join(UserRole, UserRole.analyst_id == AnalystUser.id)
        .where(OrganizationMembership.tenant_id == tenant_id)
        .where(OrganizationMembership.is_active.is_(True))
        .where(OrganizationMembership.status == "active")
        .where(UserRole.tenant_id == tenant_id)
        .where(UserRole.role_name == "ADMIN")
        .where(AnalystUser.is_active.is_(True))
        .where(AnalystUser.status == "active")
    )
    return int((await db.execute(stmt)).scalar_one() or 0)


async def deactivate_org_membership(
    db: AsyncSession,
    *,
    organization_slug: str | None = None,
    organization_id: str | None = None,
    analyst_id: str,
) -> OrganizationMembership:
    """Deactivate an analyst's membership in one organization while preserving last-active-admin invariant."""
    org = await resolve_organization(
        db,
        organization_slug=organization_slug,
        organization_id=organization_id,
    )
    await set_tenant_context(db, org.id)
    membership = (
        await db.execute(
            select(OrganizationMembership)
            .where(OrganizationMembership.tenant_id == org.id)
            .where(OrganizationMembership.analyst_id == analyst_id)
        )
    ).scalar_one_or_none()
    if membership is None:
        raise ValueError("Organization membership not found.")

    is_admin = (
        await db.execute(
            select(UserRole.id)
            .where(UserRole.tenant_id == org.id)
            .where(UserRole.analyst_id == analyst_id)
            .where(UserRole.role_name == "ADMIN")
        )
    ).scalar_one_or_none() is not None
    if is_admin and membership.is_active and await count_active_org_admins(db, tenant_id=org.id) <= 1:
        raise ValueError("Cannot deactivate the last active administrator in this organization.")

    membership.is_active = False
    membership.status = "inactive"
    await db.commit()
    await db.refresh(membership)
    return membership


async def provision_operator(
    db: AsyncSession,
    *,
    email: str,
    display_name: str,
    password: str,
    role: str = "ADMIN",
    team: str = "guardaxis",
    organization_slug: str | None = None,
    organization_id: str | None = None,
) -> AnalystUser:
    """Explicitly provision an operator membership and role within one organization."""
    org = await resolve_organization(
        db,
        organization_slug=organization_slug,
        organization_id=organization_id,
    )
    await set_tenant_context(db, org.id)
    normalized_email = email.strip().lower()
    if not normalized_email or "@" not in normalized_email:
        raise ValueError("A valid operator email is required.")

    validated_role = validate_role(role)

    existing_stmt = select(AnalystUser).where(AnalystUser.email == normalized_email)
    analyst = (await db.execute(existing_stmt)).scalar_one_or_none()
    if analyst is None:
        password_hash = hash_password(password)
        analyst = AnalystUser(
            email=normalized_email,
            display_name=display_name.strip() or normalized_email.split("@", 1)[0],
            password_hash=password_hash,
            password_updated_at=datetime.now(timezone.utc),
            team=team,
            status="active",
            is_active=True,
            is_platform_admin=False,
        )
        db.add(analyst)
        await db.flush()
    else:
        existing_membership = (
            await db.execute(
                select(OrganizationMembership)
                .where(OrganizationMembership.tenant_id == org.id)
                .where(OrganizationMembership.analyst_id == analyst.id)
            )
        ).scalar_one_or_none()
        if existing_membership is not None:
            raise ValueError(
                f"Operator {normalized_email} is already a member of organization {org.slug!r}."
            )

    db.add(
        OrganizationMembership(
            tenant_id=org.id,
            analyst_id=analyst.id,
            status="active",
            is_active=True,
        )
    )
    await db.flush()
    db.add(
        UserRole(
            tenant_id=org.id,
            analyst_id=analyst.id,
            role_name=validated_role,
        )
    )
    await db.commit()
    await db.refresh(analyst)
    log_event(
        logger,
        logging.INFO,
        "operator_provisioned",
        analyst_id=analyst.id,
        organization_id=org.id,
        role=validated_role,
    )
    return analyst


async def _cli_main(args: argparse.Namespace) -> None:
    await init_db()
    if not args.org_slug and not args.org_id:
        raise ValueError("Explicit --org-slug or --org-id is required.")
    password = args.password or getpass.getpass("Operator password (min 8 chars): ")
    async with async_session_factory() as session:
        analyst = await provision_operator(
            session,
            email=args.email,
            display_name=args.display_name or args.email.split("@", 1)[0],
            password=password,
            role=args.role,
            team=args.team,
            organization_slug=args.org_slug or None,
            organization_id=args.org_id or None,
        )
        print(
            f"Provisioned operator id={analyst.id} email={analyst.email} "
            f"role={args.role.upper()} org={args.org_slug or args.org_id}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision a GuardAxis operator account.")
    parser.add_argument("--email", required=True, help="Operator email address.")
    parser.add_argument("--display-name", default="", help="Operator display name.")
    parser.add_argument("--role", default="ADMIN", choices=["ADMIN", "ANALYST", "AUDITOR"])
    parser.add_argument("--team", default="guardaxis", help="Operator team name.")
    parser.add_argument("--org-slug", default="", help="Target organization slug.")
    parser.add_argument("--org-id", default="", help="Target organization ID.")
    parser.add_argument("--password", default="", help="Operator password (prompted if omitted).")
    args = parser.parse_args()
    asyncio.run(_cli_main(args))


if __name__ == "__main__":
    main()
