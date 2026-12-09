"""
Control-plane HTTP endpoints for OpenBao cluster and binding lifecycle operations.

These endpoints require an authenticated platform administrator session.
Authorization is obtained from the isolated Authorization Broker.
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from backend.db.database import get_db
from backend.db.models import TenantOpenBaoBinding
from backend.middleware.auth import require_human_operator_identity
from backend.middleware.rbac import RoleContext
from backend.security.openbao_control_plane_audit import (
    ControlPlaneAuthorizationError,
    ControlPlaneBrokerError,
    ControlPlaneLifecycleError,
    complete_binding_rotation,
    create_tenant_binding,
    initiate_binding_rotation,
    record_binding_verification_failure,
    record_binding_provisioned,
    register_openbao_cluster,
    transition_tenant_binding,
    update_openbao_cluster_status,
)
from backend.services.openbao_provisioning import (
    JsonSecretFileDelivery,
    OpenBaoProvisioningClient,
    OpenBaoProvisioningError,
    OpenBaoProvisioningUnavailable,
    ProvisioningConfig,
    provision_binding as provision_binding_service,
)
from config.settings import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/control-plane", tags=["control-plane"])


# --- Request/Response Models ---

class RegisterClusterRequest(BaseModel):
    cluster_key: str = Field(..., min_length=1, max_length=64)
    environment: str = Field(..., min_length=1, max_length=64)
    openbao_cluster_id: str = Field(..., min_length=1, max_length=64)
    approle_mount_accessor: str = Field(..., min_length=1, max_length=64)
    transit_mount: str = Field(default="transit", max_length=64)
    correlation_id: str | None = Field(default=None, max_length=128)


class RegisterClusterResponse(BaseModel):
    cluster_id: str
    cluster_key: str
    environment: str
    openbao_cluster_id: str
    approle_mount_accessor: str
    transit_mount: str
    status: str
    audit_receipt: dict[str, Any]


class UpdateClusterStatusRequest(BaseModel):
    new_status: str = Field(..., pattern="^(active|draining|retired)$")
    correlation_id: str | None = Field(default=None, max_length=128)


class UpdateClusterStatusResponse(BaseModel):
    cluster_id: str
    previous_status: str
    new_status: str
    audit_receipt: dict[str, Any]


class CreateBindingRequest(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=64)
    cluster_id: str = Field(..., min_length=1, max_length=64)
    openbao_entity_id: str = Field(..., min_length=1, max_length=64)
    approle_name: str = Field(..., min_length=1, max_length=128)
    approle_role_id: str = Field(..., min_length=1, max_length=64)
    transit_key_name: str = Field(..., min_length=1, max_length=192)
    correlation_id: str | None = Field(default=None, max_length=128)


class CreateBindingResponse(BaseModel):
    binding_id: str
    tenant_id: str
    cluster_id: str
    openbao_entity_id: str
    approle_name: str
    approle_role_id: str
    transit_key_name: str
    status: str
    audit_receipt: dict[str, Any]


class TransitionBindingRequest(BaseModel):
    binding_id: str = Field(..., min_length=1, max_length=64)
    expected_tenant_id: str = Field(..., min_length=1, max_length=64)
    new_status: str = Field(..., min_length=1, max_length=32)
    cleanup_error: str | None = Field(default=None, max_length=500)
    correlation_id: str | None = Field(default=None, max_length=128)


class TransitionBindingResponse(BaseModel):
    binding_id: str
    previous_status: str
    new_status: str
    audit_receipt: dict[str, Any]


class ProvisionBindingResponse(BaseModel):
    binding_id: str
    provisioning_state: str
    operation_id: str
    verified_at: str | None
    audit_receipt: dict[str, Any]


class InitiateRotationRequest(BaseModel):
    active_binding_id: str = Field(..., min_length=1, max_length=64)
    tenant_id: str = Field(..., min_length=1, max_length=64)
    new_openbao_entity_id: str = Field(..., min_length=1, max_length=64)
    new_approle_name: str = Field(..., min_length=1, max_length=128)
    new_approle_role_id: str = Field(..., min_length=1, max_length=64)
    new_transit_key_name: str = Field(..., min_length=1, max_length=192)
    target_cluster_id: str | None = Field(default=None, max_length=64)
    correlation_id: str | None = Field(default=None, max_length=128)


class InitiateRotationResponse(BaseModel):
    rotating_binding_id: str
    active_binding_id: str
    tenant_id: str
    cluster_id: str
    status: str
    audit_receipt: dict[str, Any]


class CompleteRotationRequest(BaseModel):
    active_binding_id: str = Field(..., min_length=1, max_length=64)
    rotating_binding_id: str = Field(..., min_length=1, max_length=64)
    tenant_id: str = Field(..., min_length=1, max_length=64)
    correlation_id: str | None = Field(default=None, max_length=128)


class CompleteRotationResponse(BaseModel):
    retired_binding_id: str
    new_binding_id: str
    retired_new_status: str
    new_binding_status: str
    audit_receipt: dict[str, Any]


class RecordVerificationFailureRequest(BaseModel):
    binding_id: str = Field(..., min_length=1, max_length=64)
    tenant_id: str = Field(..., min_length=1, max_length=64)
    reason: str = Field(..., min_length=1, max_length=200)
    correlation_id: str | None = Field(default=None, max_length=128)


class RecordVerificationFailureResponse(BaseModel):
    binding_id: str
    audit_receipt: dict[str, Any]


# --- Dependency: Require Platform Admin ---

async def require_platform_admin(
    identity: RoleContext = Depends(require_human_operator_identity),
) -> RoleContext:
    """Require an authenticated human platform administrator."""
    if not identity.is_platform_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Platform administrator authority required",
        )
    return identity


# --- Endpoints ---

@router.post("/clusters", response_model=RegisterClusterResponse)
async def register_cluster(
    payload: RegisterClusterRequest,
    identity: RoleContext = Depends(require_platform_admin),
    db: AsyncSession = Depends(get_db),
):
    """Register a new OpenBao cluster."""
    if not identity.session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token required for broker authorization",
        )
    try:
        cluster, receipt = await register_openbao_cluster(
            db,
            session_token=identity.session_token,
            cluster_key=payload.cluster_key,
            environment=payload.environment,
            openbao_cluster_id=payload.openbao_cluster_id,
            approle_mount_accessor=payload.approle_mount_accessor,
            transit_mount=payload.transit_mount,
            correlation_id=payload.correlation_id,
        )
    except ControlPlaneAuthorizationError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
    except ControlPlaneBrokerError as e:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(e))
    except ControlPlaneLifecycleError as e:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(e))

    await db.commit()

    return RegisterClusterResponse(
        cluster_id=cluster.id,
        cluster_key=cluster.cluster_key,
        environment=cluster.environment,
        openbao_cluster_id=cluster.openbao_cluster_id,
        approle_mount_accessor=cluster.approle_mount_accessor,
        transit_mount=cluster.transit_mount,
        status=cluster.status,
        audit_receipt={
            "event_id": receipt.event_id,
            "prev_hash": receipt.prev_hash,
            "content_hash": receipt.content_hash,
            "chain_seq": receipt.chain_seq,
        },
    )


@router.patch("/clusters/{cluster_id}/status", response_model=UpdateClusterStatusResponse)
async def update_cluster_status(
    cluster_id: str,
    payload: UpdateClusterStatusRequest,
    identity: RoleContext = Depends(require_platform_admin),
    db: AsyncSession = Depends(get_db),
):
    """Update an OpenBao cluster's status."""
    if not identity.session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token required for broker authorization",
        )
    try:
        cluster, receipt = await update_openbao_cluster_status(
            db,
            session_token=identity.session_token,
            cluster_id=cluster_id,
            new_status=payload.new_status,
            correlation_id=payload.correlation_id,
        )
    except ControlPlaneAuthorizationError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
    except ControlPlaneBrokerError as e:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(e))
    except ControlPlaneLifecycleError as e:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(e))

    if not receipt.previous_status:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal control-plane state error",
        )

    await db.commit()

    return UpdateClusterStatusResponse(
        cluster_id=cluster.id,
        previous_status=receipt.previous_status,
        new_status=cluster.status,
        audit_receipt={
            "event_id": receipt.event_id,
            "prev_hash": receipt.prev_hash,
            "content_hash": receipt.content_hash,
            "chain_seq": receipt.chain_seq,
        },
    )


@router.post("/bindings", response_model=CreateBindingResponse)
async def create_binding(
    payload: CreateBindingRequest,
    identity: RoleContext = Depends(require_platform_admin),
    db: AsyncSession = Depends(get_db),
):
    """Create a new tenant OpenBao binding."""
    if not identity.session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token required for broker authorization",
        )
    try:
        binding, receipt = await create_tenant_binding(
            db,
            session_token=identity.session_token,
            tenant_id=payload.tenant_id,
            cluster_id=payload.cluster_id,
            openbao_entity_id=payload.openbao_entity_id,
            approle_name=payload.approle_name,
            approle_role_id=payload.approle_role_id,
            transit_key_name=payload.transit_key_name,
            correlation_id=payload.correlation_id,
        )
    except ControlPlaneAuthorizationError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
    except ControlPlaneBrokerError as e:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(e))
    except ControlPlaneLifecycleError as e:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(e))

    await db.commit()

    return CreateBindingResponse(
        binding_id=binding.id,
        tenant_id=binding.tenant_id,
        cluster_id=binding.cluster_id,
        openbao_entity_id=binding.openbao_entity_id,
        approle_name=binding.approle_name,
        approle_role_id=binding.approle_role_id,
        transit_key_name=binding.transit_key_name,
        status=binding.status,
        audit_receipt={
            "event_id": receipt.event_id,
            "prev_hash": receipt.prev_hash,
            "content_hash": receipt.content_hash,
            "chain_seq": receipt.chain_seq,
        },
    )


@router.post("/bindings/{binding_id}/provision", response_model=ProvisionBindingResponse, status_code=status.HTTP_200_OK)
async def provision_binding(
    binding_id: str,
    identity: RoleContext = Depends(require_platform_admin),
    db: AsyncSession = Depends(get_db),
):
    """Provision and remotely verify a binding without activating it."""
    if not identity.session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token required for broker authorization",
        )
    if not settings.OPENBAO_ENABLED:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="OpenBao provisioning is disabled")
    secret_file = (settings.OPENBAO_APPROLE_SECRET_FILE or "").strip()
    try:
        client = OpenBaoProvisioningClient(
            ProvisioningConfig(
                base_url=settings.OPENBAO_BASE_URL,
                provisioning_token=settings.OPENBAO_PROVISIONING_TOKEN,
                environment=settings.OPENBAO_ENVIRONMENT,
                auth_mount=settings.OPENBAO_PROVISIONING_AUTH_MOUNT,
                transit_mount=settings.OPENBAO_PROVISIONING_TRANSIT_MOUNT,
                runtime_policy=settings.OPENBAO_RUNTIME_POLICY,
                entity_policy=settings.OPENBAO_ENTITY_POLICY,
                ca_cert_path=settings.OPENBAO_CA_CERT_PATH,
            )
        )
        try:
            evidence = await provision_binding_service(
                db,
                binding_id,
                client=client,
                delivery=JsonSecretFileDelivery(secret_file),
            )
            binding = await db.get(TenantOpenBaoBinding, binding_id)
            if binding is None:
                raise OpenBaoProvisioningError("Binding disappeared during provisioning.")
            receipt = await record_binding_provisioned(
                db,
                session_token=identity.session_token,
                binding=binding,
                operation_id=evidence.operation_id,
            )
            await db.commit()
        finally:
            client.close()
    except OpenBaoProvisioningUnavailable as exc:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
    except OpenBaoProvisioningError as exc:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))
    except ControlPlaneAuthorizationError as exc:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))
    except ControlPlaneBrokerError as exc:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))

    return ProvisionBindingResponse(
        binding_id=binding.id,
        provisioning_state=binding.provisioning_state,
        operation_id=evidence.operation_id,
        verified_at=binding.verified_at.isoformat() if binding.verified_at else None,
        audit_receipt={
            "event_id": receipt.event_id,
            "prev_hash": receipt.prev_hash,
            "content_hash": receipt.content_hash,
            "chain_seq": receipt.chain_seq,
        },
    )


@router.post("/bindings/transition", response_model=TransitionBindingResponse)
async def transition_binding(
    payload: TransitionBindingRequest,
    identity: RoleContext = Depends(require_platform_admin),
    db: AsyncSession = Depends(get_db),
):
    """Transition a tenant OpenBao binding through its lifecycle."""
    if not identity.session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token required for broker authorization",
        )
    if payload.new_status == "active":
        binding_state = await db.get(TenantOpenBaoBinding, payload.binding_id)
        if (
            binding_state is None
            or binding_state.tenant_id != payload.expected_tenant_id
            or binding_state.provisioning_state != "verified"
            or binding_state.verified_at is None
            or not binding_state.provisioning_config_digest
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Binding must complete authoritative OpenBao provisioning before activation",
            )
    try:
        binding, receipt = await transition_tenant_binding(
            db,
            session_token=identity.session_token,
            binding_id=payload.binding_id,
            expected_tenant_id=payload.expected_tenant_id,
            new_status=payload.new_status,
            cleanup_error=payload.cleanup_error,
            correlation_id=payload.correlation_id,
        )
    except ControlPlaneAuthorizationError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
    except ControlPlaneBrokerError as e:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(e))
    except ControlPlaneLifecycleError as e:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(e))

    await db.commit()

    return TransitionBindingResponse(
        binding_id=binding.id,
        previous_status=receipt.previous_status,
        new_status=binding.status,
        audit_receipt={
            "event_id": receipt.event_id,
            "prev_hash": receipt.prev_hash,
            "content_hash": receipt.content_hash,
            "chain_seq": receipt.chain_seq,
        },
    )


@router.post("/bindings/rotation/initiate", response_model=InitiateRotationResponse)
async def initiate_rotation(
    payload: InitiateRotationRequest,
    identity: RoleContext = Depends(require_platform_admin),
    db: AsyncSession = Depends(get_db),
):
    """Initiate a binding rotation."""
    if not identity.session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token required for broker authorization",
        )
    try:
        rotating, receipt = await initiate_binding_rotation(
            db,
            session_token=identity.session_token,
            active_binding_id=payload.active_binding_id,
            tenant_id=payload.tenant_id,
            new_openbao_entity_id=payload.new_openbao_entity_id,
            new_approle_name=payload.new_approle_name,
            new_approle_role_id=payload.new_approle_role_id,
            new_transit_key_name=payload.new_transit_key_name,
            target_cluster_id=payload.target_cluster_id,
            correlation_id=payload.correlation_id,
        )
    except ControlPlaneAuthorizationError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
    except ControlPlaneBrokerError as e:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(e))
    except ControlPlaneLifecycleError as e:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(e))

    await db.commit()

    return InitiateRotationResponse(
        rotating_binding_id=rotating.id,
        active_binding_id=payload.active_binding_id,
        tenant_id=payload.tenant_id,
        cluster_id=rotating.cluster_id,
        status=rotating.status,
        audit_receipt={
            "event_id": receipt.event_id,
            "prev_hash": receipt.prev_hash,
            "content_hash": receipt.content_hash,
            "chain_seq": receipt.chain_seq,
        },
    )


@router.post("/bindings/rotation/complete", response_model=CompleteRotationResponse)
async def complete_rotation(
    payload: CompleteRotationRequest,
    identity: RoleContext = Depends(require_platform_admin),
    db: AsyncSession = Depends(get_db),
):
    """Complete a binding rotation cutover."""
    if not identity.session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token required for broker authorization",
        )
    try:
        old_b, new_b, receipt = await complete_binding_rotation(
            db,
            session_token=identity.session_token,
            active_binding_id=payload.active_binding_id,
            rotating_binding_id=payload.rotating_binding_id,
            tenant_id=payload.tenant_id,
            correlation_id=payload.correlation_id,
        )
    except ControlPlaneAuthorizationError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
    except ControlPlaneBrokerError as e:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(e))
    except ControlPlaneLifecycleError as e:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(e))

    await db.commit()

    return CompleteRotationResponse(
        retired_binding_id=old_b.id,
        new_binding_id=new_b.id,
        retired_new_status=old_b.status,
        new_binding_status=new_b.status,
        audit_receipt={
            "event_id": receipt.event_id,
            "prev_hash": receipt.prev_hash,
            "content_hash": receipt.content_hash,
            "chain_seq": receipt.chain_seq,
        },
    )


@router.post("/bindings/verification-failure", response_model=RecordVerificationFailureResponse)
async def record_verification_failure(
    payload: RecordVerificationFailureRequest,
    identity: RoleContext = Depends(require_platform_admin),
    db: AsyncSession = Depends(get_db),
):
    """Record a binding verification failure."""
    if not identity.session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token required for broker authorization",
        )
    try:
        receipt = await record_binding_verification_failure(
            db,
            session_token=identity.session_token,
            binding_id=payload.binding_id,
            tenant_id=payload.tenant_id,
            reason=payload.reason,
            correlation_id=payload.correlation_id,
        )
    except ControlPlaneAuthorizationError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(e))
    except ControlPlaneBrokerError as e:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(e))
    except ControlPlaneLifecycleError as e:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(e))

    await db.commit()

    return RecordVerificationFailureResponse(
        binding_id=payload.binding_id,
        audit_receipt={
            "event_id": receipt.event_id,
            "prev_hash": receipt.prev_hash,
            "content_hash": receipt.content_hash,
            "chain_seq": receipt.chain_seq,
        },
    )
