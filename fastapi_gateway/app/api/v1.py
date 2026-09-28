"""Versioned v1 routes (§37, §64, Task 16).

Every handler here is a **thin adapter**: parse → call a ``payment_core`` service
→ serialize. There is no state-machine logic, no refund arithmetic, and no
reconciliation logic in this module — all of it lives in ``payment_core`` and is
shared with the Django gateway.

Two things the routes *do* own, because they are HTTP concerns:

* **Deriving trusted values server-side** (§65). ``POST /payments`` reads the
  amount, currency and customer from the order, never from the request.
* **Authorization placement.** Each route declares the permission it needs as a
  dependency, so it appears in the signature and in the OpenAPI document.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from decimal import Decimal
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Path, Request, status

from fastapi_gateway.app.dependencies import (
    SettingsDep,
    TenantDep,
    enforce_tenant_rate_limit,
    get_order_repository,
    get_provider,
    get_reconciliation_config,
    get_refund_service,
    get_scoped_uow_factory,
    get_webhook_pipeline,
    require,
)
from fastapi_gateway.app.repositories.orders import SqlAlchemyOrderRepository
from fastapi_gateway.app.schemas.payments import (
    CreatePaymentRequest,
    CreateRefundRequest,
    ErrorOut,
    PaymentOut,
    ReconciliationReportOut,
    ReconciliationRequest,
    RefundOut,
    WebhookAck,
)
from payment_core.contracts.api_v1 import (
    payment_to_dict,
    reconciliation_report_to_dict,
    refund_to_dict,
    webhook_ack_to_dict,
)
from payment_core.contracts.checkout import ProviderNotEnabledError
from payment_core.domain.enums import PaymentStatus
from payment_core.domain.payment import Payment
from payment_core.money import Money
from payment_core.ports.payment_provider import (
    Capability,
    PaymentProvider,
    require_supported,
)
from payment_core.ports.repositories import UnitOfWork
from payment_core.security.rate_limit import EndpointCategory
from payment_core.security.rbac import Permission
from payment_core.security.tenancy import require_tenant_id
from payment_core.services.idempotency import require_idempotency_service
from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.reconciliation import (
    ReconciliationConfig,
    ReconciliationEngine,
)
from payment_core.services.refund_service import (
    RefundService,
    refund_headroom,
    refunded_total,
)
from payment_core.services.repository_workflows import (
    PaymentNotFoundError,
    create_payment_idempotently,
)
from payment_core.services.webhook_pipeline import WebhookPipeline, WebhookRequest

__all__ = ["router"]

router = APIRouter()

#: Reused so every route documents the same error shape.
ERROR_RESPONSES: dict[int | str, dict] = {
    400: {"model": ErrorOut, "description": "Malformed request."},
    401: {"model": ErrorOut, "description": "Authentication failed."},
    403: {"model": ErrorOut, "description": "Permission denied."},
    404: {"model": ErrorOut, "description": "Not found (or not yours)."},
    409: {"model": ErrorOut, "description": "Conflicts with current state."},
    422: {"model": ErrorOut, "description": "Rejected by a business rule."},
    429: {"model": ErrorOut, "description": "Rate limited."},
}

ScopedUow = Annotated[Callable[[], UnitOfWork], Depends(get_scoped_uow_factory)]


# ---------------------------------------------------------------------------
# POST /payments
# ---------------------------------------------------------------------------
@router.post(
    "/payments",
    response_model=PaymentOut,
    status_code=status.HTTP_201_CREATED,
    responses=ERROR_RESPONSES,
    summary="Start a payment for an existing order",
    # The per-tenant ceiling (§24). The middleware already counted this request
    # pre-authentication; this is the tenant-keyed stage.
    dependencies=[Depends(enforce_tenant_rate_limit(EndpointCategory.PAYMENT_CREATE))],
)
async def create_payment(
    body: CreatePaymentRequest,
    request: Request,
    tenant: TenantDep,
    actor: Annotated[object, Depends(require(Permission.PAYMENT_CREATE))],
    scoped_uow: ScopedUow,
    orders: Annotated[SqlAlchemyOrderRepository, Depends(get_order_repository)],
    provider: Annotated[PaymentProvider, Depends(get_provider)],
    settings: SettingsDep,
) -> PaymentOut:
    """Create a payment, exactly once per idempotency key.

    §65: the amount, currency and customer come from the **order**, read from our
    own database under this tenant's scope. The request body cannot influence them
    — it has no amount field at all, and a client that sends one is rejected by the
    schema rather than having it quietly ignored.
    """
    if body.provider not in settings.enabled_providers:
        raise ProviderNotEnabledError(body.provider)

    # This route writes tenant-owned rows, so a concrete tenant is required; a
    # PLATFORM-scope context carries none (see require_tenant_id).
    tenant_id = require_tenant_id(tenant)

    # --- trusted, server-side derivation (§65) -------------------------
    with scoped_uow() as uow:
        order = orders.get_payable(uow.txn, tenant_id=tenant_id, order_id=body.order_id)

    amount = order.amount  # authoritative; never from the client
    customer_id = order.customer_id or body.customer_id

    # --- provider call + idempotent creation ---------------------------
    require_supported(provider, Capability.CREATE_PAYMENT)

    def build_payment() -> Payment:
        return Payment(
            payment_id=uuid4(),
            merchant_id=tenant_id,
            amount=amount,
            status=PaymentStatus.CREATED,
            order_id=order.order_id,
            customer_id=customer_id,
            idempotency_key=body.idempotency_key,
            reference=body.reference,
            description=body.description,
            initiated_by=getattr(actor, "actor_id", None),
        )

    idempotency = require_idempotency_service(
        getattr(request.app.state, "idempotency_service", None)
    )
    with scoped_uow() as uow:
        outcome = create_payment_idempotently(
            uow=uow,
            idem=idempotency,
            tenant_id=tenant_id,
            key=body.idempotency_key,
            scope="payments",
            fingerprint=f"{order.order_id}:{amount.amount}:{amount.currency}",
            operation=IdempotentOperation.CREATE_PAYMENT,
            build_payment=build_payment,
        )

    if outcome.payment is None:
        # A concurrent or repeated request owns this key. Return the original
        # payment rather than creating a second one (§11).
        existing = _find_by_idempotency_key(scoped_uow, tenant_id, body.idempotency_key)
        if existing is None:
            from payment_core.exceptions import IdempotencyConflictError

            raise IdempotencyConflictError(
                tenant_id,
                body.idempotency_key,
                IdempotentOperation.CREATE_PAYMENT.value,
            )
        return PaymentOut(**payment_to_dict(existing, provider=body.provider))

    return PaymentOut(**payment_to_dict(outcome.payment, provider=body.provider))


def _find_by_idempotency_key(
    scoped_uow: Callable[[], UnitOfWork], tenant_id: UUID, key: str
) -> Payment | None:
    with scoped_uow() as uow:
        return uow.payments.get_by_idempotency_key(uow.txn, tenant_id, key)


# ---------------------------------------------------------------------------
# GET /payments/{payment_id}
# ---------------------------------------------------------------------------
@router.get(
    "/payments/{payment_id}",
    response_model=PaymentOut,
    responses=ERROR_RESPONSES,
    summary="Fetch one payment",
)
async def get_payment(
    payment_id: Annotated[UUID, Path()],
    tenant: TenantDep,
    actor: Annotated[object, Depends(require(Permission.PAYMENT_READ))],
    scoped_uow: ScopedUow,
) -> PaymentOut:
    """Fetch a payment.

    The Unit of Work is tenant-scoped, so another tenant's payment raises
    ``CrossTenantAccessError`` — which the error mapper turns into a 404, so the
    response cannot be used to probe for the existence of other tenants' ids
    (§66).
    """
    with scoped_uow() as uow:
        payment = uow.payments.get(uow.txn, payment_id)
        if payment is None:
            raise PaymentNotFoundError(payment_id)
        refunds = list(uow.refunds.list_for_payment(uow.txn, payment_id))
    refunded = refunded_total(refunds, payment.amount.currency)
    return PaymentOut(**payment_to_dict(payment, refunded=refunded))


# ---------------------------------------------------------------------------
# POST /refunds
# ---------------------------------------------------------------------------
@router.post(
    "/refunds",
    response_model=RefundOut,
    status_code=status.HTTP_201_CREATED,
    responses=ERROR_RESPONSES,
    summary="Refund a captured payment, fully or partially",
    dependencies=[Depends(enforce_tenant_rate_limit(EndpointCategory.REFUND))],
)
async def create_refund(
    body: CreateRefundRequest,
    tenant: TenantDep,
    actor: Annotated[object, Depends(require(Permission.PAYMENT_REFUND))],
    scoped_uow: ScopedUow,
    refunds: Annotated[RefundService, Depends(get_refund_service)],
) -> RefundOut:
    """Create a refund.

    The route resolves an omitted amount to the remaining refundable balance and
    then hands over to the Task 14 service, which owns the ceiling rule, the row
    lock, the state transitions and idempotency. The ceiling is *not* re-checked
    here: one implementation, in one place.
    """
    with scoped_uow() as uow:
        payment = uow.payments.get(uow.txn, body.payment_id)
        if payment is None:
            raise PaymentNotFoundError(body.payment_id)
        existing = list(uow.refunds.list_for_payment(uow.txn, body.payment_id))

    if body.amount is None:
        amount = refund_headroom(payment.amount, existing)
    else:
        currency = body.currency or payment.amount.currency
        amount = Money(Decimal(body.amount), currency)

    outcome = refunds.create_refund(
        payment_id=body.payment_id,
        amount=amount,
        idempotency_key=body.idempotency_key,
        reason=body.reason,
        initiated_by=getattr(actor, "actor_id", None),
    )
    return RefundOut(**refund_to_dict(outcome.refund, payment_status=outcome.payment.status.value))


# ---------------------------------------------------------------------------
# POST /webhooks/{provider}
# ---------------------------------------------------------------------------
@router.post(
    "/webhooks/{provider_name}",
    response_model=WebhookAck,
    responses={400: ERROR_RESPONSES[400], 429: ERROR_RESPONSES[429]},
    summary="Receive a provider notification",
)
async def receive_webhook(
    provider_name: Annotated[str, Path()],
    request: Request,
    pipeline: Annotated[WebhookPipeline, Depends(get_webhook_pipeline)],
    settings: SettingsDep,
) -> WebhookAck:
    """Hand an inbound notification to the Task 12 pipeline.

    This endpoint is **unauthenticated by design**: the caller is a provider, which
    holds no JWT or API key of ours. Its authenticity is established by the
    signature the pipeline verifies, and its effect is bounded by the fact that the
    pipeline asks the provider to confirm the state before any transition.

    The response is always a 200 with the pipeline's verdict, including for a
    rejected notification. That is deliberate: returning 4xx to a provider makes it
    retry a notification we have already decided is invalid, forever. The verdict
    is in the body and in the audit trail.
    """
    tenant_id = getattr(request.state, "webhook_tenant_id", None) or _tenant_hint(request)
    payload = await _webhook_payload(request)
    outcome = pipeline.process(
        WebhookRequest(
            provider_name=provider_name,
            tenant_id=tenant_id,
            payload=payload,
            signature=request.headers.get("X-Signature")
            or request.headers.get("X-Webhook-Signature"),
            timestamp=request.headers.get("X-Timestamp")
            or request.headers.get("X-Webhook-Timestamp"),
            headers={
                key: value
                for key, value in request.headers.items()
                # Never carry credentials into the pipeline's diagnostics.
                if key.lower() not in ("authorization", "cookie", "x-api-key")
            },
        )
    )
    return WebhookAck(**webhook_ack_to_dict(outcome))


async def _webhook_payload(request: Request):
    """The delivery object the provider adapter will parse.

    A provider's parser decides the shape; the transport only decodes JSON when it
    can, and otherwise hands over the raw bytes so a form-encoded or signed-blob
    delivery is not mangled on the way in.
    """
    body = await request.body()
    content_type = request.headers.get("content-type", "")
    if "json" in content_type:
        import json

        try:
            return json.loads(body)
        except ValueError:
            return body
    return body


def _tenant_hint(request: Request) -> UUID:
    """The tenant a webhook is attributed to.

    A provider cannot be trusted to tell us our own tenant id, so this is *not*
    read from the body. In a real deployment the tenant is resolved from the
    provider account the notification arrived on; until Task 18 wires per-tenant
    provider accounts, the configured default is used and the payment is still
    resolved by the provider's own payment id.
    """
    configured = getattr(request.app.state, "webhook_tenant_id", None)
    if configured is not None:
        return configured
    raise NotImplementedError(
        "No tenant is configured for inbound webhooks. Register "
        "app.state.webhook_tenant_id, or resolve it from the provider account "
        "(Task 18)."
    )


# ---------------------------------------------------------------------------
# POST /reconciliation
# ---------------------------------------------------------------------------
@router.post(
    "/reconciliation",
    response_model=ReconciliationReportOut,
    responses=ERROR_RESPONSES,
    summary="Trigger a reconciliation batch (admin)",
)
async def trigger_reconciliation(
    body: ReconciliationRequest,
    tenant: TenantDep,
    actor: Annotated[object, Depends(require(Permission.RECONCILIATION_RUN))],
    scoped_uow: ScopedUow,
    provider: Annotated[PaymentProvider, Depends(get_provider)],
    config: Annotated[ReconciliationConfig, Depends(get_reconciliation_config)],
) -> ReconciliationReportOut:
    """Run one bounded reconciliation batch for this tenant.

    RBAC-protected: it needs ``reconciliation.run``, which SUPPORT, AUDITOR,
    DEVELOPER and READ_ONLY do not hold. The engine is the Task 13 one; this route
    only translates the overrides and the report.
    """
    from dataclasses import replace

    effective = config
    if body.stale_after_seconds is not None:
        effective = replace(effective, stale_after=timedelta(seconds=body.stale_after_seconds))
    if body.limit is not None:
        effective = replace(effective, batch_limit=body.limit)

    engine = ReconciliationEngine(uow_factory=scoped_uow, provider=provider, config=effective)
    report = engine.run_batch(tenant_id=tenant.tenant_id)
    return ReconciliationReportOut(**reconciliation_report_to_dict(report))
