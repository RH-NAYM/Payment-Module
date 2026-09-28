"""v1 API views (Task 17).

Serialization choice, documented per the task: **Django's own request/response
handling with explicit validation**, not DRF. Reasons — DRF would add a second
serialization framework whose field definitions would have to be kept in step with
the FastAPI gateway's Pydantic models by hand, which is exactly the duplication
Task 17 forbids; and the response *shape* already lives in
:mod:`payment_core.contracts.api_v1`, so a serializer layer would have nothing left
to do but restate it. Request validation is therefore a small explicit parser in
this module, which enforces the same rules as the Pydantic models (required
fields, bounds, and — crucially — rejecting unknown fields).

Like the FastAPI routes, every view here is a thin adapter: parse → call a
``payment_core`` service → serialize the shared dict. No state-machine, refund or
reconciliation logic lives in this file.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any
from uuid import UUID, uuid4

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods

from django_gateway.apps import services
from django_gateway.apps.middleware import error_response
from django_gateway.config.gateway_settings import get_gateway_settings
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
from payment_core.ports.payment_provider import Capability, require_supported
from payment_core.security.rbac import Permission, require_permission
from payment_core.security.tenancy import (
    TenantContextRequiredError,
    require_tenant_id,
)
from payment_core.services.idempotency import require_idempotency_service
from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.observability import (
    HealthReport,
    HealthStatus,
    MetricName,
    metrics,
)
from payment_core.services.reconciliation import ReconciliationEngine
from payment_core.services.refund_service import refund_headroom, refunded_total
from payment_core.services.repository_workflows import (
    PaymentNotFoundError,
    create_payment_idempotently,
)
from payment_core.services.webhook_pipeline import WebhookRequest

__all__ = [
    "health",
    "metrics_endpoint",
    "payment_detail",
    "payments_collection",
    "readiness",
    "reconciliation_trigger",
    "refunds_collection",
    "webhook_receiver",
]


# ---------------------------------------------------------------------------
# Request parsing (the Pydantic models' rules, expressed for Django)
# ---------------------------------------------------------------------------
class ValidationFailed(Exception):
    """A request body failed validation. Reports *where*, never the value."""

    def __init__(self, details: Mapping[str, str]) -> None:
        self.details = dict(details)
        super().__init__("The request body or parameters are invalid.")


def _json_body(request: HttpRequest) -> dict[str, Any]:
    try:
        payload = json.loads(request.body or b"{}")
    except ValueError as exc:
        raise ValidationFailed({"body": "must be a JSON object"}) from exc
    if not isinstance(payload, dict):
        raise ValidationFailed({"body": "must be a JSON object"})
    return payload


def _parse(
    body: Mapping[str, Any],
    *,
    required: tuple[str, ...],
    optional: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Validate the field set, rejecting anything unexpected.

    Rejecting unknown fields is a security property, not pedantry: if a client can
    post ``amount`` to the create-payment endpoint and have it silently dropped,
    then the day an ``amount`` field is added that client starts setting prices.
    Failing now makes the attempt visible.
    """
    allowed = set(required) | set(optional)
    unexpected = sorted(set(body) - allowed)
    if unexpected:
        raise ValidationFailed(dict.fromkeys(unexpected, "unexpected field"))
    missing = [name for name in required if body.get(name) in (None, "")]
    if missing:
        raise ValidationFailed(dict.fromkeys(missing, "field required"))
    return dict(body)


def _uuid(value: Any, field: str) -> UUID:
    try:
        return UUID(str(value))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValidationFailed({field: "must be a UUID"}) from exc


def _idempotency_key(value: Any) -> str:
    key = str(value or "")
    if not 8 <= len(key) <= 128 or not key.strip():
        raise ValidationFailed({"idempotency_key": "must be 8-128 non-blank characters"})
    return key


def _decimal(value: Any, field: str) -> Decimal:
    try:
        amount = Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise ValidationFailed({field: "must be a decimal string"}) from exc
    # Decimal() accepts "NaN", "sNaN" and "Infinity". Both then break the checks
    # below rather than failing them: comparing a NaN raises InvalidOperation, and a
    # non-finite value's exponent is a string ('n'/'F'), so negating it raises
    # TypeError. Either way a malformed amount would surface as a 500 instead of a
    # validation error, so non-finite values are rejected before any check uses them.
    if not amount.is_finite():
        raise ValidationFailed({field: "must be a finite decimal amount"})
    if amount <= 0:
        raise ValidationFailed({field: "must be greater than zero"})
    # `exponent` is an int for finite values and a marker string ('n'/'F') otherwise;
    # the is_finite() check above already rejected the latter, and binding it here
    # makes that guarantee visible rather than implied.
    exponent = amount.as_tuple().exponent
    if not isinstance(exponent, int) or -exponent > 2:
        raise ValidationFailed({field: "supports at most 2 decimal places"})
    return amount


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------
def _encode(value: Any) -> Any:
    """JSON-encode the shared contract dicts (UUIDs and datetimes)."""
    if isinstance(value, dict):
        return {key: _encode(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_encode(item) for item in value]
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    return value


def _ok(payload: Mapping[str, Any], *, status: int = 200) -> JsonResponse:
    return JsonResponse(_encode(dict(payload)), status=status)


def api_view(
    *methods: str,
) -> Callable[[Callable[..., HttpResponse]], Callable[..., HttpResponse]]:
    """Wrap a view with the shared error translation.

    Every ``payment_core`` exception becomes the same body the FastAPI gateway
    returns, via :mod:`payment_core.contracts.http_errors`. CSRF is exempt because
    these are token/signature-authenticated API endpoints, not cookie-session
    forms — a CSRF token would protect nothing here and would break every
    server-to-server client.
    """

    def decorate(view: Callable[..., HttpResponse]) -> Callable[..., HttpResponse]:
        @csrf_exempt
        @require_http_methods(list(methods))
        def wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
            try:
                return view(request, *args, **kwargs)
            except ValidationFailed as error:
                cid = getattr(request, "correlation_id", None)
                return JsonResponse(
                    {
                        "code": "request.validation_failed",
                        "message": str(error),
                        "correlation_id": cid,
                        "details": error.details,
                    },
                    status=422,
                )
            except Exception as error:
                return error_response(request, error)

        wrapper.__name__ = view.__name__
        wrapper.__doc__ = view.__doc__
        return wrapper

    return decorate


def _actor(request: HttpRequest):
    """The authenticated actor, or fail closed.

    Raises rather than returning an anonymous actor: a view that silently received
    a permission-less "anonymous" actor and proceeded would be a vulnerability.
    """
    actor = getattr(request, "actor", None)
    if actor is None:
        raise TenantContextRequiredError("No authenticated actor on this request.")
    return actor


def _tenant(request: HttpRequest):
    context = getattr(request, "tenant_context", None)
    if context is None:
        raise TenantContextRequiredError("No tenant context on this request.")
    return context


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------
@api_view("GET")
def health(request: HttpRequest) -> HttpResponse:
    """Liveness: is this process alive? Reveals nothing but its identity.

    Deliberately does **not** check dependencies — liveness failing tells an
    orchestrator to restart the process, which cannot fix a database that is down.
    """
    settings = get_gateway_settings()
    return _ok(
        {
            "status": "ok",
            "service": settings.SERVICE_NAME,
            "environment": settings.ENVIRONMENT,
            "version": "1",
        }
    )


@api_view("GET")
def readiness(request: HttpRequest) -> HttpResponse:
    """Readiness: can this process serve traffic right now?

    Checks its dependencies, so an instance that cannot reach PostgreSQL is taken out
    of rotation instead of being sent requests it cannot serve.
    """
    checks = {"database": _database_health(), "provider": _provider_health()}
    report = HealthReport.from_checks(checks)
    return JsonResponse(
        {"status": report.status, "checks": dict(report.checks)},
        status=200 if report.is_ready else 503,
    )


def _database_health() -> str:
    """Whether the authoritative datastore is reachable.

    PostgreSQL is the source of truth, so its absence is not-ready, never merely
    degraded.
    """
    try:
        from django.db import connections

        with connections["default"].cursor() as cursor:
            cursor.execute("SELECT 1")
        return HealthStatus.OK
    except Exception:
        return HealthStatus.FAILING


def _provider_health() -> str:
    try:
        services.get_provider()
        return HealthStatus.OK
    except RuntimeError:
        return HealthStatus.FAILING


@api_view("GET")
def metrics_endpoint(request: HttpRequest) -> HttpResponse:
    """The §29 instrumentation, as collected in-process.

    TODO(REQUIRES INFRASTRUCTURE DECISION): no metrics backend has been chosen, so
    this serves the raw snapshot rather than a Prometheus exposition or an OTLP push.
    """
    snapshot = metrics.snapshot()
    snapshot["rates"] = {
        "provider_error_rate": metrics.rate(MetricName.PROVIDER_ERRORS, MetricName.PROVIDER_CALLS),
        "webhook_rejection_rate": metrics.rate(
            MetricName.WEBHOOK_REJECTED, MetricName.WEBHOOK_RECEIVED
        ),
    }
    return JsonResponse(snapshot)


# ---------------------------------------------------------------------------
# POST /api/v1/payments
# ---------------------------------------------------------------------------
@api_view("POST")
def payments_collection(request: HttpRequest) -> HttpResponse:
    """Create a payment, exactly once per idempotency key.

    §65: the amount, currency and customer come from the **order**, read from our
    own database under this tenant's scope. The request body has no amount field,
    and one sent anyway is rejected by :func:`_parse` rather than ignored.
    """
    actor = _actor(request)
    require_permission(actor, Permission.PAYMENT_CREATE)
    tenant = _tenant(request)
    settings = get_gateway_settings()

    body = _parse(
        _json_body(request),
        required=("order_id", "provider", "idempotency_key"),
        optional=("customer_id", "reference", "description", "return_url"),
    )
    provider_name = str(body["provider"]).strip().lower()
    if provider_name not in settings.enabled_providers:
        raise ProviderNotEnabledError(provider_name)

    order_id = _uuid(body["order_id"], "order_id")
    key = _idempotency_key(body["idempotency_key"])

    # This view writes tenant-owned rows, so a concrete tenant is required; a
    # PLATFORM-scope context carries none (see require_tenant_id).
    tenant_id = require_tenant_id(tenant)

    scoped = services.scoped_unit_of_work_factory(tenant)
    orders = services.get_order_repository()

    # --- trusted, server-side derivation (§65) -------------------------
    with scoped() as uow:
        order = orders.get_payable(uow.txn, tenant_id=tenant_id, order_id=order_id)

    amount = order.amount  # authoritative; never from the client
    customer_id = order.customer_id or (
        _uuid(body["customer_id"], "customer_id") if body.get("customer_id") else None
    )

    provider = services.get_provider()
    require_supported(provider, Capability.CREATE_PAYMENT)

    def build_payment() -> Payment:
        return Payment(
            payment_id=uuid4(),
            merchant_id=tenant_id,
            amount=amount,
            status=PaymentStatus.CREATED,
            order_id=order.order_id,
            customer_id=customer_id,
            idempotency_key=key,
            reference=body.get("reference"),
            description=body.get("description"),
            initiated_by=actor.actor_id,
        )

    with scoped() as uow:
        outcome = create_payment_idempotently(
            uow=uow,
            idem=require_idempotency_service(services.get_idempotency_service()),
            tenant_id=tenant_id,
            key=key,
            scope="payments",
            fingerprint=f"{order.order_id}:{amount.amount}:{amount.currency}",
            operation=IdempotentOperation.CREATE_PAYMENT,
            build_payment=build_payment,
        )

    if outcome.payment is None:
        # A concurrent or repeated request owns this key: return the original
        # payment rather than creating a second one.
        with scoped() as uow:
            existing = uow.payments.get_by_idempotency_key(uow.txn, tenant_id, key)
        if existing is None:
            from payment_core.exceptions import IdempotencyConflictError

            raise IdempotencyConflictError(tenant_id, key, IdempotentOperation.CREATE_PAYMENT.value)
        return _ok(payment_to_dict(existing, provider=provider_name), status=201)

    return _ok(payment_to_dict(outcome.payment, provider=provider_name), status=201)


# ---------------------------------------------------------------------------
# GET /api/v1/payments/<uuid>
# ---------------------------------------------------------------------------
@api_view("GET")
def payment_detail(request: HttpRequest, payment_id: str) -> HttpResponse:
    """Fetch a payment.

    The Unit of Work is tenant-scoped, so another tenant's payment raises
    ``CrossTenantAccessError``, which the shared mapping turns into a 404 — the
    response cannot be used to probe for other tenants' ids (§66).
    """
    actor = _actor(request)
    require_permission(actor, Permission.PAYMENT_READ)
    tenant = _tenant(request)
    identifier = _uuid(payment_id, "payment_id")

    scoped = services.scoped_unit_of_work_factory(tenant)
    with scoped() as uow:
        payment = uow.payments.get(uow.txn, identifier)
        if payment is None:
            raise PaymentNotFoundError(identifier)
        refunds = list(uow.refunds.list_for_payment(uow.txn, identifier))
    refunded = refunded_total(refunds, payment.amount.currency)
    return _ok(payment_to_dict(payment, refunded=refunded))


# ---------------------------------------------------------------------------
# POST /api/v1/refunds
# ---------------------------------------------------------------------------
@api_view("POST")
def refunds_collection(request: HttpRequest) -> HttpResponse:
    """Create a refund.

    Resolves an omitted amount to the remaining refundable balance, then hands over
    to the Task 14 service, which owns the ceiling rule, the row lock, the state
    transitions and idempotency. The ceiling is deliberately **not** re-checked
    here: one implementation, in one place, shared with the FastAPI gateway.
    """
    actor = _actor(request)
    require_permission(actor, Permission.PAYMENT_REFUND)
    tenant = _tenant(request)

    body = _parse(
        _json_body(request),
        required=("payment_id", "idempotency_key"),
        optional=("amount", "currency", "reason"),
    )
    payment_id = _uuid(body["payment_id"], "payment_id")
    key = _idempotency_key(body["idempotency_key"])

    scoped = services.scoped_unit_of_work_factory(tenant)
    with scoped() as uow:
        payment = uow.payments.get(uow.txn, payment_id)
        if payment is None:
            raise PaymentNotFoundError(payment_id)
        existing = list(uow.refunds.list_for_payment(uow.txn, payment_id))

    if body.get("amount") in (None, ""):
        amount = refund_headroom(payment.amount, existing)
    else:
        currency = str(body.get("currency") or payment.amount.currency).upper()
        amount = Money(_decimal(body["amount"], "amount"), currency)

    outcome = services.build_refund_service(tenant).create_refund(
        payment_id=payment_id,
        amount=amount,
        idempotency_key=key,
        reason=body.get("reason"),
        initiated_by=actor.actor_id,
    )
    return _ok(
        refund_to_dict(outcome.refund, payment_status=outcome.payment.status.value),
        status=201,
    )


# ---------------------------------------------------------------------------
# POST /api/v1/webhooks/<provider>
# ---------------------------------------------------------------------------
@api_view("POST")
def webhook_receiver(request: HttpRequest, provider_name: str) -> HttpResponse:
    """Hand an inbound notification to the Task 12 pipeline.

    Unauthenticated by design: the caller is a provider holding no credential of
    ours, and its authenticity is established by the signature the pipeline
    verifies. The response is always 200 with the verdict in the body — returning
    4xx to a provider makes it retry a notification we have already rejected,
    forever.
    """
    tenant_id = services.get_webhook_tenant_id()
    if tenant_id is None:
        raise NotImplementedError(
            "No tenant is configured for inbound webhooks. Register one via "
            "services.set_webhook_tenant_id, or resolve it from the provider "
            "account (Task 18)."
        )

    payload: Any
    if "json" in (request.headers.get("Content-Type") or ""):
        try:
            payload = json.loads(request.body or b"{}")
        except ValueError:
            payload = request.body
    else:
        payload = request.body

    outcome = services.build_webhook_pipeline().process(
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
                if key.lower() not in ("authorization", "cookie", "x-api-key")
            },
        )
    )
    return _ok(webhook_ack_to_dict(outcome))


# ---------------------------------------------------------------------------
# POST /api/v1/reconciliation
# ---------------------------------------------------------------------------
@api_view("POST")
def reconciliation_trigger(request: HttpRequest) -> HttpResponse:
    """Run one bounded reconciliation batch for this tenant.

    RBAC-protected: needs ``reconciliation.run``, which SUPPORT, AUDITOR, DEVELOPER
    and READ_ONLY do not hold.
    """
    actor = _actor(request)
    require_permission(actor, Permission.RECONCILIATION_RUN)
    tenant = _tenant(request)

    body = _parse(
        _json_body(request),
        required=("provider",),
        optional=("stale_after_seconds", "limit"),
    )
    config = services.build_reconciliation_config()
    if body.get("stale_after_seconds"):
        config = replace(config, stale_after=timedelta(seconds=int(body["stale_after_seconds"])))
    if body.get("limit"):
        config = replace(config, batch_limit=int(body["limit"]))

    engine = ReconciliationEngine(
        uow_factory=services.scoped_unit_of_work_factory(tenant),
        provider=services.get_provider(),
        config=config,
    )
    report = engine.run_batch(tenant_id=tenant.tenant_id)
    return _ok(reconciliation_report_to_dict(report))
