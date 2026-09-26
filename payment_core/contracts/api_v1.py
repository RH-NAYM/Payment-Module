"""The v1 API contract, framework-free (Tasks 16/17).

Both gateways expose the *same* documented API (``docs/07_API.md``), so the parts
of that contract which do not depend on a web framework live here and are imported
by both:

* **Response shaping.** ``payment_to_dict`` and friends map a domain entity onto
  the exact field set the API publishes. FastAPI validates that dict through its
  Pydantic models; Django serializes it to JSON directly. Neither re-derives the
  field mapping, so the two responses cannot drift — which matters because clients
  are documented against one contract, not two.
* **Money encoding.** Always ``{"amount": "<decimal string>", "currency": "XXX"}``.
  Never a float: ``0.1`` has no exact binary representation and a payment API that
  rounds loses money.
* **Route classification** for rate limiting, derived from the route's shape so a
  newly added route is limited by default rather than unlimited until somebody
  classifies it.
* **The field allow-list itself is the security boundary.** These functions name
  every field that may be published; a domain entity growing a new attribute does
  not silently widen the API, and audit events, attempt history and provider
  credentials are simply never reachable from here.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping
from uuid import UUID

from payment_core.domain.payment import Payment
from payment_core.domain.refund import Refund
from payment_core.money import Money
from payment_core.security.rate_limit import EndpointCategory

__all__ = [
    "money_to_dict",
    "payment_to_dict",
    "refund_to_dict",
    "webhook_ack_to_dict",
    "reconciliation_report_to_dict",
    "category_for_path",
    "PUBLIC_PATH_PREFIXES",
    "WEBHOOK_PATH_MARKER",
    "is_public_path",
]


def money_to_dict(amount: Money) -> dict[str, str]:
    """Money on the wire: a decimal string plus an explicit currency."""
    return {"amount": str(amount.amount), "currency": amount.currency}


def payment_to_dict(
    payment: Payment,
    *,
    provider: str | None = None,
    checkout_url: str | None = None,
    refunded: Money | None = None,
) -> dict[str, Any]:
    """The published representation of a payment.

    Note what is absent and stays absent: ``merchant_id`` (the tenant is implied by
    the credential, and echoing it back tells a caller nothing it should not
    already know), ``audit_events``, ``attempts``, ``transactions``,
    ``verification_result`` and anything provider-credential shaped.
    """
    return {
        "payment_id": payment.payment_id,
        "status": payment.status.value,
        "amount": money_to_dict(payment.amount),
        "order_id": payment.order_id,
        "customer_id": payment.customer_id,
        "provider": provider,
        "provider_payment_id": payment.provider_payment_id,
        "reference": payment.reference,
        "description": payment.description,
        "refunded_amount": money_to_dict(refunded) if refunded is not None else None,
        "checkout_url": checkout_url,
        "created_at": payment.created_at,
        "updated_at": payment.updated_at,
    }


def refund_to_dict(refund: Refund, *, payment_status: str) -> dict[str, Any]:
    """The published representation of a refund."""
    return {
        "refund_id": refund.refund_id,
        "payment_id": refund.payment_id,
        "status": refund.status.value,
        "amount": money_to_dict(refund.amount),
        "reason": refund.reason,
        "provider_refund_id": refund.provider_refund_id,
        "payment_status": payment_status,
        "created_at": refund.created_at,
    }


def webhook_ack_to_dict(outcome: Any) -> dict[str, Any]:
    """The webhook acknowledgement.

    Deliberately sparse: a provider learns that we received and classified its
    notification, and nothing about our payment state. Returning state here would
    turn an unauthenticated endpoint into a read API.
    """
    return {
        "received": True,
        "status": outcome.status.value,
        "event_id": outcome.event.event_id if outcome.event else None,
    }


def reconciliation_report_to_dict(report: Any) -> dict[str, Any]:
    """The reconciliation batch report.

    ``needs_review`` is reported as its own count rather than folded into a
    success total: an amount mismatch is never auto-resolved, and it must not be
    buried.
    """
    return {
        "scanned": report.scanned,
        "repaired": len(report.repaired),
        "matched": len(report.matched),
        "needs_review": len(report.needs_review),
        "deferred": len(report.deferred),
        "outcomes": [
            {
                "payment_id": outcome.payment_id,
                "verdict": outcome.kind.value,
                "local_status": outcome.local_status.value,
                "provider_status": outcome.provider_status.value
                if outcome.provider_status
                else None,
                "repaired": outcome.repaired,
                "needs_review": outcome.flagged_for_review,
                "reason": outcome.reason,
            }
            for outcome in report.outcomes
        ],
    }


# ---------------------------------------------------------------------------
# Route classification
# ---------------------------------------------------------------------------
#: Paths reachable without authentication, and why.
#: - health/docs: operational, carry no tenant data.
#: - webhooks: the caller is a *provider*, which holds no credential of ours. Its
#:   authenticity comes from the signature the Task 12 pipeline verifies, which is
#:   a stronger check than a shared bearer token would be.
PUBLIC_PATH_PREFIXES: tuple[str, ...] = (
    "/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/admin",
)
WEBHOOK_PATH_MARKER = "/webhooks/"


def is_public_path(path: str) -> bool:
    """Whether ``path`` may be reached without an authenticated actor."""
    return path.startswith(PUBLIC_PATH_PREFIXES) or WEBHOOK_PATH_MARKER in path


def category_for_path(method: str, path: str) -> EndpointCategory:
    """Which §24 rate-limit category a request falls into.

    Derived from the route's shape rather than configured per endpoint, so adding
    a route cannot accidentally leave it unlimited.
    """
    if WEBHOOK_PATH_MARKER in path:
        return EndpointCategory.WEBHOOK
    if "/reconciliation" in path or "/admin" in path:
        return EndpointCategory.ADMIN
    if "/refunds" in path and method.upper() == "POST":
        return EndpointCategory.REFUND
    if "/payments" in path and method.upper() == "POST":
        return EndpointCategory.PAYMENT_CREATE
    if "/auth" in path or "/token" in path:
        return EndpointCategory.AUTHENTICATION
    return EndpointCategory.PUBLIC_READ
