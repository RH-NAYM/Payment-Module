"""Request/response schemas for the v1 API (§37, §64, §65, Task 16).

Domain entities and ORM rows are **never** exposed directly (§37). Every response
is an explicit Pydantic model, so:

* adding a domain field does not silently widen the public API;
* nothing internal leaks — no ``captured_amount`` internals, no provider
  credentials, no audit rows, no raw webhook bodies;
* money crosses the wire as a **string** with an explicit currency, never a float.
  A JSON float cannot represent ``0.1`` exactly, and a payment API that rounds is
  a payment API that loses money. Clients parse the string as a decimal.

Checkout security (§65) shapes the *request* models: a create-payment request
deliberately has **no amount field**. The amount, currency, customer and merchant
are derived server-side from the referenced order. A client that could post its
own final amount could buy a laptop for one taka.
"""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

__all__ = [
    "MoneyOut",
    "CreatePaymentRequest",
    "PaymentOut",
    "PaymentListOut",
    "CreateRefundRequest",
    "RefundOut",
    "WebhookAck",
    "ReconciliationRequest",
    "ReconciliationReportOut",
    "ErrorOut",
    "HealthOut",
]


class _Strict(BaseModel):
    """Base: unknown fields are rejected, not ignored.

    ``extra="forbid"`` is a security property here, not pedantry. If a client can
    post ``{"order_id": ..., "amount": "1.00"}`` and have ``amount`` silently
    dropped, then the day someone adds an ``amount`` field to the model, that
    client starts setting prices. Rejecting unknown fields makes such an attempt
    fail loudly today.
    """

    model_config = ConfigDict(extra="forbid")


class MoneyOut(_Strict):
    """Money on the wire: a decimal string plus an explicit currency."""

    amount: str = Field(
        description="Decimal amount as a string, e.g. \"100.00\". Never a float.",
        examples=["100.00"],
    )
    currency: str = Field(min_length=3, max_length=3, examples=["BDT"])

    @classmethod
    def of(cls, money) -> "MoneyOut":
        return cls(amount=str(money.amount), currency=money.currency)


# ---------------------------------------------------------------------------
# Payments
# ---------------------------------------------------------------------------


class CreatePaymentRequest(_Strict):
    """Start a payment for an existing order.

    **There is no amount field, and that is deliberate** (§65). The payable
    amount, its currency, the customer and the merchant are all read server-side
    from the order identified by ``order_id``. The client says *what* it wants to
    pay for; the server decides *how much* that costs.

    ``idempotency_key`` is required: a retried create must not produce a second
    payment (§11). Send the same key to retry safely.
    """

    order_id: UUID = Field(
        description="The merchant's order to pay for. The amount is derived from it."
    )
    provider: str = Field(
        min_length=1,
        max_length=64,
        description="Registry name of the provider to route through.",
    )
    idempotency_key: str = Field(
        min_length=8,
        max_length=128,
        description="Client-generated key making this request safe to retry.",
    )
    customer_id: UUID | None = Field(
        default=None,
        description=(
            "Optional customer hint. Ignored if it disagrees with the order's "
            "own customer — the order is authoritative."
        ),
    )
    reference: str | None = Field(default=None, max_length=128)
    description: str | None = Field(default=None, max_length=512)
    return_url: str | None = Field(
        default=None, max_length=2048, description="Where to send the payer back."
    )

    @field_validator("provider")
    @classmethod
    def _normalize_provider(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("idempotency_key")
    @classmethod
    def _key_is_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("idempotency_key must not be blank")
        return value


class PaymentOut(_Strict):
    """A payment as the API exposes it.

    Note what is absent: no audit events, no internal attempt history, no
    provider credentials, and no raw provider response. ``provider_payment_id`` is
    included because merchants need it for support conversations with the provider.
    """

    payment_id: UUID
    status: str = Field(description="Payment lifecycle state (Task 04 state machine).")
    amount: MoneyOut
    order_id: UUID | None = None
    customer_id: UUID | None = None
    provider: str | None = None
    provider_payment_id: str | None = None
    reference: str | None = None
    description: str | None = None
    refunded_amount: MoneyOut | None = Field(
        default=None, description="Total successfully refunded so far."
    )
    checkout_url: str | None = Field(
        default=None, description="Where to send the payer, when the provider gave one."
    )
    created_at: datetime
    updated_at: datetime | None = None


class PaymentListOut(_Strict):
    items: list[PaymentOut]
    count: int


# ---------------------------------------------------------------------------
# Refunds
# ---------------------------------------------------------------------------


class CreateRefundRequest(_Strict):
    """Refund some or all of a captured payment.

    Unlike a payment, a refund *does* carry an amount: the merchant legitimately
    decides how much to give back. The server still enforces the ceiling
    (Task 14), so the amount can only ever be validated downward.

    Omit ``amount`` for a full refund of the remaining refundable balance.
    """

    payment_id: UUID
    idempotency_key: str = Field(min_length=8, max_length=128)
    amount: Decimal | None = Field(
        default=None,
        gt=0,
        max_digits=19,
        decimal_places=2,
        description=(
            "Amount to refund. Omit for a full refund of the remaining balance. "
            "Sent as a JSON string to stay decimal-exact."
        ),
    )
    currency: str | None = Field(
        default=None,
        min_length=3,
        max_length=3,
        description="Must match the payment's currency when supplied.",
    )
    reason: str | None = Field(default=None, max_length=512)

    @field_validator("currency")
    @classmethod
    def _upper(cls, value: str | None) -> str | None:
        return value.upper() if value else value


class RefundOut(_Strict):
    refund_id: UUID
    payment_id: UUID
    status: str
    amount: MoneyOut
    reason: str | None = None
    provider_refund_id: str | None = None
    payment_status: str = Field(
        description="The payment's state after this refund was applied."
    )
    created_at: datetime


# ---------------------------------------------------------------------------
# Webhooks
# ---------------------------------------------------------------------------


class WebhookAck(_Strict):
    """The webhook endpoint's response.

    Intentionally sparse. A provider gets to know we received and classified the
    notification; it does not get to learn about our internal payment state, which
    would turn the webhook endpoint into an unauthenticated read API.
    """

    received: bool = True
    status: str = Field(description="Pipeline outcome (Task 12 webhook status).")
    event_id: UUID | None = None


# ---------------------------------------------------------------------------
# Reconciliation (admin)
# ---------------------------------------------------------------------------


class ReconciliationRequest(_Strict):
    """Trigger a reconciliation batch. RBAC-protected (``reconciliation.run``)."""

    provider: str = Field(min_length=1, max_length=64)
    stale_after_seconds: int | None = Field(
        default=None,
        ge=60,
        le=86_400,
        description="Override the configured staleness threshold for this run.",
    )
    limit: int | None = Field(
        default=None, ge=1, le=10_000, description="Override the batch size."
    )


class ReconciliationOutcomeOut(_Strict):
    payment_id: UUID
    verdict: str
    local_status: str
    provider_status: str | None = None
    repaired: bool
    needs_review: bool
    reason: str


class ReconciliationReportOut(_Strict):
    scanned: int
    repaired: int
    matched: int
    needs_review: int
    deferred: int
    outcomes: list[ReconciliationOutcomeOut]


# ---------------------------------------------------------------------------
# Errors / health
# ---------------------------------------------------------------------------


class ErrorOut(_Strict):
    """The single error shape every failure returns (§38).

    ``code`` is a stable, machine-readable string clients may branch on;
    ``message`` is human-readable and safe to display. There is no ``trace`` or
    ``exception`` field — a stack trace never crosses this boundary.
    """

    code: str = Field(examples=["payment.refund_ceiling_exceeded"])
    message: str
    correlation_id: str | None = Field(
        default=None,
        description="Echo this back to support to find the request in our logs.",
    )
    details: dict[str, str] | None = Field(
        default=None,
        description="Safe, structured context. Never contains secrets or internals.",
    )


class HealthOut(_Strict):
    status: Literal["ok", "degraded"]
    service: str
    environment: str
    version: str = "1"
