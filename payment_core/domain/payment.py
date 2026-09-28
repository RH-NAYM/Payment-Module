"""Payment aggregate.

The central entity for a charge/collection. It aggregates the traceability
needed to answer Section 9 questions: who initiated, when, amount, currency,
provider, provider transaction ID, internal transaction ID, attempts, previous
and current state, related webhooks, verification result, refunds, and audit.

IMPORTANT: ``status`` must NEVER be set directly by external/consumer code. The
state machine (Task 04) is the ONLY path that changes status, and every change
is performed inside a database transaction and recorded as an AuditEvent. This
entity deliberately exposes NO public ``set_status`` mutation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.clock import utcnow
from payment_core.domain.enums import PaymentStatus
from payment_core.domain.payment_attempt import PaymentAttempt
from payment_core.domain.payment_method import PaymentMethod
from payment_core.domain.refund import Refund
from payment_core.domain.risk_assessment import RiskAssessment
from payment_core.domain.transaction import Transaction
from payment_core.domain.webhook_event import WebhookEvent
from payment_core.money import Money


@dataclass(frozen=True)
class Payment:
    payment_id: UUID
    merchant_id: UUID
    amount: Money
    status: PaymentStatus
    # --- Section 9 traceability -------------------------------------------
    customer_id: UUID | None = None
    order_id: UUID | None = None  # the merchant's order this payment settles
    provider_id: UUID | None = None
    provider_payment_id: str | None = None  # provider-side transaction id
    last_transaction_id: UUID | None = None  # most recent internal transaction
    current_payment_attempt_id: UUID | None = None
    previous_status: PaymentStatus | None = None
    verification_result: str | None = None
    payment_method: PaymentMethod | None = None
    idempotency_key: str | None = None
    reference: str | None = None  # merchant's own reference
    description: str | None = None
    initiated_by: str | None = None
    #: When the payment was actually initiated with the provider.
    #:
    #: Optional, and nullable in the schema to match: a payment in ``CREATED`` has
    #: not been sent to a provider yet, so it genuinely has no initiation time.
    #: Defaulting it to "now" would record an initiation that never happened.
    initiated_at: datetime | None = None
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime | None = None
    # --- child history -----------------------------------------------------
    attempts: tuple[PaymentAttempt, ...] = ()
    transactions: tuple[Transaction, ...] = ()
    refunds: tuple[Refund, ...] = ()
    related_webhooks: tuple[WebhookEvent, ...] = ()
    audit_events: tuple[AuditEvent, ...] = ()
    risk_assessment: RiskAssessment | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.payment_id, UUID):
            raise TypeError("Payment.payment_id must be a UUID")
        if not isinstance(self.merchant_id, UUID):
            raise TypeError("Payment.merchant_id must be a UUID")
        if not isinstance(self.amount, Money):
            raise TypeError("Payment.amount must be Money, never a bare number")
        if self.amount.amount <= 0:
            raise ValueError("Payment.amount must be positive")
        if self.previous_status is not None and not isinstance(self.previous_status, PaymentStatus):
            raise TypeError("previous_status must be a PaymentStatus or None")
