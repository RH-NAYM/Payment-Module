"""Refund entity.

A full or partial refund of a payment. Refund safety (a refund can never exceed
what was captured) is enforced by the refund service (Task 14); this entity
records the refund request and its lifecycle. The aggregate of partial refunds
must never exceed the captured amount.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import RefundStatus
from payment_core.money import Money


@dataclass(frozen=True)
class Refund:
    refund_id: UUID
    payment_id: UUID
    merchant_id: UUID
    amount: Money
    status: RefundStatus = RefundStatus.PENDING
    reason: str | None = None
    idempotency_key: str | None = None
    provider_id: UUID | None = None
    provider_refund_id: str | None = None
    initiated_by: str | None = None
    initiated_at: datetime = field(default_factory=utcnow)
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.refund_id, UUID):
            raise TypeError("Refund.refund_id must be a UUID")
        if not isinstance(self.payment_id, UUID):
            raise TypeError("Refund.payment_id must be a UUID")
        if not isinstance(self.merchant_id, UUID):
            raise TypeError("Refund.merchant_id must be a UUID")
        if not isinstance(self.amount, Money):
            raise TypeError("Refund.amount must be Money, never a bare number")
        if self.amount.amount <= 0:
            raise ValueError("Refund.amount must be positive")
