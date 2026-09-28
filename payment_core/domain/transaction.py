"""Transaction entity.

An append-only, immutable record of one money movement (capture, refund,
settlement, disburse, …). Transactions are NEVER mutated in place — a new
record is appended for every step, preserving a complete audit trail of what
money did and when (See Section 9 traceability).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import TransactionStatusCode, TransactionType
from payment_core.money import Money


@dataclass(frozen=True)
class Transaction:
    transaction_id: UUID
    payment_id: UUID
    merchant_id: UUID
    type: TransactionType
    status: TransactionStatusCode
    amount: Money
    provider_id: UUID | None = None
    provider_transaction_id: str | None = None
    initiated_by: str | None = None
    initiated_at: datetime = field(default_factory=utcnow)
    created_at: datetime = field(default_factory=utcnow)
    verification_result: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.transaction_id, UUID):
            raise TypeError("Transaction.transaction_id must be a UUID")
        if not isinstance(self.payment_id, UUID):
            raise TypeError("Transaction.payment_id must be a UUID")
        if not isinstance(self.amount, Money):
            raise TypeError("Transaction.amount must be a Money value, never a bare number")
