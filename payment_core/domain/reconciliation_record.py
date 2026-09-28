"""ReconciliationRecord entity.

Captures the outcome of comparing an internal record against a provider's view
of the same money movement (amount, status). Populated and resolved by the
reconciliation engine (Task 13). This is where mismatches and their repair are
recorded.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import ReconciliationStatus
from payment_core.money import Money


@dataclass(frozen=True)
class ReconciliationRecord:
    record_id: UUID
    provider_id: UUID
    provider_amount: Money
    internal_amount: Money | None = None
    status: ReconciliationStatus = ReconciliationStatus.PENDING
    payment_id: UUID | None = None
    settlement_id: UUID | None = None
    provider_transaction_id: str | None = None
    raw_statement_ref: str | None = None
    discrepancy: str | None = None
    checked_at: datetime = field(default_factory=utcnow)
    resolved_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.record_id, UUID):
            raise TypeError("ReconciliationRecord.record_id must be a UUID")
        if not isinstance(self.provider_id, UUID):
            raise TypeError("ReconciliationRecord.provider_id must be a UUID")
        if not isinstance(self.provider_amount, Money):
            raise TypeError("provider_amount must be Money")
