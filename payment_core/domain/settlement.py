"""Settlement entity.

DELIBERATELY SEPARATE from Payment. "Payment completed" means the provider
captured funds; "Settlement completed" means funds actually moved to the
merchant's account. Conflating the two (risk AR-3) causes wrong financial
bookkeeping. Settlement is a batch-level record that groups payments.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import SettlementStatus
from payment_core.money import Money


@dataclass(frozen=True)
class Settlement:
    settlement_id: UUID
    merchant_id: UUID
    provider_id: UUID
    amount: Money
    status: SettlementStatus = SettlementStatus.SCHEDULED
    payment_ids: tuple[UUID, ...] = ()
    external_ref: str | None = None
    scheduled_at: datetime = field(default_factory=utcnow)
    settled_at: datetime | None = None
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.settlement_id, UUID):
            raise TypeError("Settlement.settlement_id must be a UUID")
        if not isinstance(self.merchant_id, UUID):
            raise TypeError("Settlement.merchant_id must be a UUID")
        if not isinstance(self.provider_id, UUID):
            raise TypeError("Settlement.provider_id must be a UUID")
        if not isinstance(self.amount, Money):
            raise TypeError("Settlement.amount must be Money")
        if self.amount.amount <= 0:
            raise ValueError("Settlement.amount must be positive")
