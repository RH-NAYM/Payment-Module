"""PaymentAttempt entity.

A single attempt to push a payment through a provider. Retrying the same
payment creates NEW attempts rather than mutating an existing one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import PaymentAttemptStatus


@dataclass(frozen=True)
class PaymentAttempt:
    attempt_id: UUID
    payment_id: UUID
    provider_id: UUID | None = None
    status: PaymentAttemptStatus = PaymentAttemptStatus.PENDING
    provider_transaction_id: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    attempt_number: int = 1
    requested_at: datetime = field(default_factory=utcnow)
    completed_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.attempt_id, UUID):
            raise TypeError("PaymentAttempt.attempt_id must be a UUID")
        if not isinstance(self.payment_id, UUID):
            raise TypeError("PaymentAttempt.payment_id must be a UUID")
        if self.attempt_number < 1:
            raise ValueError("attempt_number must be >= 1")
