"""Customer entity.

The buyer/payee. Referenced by Payment. Personal data is kept minimal and any
sensitive fields should be encrypted by the security layer (Task 08) before
persistence — never stored in plaintext here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow


@dataclass(frozen=True)
class Customer:
    customer_id: UUID
    merchant_id: UUID | None = None
    name: str | None = None
    email: str | None = None
    reference: str | None = None
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.customer_id, UUID):
            raise TypeError("Customer.customer_id must be a UUID")
