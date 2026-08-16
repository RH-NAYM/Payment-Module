"""PaymentMethod entity.

A reference to a customer's payment instrument. SECURITY: never stores a raw
PAN or CVV — only a token / last-4 / masked reference produced by an
appropriate tokenisation/vaulting step (see the security layer, Task 08).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import PaymentMethodType


@dataclass(frozen=True)
class PaymentMethod:
    method_id: UUID
    type: PaymentMethodType
    customer_id: UUID | None = None
    provider_id: UUID | None = None
    # Only the last 4 digits of a card, if applicable. Never the full PAN.
    pan_last4: str | None = None
    # A provider/vault reference used to charge without holding card data.
    token: str | None = None
    # Masked or encrypted wallet/account identifier (e.g. bKash number).
    wallet_number: str | None = None
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.method_id, UUID):
            raise TypeError("PaymentMethod.method_id must be a UUID")
        if self.type == PaymentMethodType.CARD:
            if self.pan_last4 is None and self.token is None:
                raise ValueError(
                    "Card method must carry pan_last4 (4 digits) or a token"
                )
            if self.pan_last4 is not None and (
                len(self.pan_last4) != 4 or not self.pan_last4.isdigit()
            ):
                raise ValueError("pan_last4 must be exactly 4 digits")