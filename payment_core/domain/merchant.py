"""Merchant entity.

Represents a merchant/tenant that owns payments. With the multi-tenant
evolution (Task 15), merchant maps to a tenant and every tenant-scoped query is
structurally scoped by merchant_id at the repository layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow


@dataclass(frozen=True)
class Merchant:
    merchant_id: UUID
    name: str
    reference: str | None = None
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.merchant_id, UUID):
            raise TypeError("Merchant.merchant_id must be a UUID")
        if not self.name.strip():
            raise ValueError("Merchant.name must be non-empty")
