"""Provider entity.

Represents a registered payment provider (bKash, Nagad, Rocket, Upay, cards,
banking). Providers are referenced by ID across other entities so the domain
stays decoupled from any concrete provider implementation.

The concrete adapter behind each provider lives under ``payment_core/providers/``
and is selected via capability discovery (Task 06); this entity only carries the
registration metadata.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import UUID

from payment_core.domain.enums import ProviderStatus


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class Provider:
    provider_id: UUID
    slug: str
    name: str
    status: ProviderStatus = ProviderStatus.ACTIVE
    # Capabilities are plain strings here; upgraded to a typed Capability enum
    # in Task 06 (provider abstraction layer).
    capabilities: tuple[str, ...] = ()
    created_at: datetime = field(default_factory=_utcnow)
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.provider_id, UUID):
            raise TypeError("Provider.provider_id must be a UUID")
        if not self.slug.strip():
            raise ValueError("Provider.slug must be non-empty")
        if not self.name.strip():
            raise ValueError("Provider.name must be non-empty")