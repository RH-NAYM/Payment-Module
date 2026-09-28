"""WebhookEvent entity.

A provider notification received by the gateway. Verification of signature,
timestamp, and replay protection is the job of the webhook pipeline (Task 12);
this entity carries the provenance and outcome fields so the result is
traceable. Sensitive payload content is never stored here — only a hash.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import WebhookEventStatus


@dataclass(frozen=True)
class WebhookEvent:
    event_id: UUID
    provider_id: UUID | None = None
    payment_id: UUID | None = None
    provider_event_id: str | None = None
    provider_payment_id: str | None = None
    status: WebhookEventStatus = WebhookEventStatus.RECEIVED
    signature_verified: bool | None = None
    replay_checked: bool | None = None
    # SHA-256 (or similar) hash of the raw payload; the payload itself is not
    # retained to avoid persisting something sensitive or unverifiable.
    payload_hash: str | None = None
    error: str | None = None
    # Task 12: a REDACTED copy of the raw payload may be persisted by the webhook
    # pipeline for retention; the raw, unredacted body is never stored here.
    payload: Mapping | None = None
    signature: str | None = None
    timestamp: str | None = None

    received_at: datetime = field(default_factory=utcnow)
    processed_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.event_id, UUID):
            raise TypeError("WebhookEvent.event_id must be a UUID")
        if self.payload_hash and not self.payload_hash.strip():
            raise ValueError("payload_hash must be non-empty if provided")
