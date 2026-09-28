"""IdempotencyRecord entity.

A row that makes a client-submitted operation (e.g. "create payment") safe to
replay: the same idempotency_key + operation always maps back to one entity.
Used by the idempotency/concurrency service (Task 07). Immutable snapshot of a
single record's state.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import IdempotencyState


@dataclass(frozen=True)
class IdempotencyRecord:
    record_id: UUID
    idempotency_key: str
    operation: str
    state: IdempotencyState
    entity_type: str | None = None
    entity_id: UUID | None = None
    fingerprint: str | None = None
    result_ref: str | None = None
    created_at: datetime = field(default_factory=utcnow)
    completed_at: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.record_id, UUID):
            raise TypeError("IdempotencyRecord.record_id must be a UUID")
        if not self.idempotency_key.strip():
            raise ValueError("idempotency_key must be non-empty")
        if not self.operation.strip():
            raise ValueError("operation must be non-empty")
