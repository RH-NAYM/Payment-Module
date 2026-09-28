"""AuditEvent entity.

A dimensionless, immutable event recording a meaningful action on an entity.
Every money-moving state transition must also append an AuditEvent so every
change is traceable to a who/when/what (See Section 9 traceability).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import AuditAction


@dataclass(frozen=True)
class AuditEvent:
    audit_id: UUID
    action: AuditAction
    entity_type: str
    entity_id: UUID | None
    occurred_at: datetime = field(default_factory=utcnow)
    actor_id: str | None = None
    previous_state: str | None = None
    current_state: str | None = None
    # Callers should pass an immutable mapping (or a MappingProxy) to preserve
    # the immutability invariant of this frozen dataclass.
    details: Mapping[str, str] = field(default_factory=dict)
    correlation_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.audit_id, UUID):
            raise TypeError("AuditEvent.audit_id must be a UUID")
        if not self.entity_type.strip():
            raise ValueError("AuditEvent.entity_type must be non-empty")
