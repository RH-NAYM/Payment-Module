"""RiskAssessment entity.

Result of assessing fraud/risk for a payment (before/after creation). Populated
by the risk service; a BLOCKED assessment must prevent money-moving transitions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import RiskLevel


@dataclass(frozen=True)
class RiskAssessment:
    assessment_id: UUID
    payment_id: UUID
    level: RiskLevel
    score: int | None = None
    reason_codes: tuple[str, ...] = ()
    assessed_at: datetime = field(default_factory=utcnow)

    def __post_init__(self) -> None:
        if not isinstance(self.assessment_id, UUID):
            raise TypeError("RiskAssessment.assessment_id must be a UUID")
        if not isinstance(self.payment_id, UUID):
            raise TypeError("RiskAssessment.payment_id must be a UUID")
        if self.score is not None and not (0 <= self.score <= 100):
            raise ValueError("score must be between 0 and 100 when provided")
