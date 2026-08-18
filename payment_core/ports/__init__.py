"""Payment core — Ports (interfaces / contracts).

The ``PaymentProvider`` port is the strict contract every provider adapter
implements, and the repository / unit-of-work ports are the strict contract
every persistence layer (SQLAlchemy, Django ORM) implements. These are
interfaces only — no concrete provider or persistence logic lives here.
Importing this package must NOT pull in any framework or provider SDK.
"""

from __future__ import annotations

from payment_core.ports.payment_provider import (
    Capability,
    NotSupportedError,
    PaymentProvider,
    require_supported,
)
from payment_core.ports.repositories import (
    AuditEventRepository,
    IdempotencyRepository,
    PaymentRepository,
    RefundRepository,
    TransactionRepository,
    UnitOfWork,
    WebhookEventRepository,
)

__all__ = [
    # provider port
    "Capability",
    "NotSupportedError",
    "PaymentProvider",
    "require_supported",
    # repository / unit-of-work ports
    "PaymentRepository",
    "TransactionRepository",
    "RefundRepository",
    "IdempotencyRepository",
    "WebhookEventRepository",
    "AuditEventRepository",
    "UnitOfWork",
]
