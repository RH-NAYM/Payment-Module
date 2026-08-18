"""Payment core — Services.

Business use-case orchestration that stays framework-free. This package
currently exposes:

* the idempotency service contract and its PostgreSQL backend (Task 10),
* the idempotent-operation catalog (Task 07),
* the shared transactional repository workflows (Task 10, Section 32).
"""

from __future__ import annotations

from payment_core.services.idempotency import IdempotencyResult, IdempotencyService
from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.postgres_idempotency import PostgresIdempotencyService
from payment_core.services.repository_workflows import (
    CreatePaymentOutcome,
    PaymentNotFoundError,
    TransitionOutcome,
    create_payment_idempotently,
    execute_state_transition,
)

__all__ = [
    "IdempotencyResult",
    "IdempotencyService",
    "IdempotentOperation",
    "PostgresIdempotencyService",
    "CreatePaymentOutcome",
    "TransitionOutcome",
    "PaymentNotFoundError",
    "create_payment_idempotently",
    "execute_state_transition",
]

