"""Shared transactional workflows (Task 10, master spec Section 32).

These functions are the **single, reusable** implementation of the money-moving
state-transition and idempotent-creation flows. Both the FastAPI/SQLAlchemy
side and the Django side drive them with their own :class:`UnitOfWork`
(``payment_core.ports.repositories.UnitOfWork``), so there is **no duplicated
business logic** across the two frameworks (GLOBAL_RULES).

Section 32 flow for a state transition — implemented by
:func:`execute_state_transition`:

    verify payment → acquire row lock (SELECT ... FOR UPDATE) →
    validate current state via the Task 04 state machine → apply transition →
    write audit event → commit

All of that happens inside the single DB transaction owned by the caller's
UnitOfWork; the ``get_for_update`` row lock guarantees two concurrent
transitions serialize instead of both "winning" into conflicting states.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable
from uuid import UUID, uuid4

from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.enums import AuditAction, PaymentStatus
from payment_core.domain.payment import Payment
from payment_core.domain.state_machine import PaymentStateMachine
from payment_core.ports.repositories import UnitOfWork
from payment_core.services.idempotency import IdempotencyResult, IdempotencyService
from payment_core.services.idempotent_operations import IdempotentOperation

__all__ = [
    "CreatePaymentOutcome",
    "TransitionOutcome",
    "PaymentNotFoundError",
    "create_payment_idempotently",
    "execute_state_transition",
]


class PaymentNotFoundError(Exception):
    """A required payment row does not exist."""

    def __init__(self, payment_id: UUID) -> None:
        self.payment_id = payment_id
        super().__init__(f"Payment {payment_id} not found")


@dataclass(frozen=True)
class CreatePaymentOutcome:
    """Result of :func:`create_payment_idempotently`."""

    payment: Payment | None
    idempotency: IdempotencyResult


@dataclass(frozen=True)
class TransitionOutcome:
    """Result of :func:`execute_state_transition`."""

    payment: Payment
    audit: AuditEvent


def create_payment_idempotently(
    *,
    uow: UnitOfWork,
    idem: IdempotencyService,
    tenant_id: UUID,
    key: str,
    scope: str,
    fingerprint: str,
    operation: IdempotentOperation,
    build_payment: Callable[[], Payment],
) -> CreatePaymentOutcome:
    """Create a payment exactly once for an idempotency key.

    ``idem.check_or_create`` atomically claims the key (PostgreSQL unique
    constraint + ``ON CONFLICT DO NOTHING``). Only the single caller that
    observes ``kind == "new"`` proceeds to insert the payment; every other
    concurrent caller gets ``"in_flight"`` (or ``"completed"`` once the winner
    has committed) and creates nothing.

    The idempotency record is completed **in the same DB transaction** as the
    payment insert and its audit event (``uow.idempotency.mark_completed``),
    so the record and the result row are either both committed or both rolled
    back — no two-phase gap and no phantom COMPLETED record.
    """
    result = idem.check_or_create(
        key=key,
        scope=scope,
        request_fingerprint=fingerprint,
        operation=operation,
    )
    if result.kind != "new":
        return CreatePaymentOutcome(payment=None, idempotency=result)

    payment = build_payment()
    saved = uow.payments.create(uow.txn, payment)

    audit = AuditEvent(
        audit_id=uuid4(),
        action=AuditAction.CREATED,
        entity_type="Payment",
        entity_id=saved.payment_id,
        actor_id=None,
        previous_state=None,
        current_state=saved.status.value if saved.status else None,
        details={"idempotency_key": key},
    )
    uow.audit_events.append(uow.txn, tenant_id, audit)
    uow.idempotency.mark_completed(
        uow.txn, tenant_id, key, operation, str(saved.payment_id)
    )

    uow.commit()
    return CreatePaymentOutcome(
        payment=saved,
        idempotency=IdempotencyResult(kind="new", result_ref=str(saved.payment_id)),
    )


def execute_state_transition(
    *,
    uow: UnitOfWork,
    payment_id: UUID,
    target: PaymentStatus,
    actor: str | None = None,
    reason: str | None = None,
    commit: bool = True,
) -> TransitionOutcome:
    """Section 32: lock → validate → transition → audit → commit.

    The row lock (``get_for_update``) plus the Task 04 state machine guarantee
    that two concurrent attempts to move the same payment into the same state
    serialize: exactly one wins, the loser observes the new state and raises
    :exc:`InvalidStateTransitionError` (no lost update, no duplicate).

    :param commit: pass ``False`` when the caller has further writes that must
        land in the *same* transaction as this transition (the webhook pipeline
        records the notification's outcome atomically with the state change, and
        the refund service writes the refund row alongside it). The caller then
        owns the ``uow.commit()``. The lock is held until that commit either
        way, so deferring it does not weaken Section 32.
    """
    payment = uow.payments.get_for_update(uow.txn, payment_id)
    if payment is None:
        raise PaymentNotFoundError(payment_id)

    new_payment = PaymentStateMachine().transition(
        payment, target, reason=reason, actor=actor
    )
    audit = new_payment.audit_events[-1]

    saved = uow.payments.save(uow.txn, new_payment)
    uow.audit_events.append(uow.txn, saved.merchant_id, audit)
    if commit:
        uow.commit()
    return TransitionOutcome(payment=saved, audit=audit)
