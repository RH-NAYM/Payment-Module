"""Test 2 (Task 10 acceptance): concurrent state transitions on the same payment
serialize correctly — no lost update, never two winners, never an impossible
transition.

Drives the shared ``execute_state_transition`` workflow (Section 32):
verify payment -> SELECT ... FOR UPDATE -> validate via the Task 04 state
machine -> apply transition -> write audit event -> commit.

With ``N`` threads all racing ``CREATED -> INITIATED`` on the same row, the row
lock (``get_for_update``) serializes them: the first to acquire the lock reads
``CREATED`` and wins, the others block until it commits, then read ``INITIATED``
and reject ``INITIATED -> INITIATED`` (invalid) with
:exc:`InvalidStateTransitionError`. Exactly one transition succeeds and exactly
one ``STATE_TRANSITION`` audit event is recorded.
"""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from datetime import datetime, timezone
from uuid import uuid4

from fastapi_gateway.app.infrastructure.db.models import Payment as OrmPayment
from fastapi_gateway.app.repositories.unit_of_work import SqlAlchemyUnitOfWork
from payment_core.domain.enums import AuditAction, PaymentStatus
from payment_core.exceptions import InvalidStateTransitionError
from payment_core.money import Money
from payment_core.services.repository_workflows import execute_state_transition

N_CONCURRENT = 8


def _insert_created_payment(db, payment_id):
    session = db.session_factory()
    now = datetime.now(timezone.utc)
    session.add(
        OrmPayment(
            id=payment_id,
            tenant_id=db.tenant_id,
            amount=Decimal("50.00"),
            captured_amount=0,
            currency="BDT",
            status=PaymentStatus.CREATED.value,
            created_at=now,
            updated_at=now,
        )
    )
    session.commit()
    session.close()


def _persisted_status(db, payment_id):
    session = db.session_factory()
    try:
        row = session.get(OrmPayment, payment_id)
        return row.status if row is not None else None
    finally:
        session.close()


def _state_transition_audit_count(db, payment_id):
    from fastapi_gateway.app.infrastructure.db.models import AuditEvent as OrmAudit

    session = db.session_factory()
    try:
        return (
            session.query(OrmAudit)
            .filter(
                OrmAudit.tenant_id == db.tenant_id,
                OrmAudit.entity_id == payment_id,
                OrmAudit.action == AuditAction.STATE_TRANSITION.value,
            )
            .count()
        )
    finally:
        session.close()


def test_concurrent_transitions_serialize(db):
    payment_id = uuid4()
    _insert_created_payment(db, payment_id)

    barrier = threading.Barrier(N_CONCURRENT)
    successes = []
    refusals = []
    lock = threading.Lock()

    def worker(index):
        barrier.wait()
        with SqlAlchemyUnitOfWork(db.session_factory) as uow:
            try:
                outcome = execute_state_transition(
                    uow=uow,
                    payment_id=payment_id,
                    target=PaymentStatus.INITIATED,
                    actor=f"worker-{index}",
                    reason="concurrency test",
                )
                with lock:
                    successes.append(outcome.payment.status)
            except InvalidStateTransitionError as exc:  # expected for all but the winner
                with lock:
                    refusals.append(exc)

    with ThreadPoolExecutor(max_workers=N_CONCURRENT) as pool:
        futures = [pool.submit(worker, i) for i in range(N_CONCURRENT)]
        for future in futures:
            future.result(timeout=60)

    # Exactly one caller won; every other caller was refused (no double win).
    assert len(successes) == 1, f"expected one winner, got {len(successes)}"
    assert len(refusals) == N_CONCURRENT - 1, (
        f"expected {N_CONCURRENT - 1} refusals, got {len(refusals)}"
    )
    assert successes[0] == PaymentStatus.INITIATED

    # Persisted state and audit trail reflect exactly one transition.
    assert _persisted_status(db, payment_id) == PaymentStatus.INITIATED.value
    assert _state_transition_audit_count(db, payment_id) == 1
