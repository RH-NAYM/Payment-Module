"""Test 1 (Task 10 acceptance): N concurrent identical payment creations with the
same idempotency key produce exactly ONE persisted payment.

This is the canonical Section 11 / Task 07 concurrency scenario. The
serialization is enforced by the PostgreSQL unique constraint on
``idempotency_records(tenant_id, idem_key, operation)`` (Task 09 schema) plus
``PostgresIdempotencyService.check_or_create``'s ``INSERT ... ON CONFLICT DO
NOTHING RETURNING`` (Task 10). Only the single caller that observes
``kind == \"new\"`` proceeds to insert a payment; every other concurrent caller
creates nothing.

The shared ``create_payment_idempotently`` workflow is used so the payment row,
its ``CREATED`` audit event and the idempotency ``COMPLETED`` marker all commit
in the SAME transaction as the winning call.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from uuid import uuid4

from fastapi_gateway.app.repositories.unit_of_work import SqlAlchemyUnitOfWork
from payment_core.domain.enums import AuditAction, PaymentStatus
from payment_core.domain.payment import Payment
from payment_core.money import Money
from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.postgres_idempotency import PostgresIdempotencyService
from payment_core.services.repository_workflows import create_payment_idempotently

N_CONCURRENT = 8


def _build_payment(tenant_id, idempotency_key):
    return Payment(
        payment_id=uuid4(),
        merchant_id=tenant_id,
        amount=Money(Decimal("100.00"), "BDT"),
        status=PaymentStatus.CREATED,
        idempotency_key=idempotency_key,
    )


def _persisted_payments(db, idempotency_key):
    from fastapi_gateway.app.infrastructure.db.models import Payment as OrmPayment

    session = db.session_factory()
    try:
        return (
            session.query(OrmPayment)
            .filter(
                OrmPayment.tenant_id == db.tenant_id,
                OrmPayment.idempotency_key == idempotency_key,
            )
            .all()
        )
    finally:
        session.close()


def test_concurrent_identical_creations_produce_one_payment(db):
    idem_key = f"reuse-{uuid4()}"
    service = PostgresIdempotencyService(connect=db.raw_connect, tenant_id=db.tenant_id)
    barrier = threading.Barrier(N_CONCURRENT)
    outcomes = []
    outcomes_lock = threading.Lock()

    def worker(index):
        # Every thread races to claim the same idempotency key.
        barrier.wait()
        with SqlAlchemyUnitOfWork(db.session_factory) as uow:
            outcome = create_payment_idempotently(
                uow=uow,
                idem=service,
                tenant_id=db.tenant_id,
                key=idem_key,
                scope="payments",
                fingerprint=f"fp-{index}",
                operation=IdempotentOperation.CREATE_PAYMENT,
                build_payment=lambda: _build_payment(db.tenant_id, idem_key),
            )
            with outcomes_lock:
                outcomes.append(outcome)

    with ThreadPoolExecutor(max_workers=N_CONCURRENT) as pool:
        futures = [pool.submit(worker, i) for i in range(N_CONCURRENT)]
        for future in futures:
            # Surface any unexpected exception in a worker thread.
            future.result(timeout=60)

    # -- Exactly one payment persisted for this key ---------------------------
    persisted = _persisted_payments(db, idem_key)
    assert len(persisted) == 1, (
        f"expected exactly 1 payment for key {idem_key!r}, got {len(persisted)}"
    )
    winner = persisted[0]
    assert winner.status == PaymentStatus.CREATED.value

    # -- Each call either created (the winner) or returned an existing result --
    created = [o for o in outcomes if o.payment is not None]
    replayed = [o for o in outcomes if o.payment is None]
    assert len(created) == 1
    assert len(replayed) == N_CONCURRENT - 1
    for outcome in replayed:
        assert outcome.idempotency.kind in ("in_flight", "completed")
        assert outcome.idempotency.kind != "new"

    # -- The idempotency record is completed exactly once with the winner's id --
    from fastapi_gateway.app.infrastructure.db.models import (
        IdempotencyRecord as OrmIdemRecord,
    )

    session = db.session_factory()
    try:
        rows = (
            session.query(OrmIdemRecord)
            .filter(
                OrmIdemRecord.tenant_id == db.tenant_id,
                OrmIdemRecord.idem_key == idem_key,
                OrmIdemRecord.operation == IdempotentOperation.CREATE_PAYMENT.value,
            )
            .all()
        )
    finally:
        session.close()
    assert len(rows) == 1
    assert rows[0].state == "COMPLETED"
    assert rows[0].result_ref == str(winner.id)

    # -- The winning payment got exactly one CREATED audit event ---------------
    from fastapi_gateway.app.infrastructure.db.models import AuditEvent as OrmAudit

    session = db.session_factory()
    try:
        audit = (
            session.query(OrmAudit)
            .filter(
                OrmAudit.tenant_id == db.tenant_id,
                OrmAudit.entity_type == "Payment",
                OrmAudit.entity_id == winner.id,
            )
            .all()
        )
    finally:
        session.close()
    assert [a.action for a in audit] == [AuditAction.CREATED.value]
