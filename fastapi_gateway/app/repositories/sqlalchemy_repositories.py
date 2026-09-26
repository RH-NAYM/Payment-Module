"""Concrete SQLAlchemy repositories (FastAPI side, Task 10).

These implement the ``payment_core.ports.repositories`` protocols against the
Task 09 SQLAlchemy schema. They are the ONLY place ORM model types appear; all
inputs/outputs are ``payment_core`` domain entities (converted via
``mappers``). ``txn`` is the framework transaction handle — here a SQLAlchemy
:class:`~sqlalchemy.orm.Session`.

Row locking: ``PaymentRepository.get_for_update`` issues ``SELECT ... FOR
UPDATE`` so the Section 32 flow (lock → validate → apply → audit → commit)
serializes concurrent transitions.
"""
from __future__ import annotations

from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.enums import WebhookEventStatus
from payment_core.domain.idempotency_record import IdempotencyRecord
from payment_core.domain.payment import Payment
from payment_core.domain.reconciliation_record import ReconciliationRecord
from payment_core.domain.refund import Refund
from payment_core.domain.transaction import Transaction
from payment_core.domain.webhook_event import WebhookEvent
from payment_core.exceptions import IdempotencyConflictError
from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.refund_service import RefundNotFoundError
from payment_core.services.repository_workflows import PaymentNotFoundError

from fastapi_gateway.app.infrastructure.db.models import (
    AuditEvent as OrmAuditEvent,
)
from fastapi_gateway.app.infrastructure.db.models import (
    IdempotencyRecord as OrmIdempotencyRecord,
)
from fastapi_gateway.app.infrastructure.db.models import Payment as OrmPayment
from fastapi_gateway.app.infrastructure.db.models import (
    ReconciliationRecord as OrmReconciliationRecord,
)
from fastapi_gateway.app.infrastructure.db.models import Refund as OrmRefund
from fastapi_gateway.app.infrastructure.db.models import Transaction as OrmTransaction
from fastapi_gateway.app.infrastructure.db.models import WebhookEvent as OrmWebhookEvent
from fastapi_gateway.app.repositories.mappers import (
    audit_to_orm,
    idem_record_to_orm,
    orm_to_idem_record,
    orm_to_payment,
    orm_to_reconciliation,
    orm_to_refund,
    orm_to_transaction,
    orm_to_webhook,
    payment_to_orm,
    reconciliation_to_orm,
    refund_to_orm,
    transaction_to_orm,
    webhook_to_orm,
)


class SqlAlchemyPaymentRepository:
    def get(self, txn, payment_id: UUID) -> Payment | None:
        row = txn.get(OrmPayment, payment_id)
        return orm_to_payment(row) if row is not None else None

    def get_for_update(self, txn, payment_id: UUID) -> Payment | None:
        stmt = select(OrmPayment).where(OrmPayment.id == payment_id).with_for_update()
        row = txn.scalars(stmt).first()
        return orm_to_payment(row) if row is not None else None

    def get_by_idempotency_key(
        self, txn, tenant_id: UUID, idempotency_key: str
    ) -> Payment | None:
        stmt = select(OrmPayment).where(
            OrmPayment.tenant_id == tenant_id,
            OrmPayment.idempotency_key == idempotency_key,
        )
        row = txn.scalars(stmt).first()
        return orm_to_payment(row) if row is not None else None

    def get_by_provider_payment_id(
        self, txn, provider_payment_id: str
    ) -> Payment | None:
        stmt = select(OrmPayment).where(
            OrmPayment.provider_payment_id == provider_payment_id
        )
        row = txn.scalars(stmt).first()
        return orm_to_payment(row) if row is not None else None

    def create(self, txn, payment: Payment) -> Payment:
        row = payment_to_orm(payment)
        txn.add(row)
        txn.flush()
        return orm_to_payment(row)

    def save(self, txn, payment: Payment) -> Payment:
        """Persist a state-machine-produced aggregate.

        The ``status``/``previous_status`` written here came from
        :class:`payment_core.domain.state_machine.PaymentStateMachine` (the
        only thing that may change status) — the repository never mutates
        status on its own. Un-mapped financial columns (e.g.
        ``captured_amount``) are preserved.
        """
        row = txn.get(OrmPayment, payment.payment_id)
        if row is None:
            raise PaymentNotFoundError(payment.payment_id)
        row.status = payment.status.value
        row.previous_status = (
            payment.previous_status.value if payment.previous_status else None
        )
        row.provider_payment_id = payment.provider_payment_id
        row.idempotency_key = payment.idempotency_key
        row.updated_at = payment.updated_at
        txn.flush()
        return orm_to_payment(row)

    def find_stale(
        self,
        txn,
        statuses,
        older_than,
        *,
        tenant_id: UUID | None = None,
        limit: int = 100,
    ) -> list[Payment]:
        """Task 13 scan: non-terminal payments that have not moved recently.

        ``COALESCE(updated_at, created_at)`` is the age basis, because a payment
        that never transitioned has a NULL ``updated_at`` and is precisely the
        kind of stuck row reconciliation exists to find. Oldest first, bounded by
        ``limit``, and NOT locked — the repair path re-reads under
        ``get_for_update``.
        """
        age = func.coalesce(OrmPayment.updated_at, OrmPayment.created_at)
        stmt = (
            select(OrmPayment)
            .where(
                OrmPayment.status.in_([s.value for s in statuses]),
                age <= older_than,
            )
            .order_by(age.asc())
            .limit(limit)
        )
        if tenant_id is not None:
            stmt = stmt.where(OrmPayment.tenant_id == tenant_id)
        return [orm_to_payment(row) for row in txn.scalars(stmt).all()]


class SqlAlchemyTransactionRepository:
    def append(self, txn, tenant_id: UUID, transaction: Transaction) -> Transaction:
        row = transaction_to_orm(tenant_id, transaction)
        txn.add(row)
        txn.flush()
        return orm_to_transaction(row)


class SqlAlchemyRefundRepository:
    def get(self, txn, refund_id: UUID) -> Refund | None:
        row = txn.get(OrmRefund, refund_id)
        return orm_to_refund(row) if row is not None else None

    def create(self, txn, refund: Refund) -> Refund:
        row = refund_to_orm(refund)
        txn.add(row)
        txn.flush()
        return orm_to_refund(row)

    def save(self, txn, refund: Refund) -> Refund:
        """Persist a refund's lifecycle change (status / provider id).

        The refund row's ``status`` is what the Task 14 service derived from the
        provider's answer; the repository never invents it.
        """
        row = txn.get(OrmRefund, refund.refund_id)
        if row is None:
            raise RefundNotFoundError(refund.refund_id)
        row.status = refund.status.value
        row.provider_refund_id = refund.provider_refund_id
        row.reason = refund.reason
        row.updated_at = refund.updated_at
        txn.flush()
        return orm_to_refund(row)

    def list_for_payment(self, txn, payment_id: UUID) -> list[Refund]:
        """Every refund recorded against a payment (the ceiling's input set)."""
        stmt = select(OrmRefund).where(OrmRefund.payment_id == payment_id)
        return [orm_to_refund(row) for row in txn.scalars(stmt).all()]

    def get_by_idempotency_key(
        self, txn, tenant_id: UUID, idempotency_key: str
    ) -> Refund | None:
        stmt = select(OrmRefund).where(
            OrmRefund.tenant_id == tenant_id,
            OrmRefund.idempotency_key == idempotency_key,
        )
        row = txn.scalars(stmt).first()
        return orm_to_refund(row) if row is not None else None


class SqlAlchemyIdempotencyRepository:
    def get(
        self,
        txn,
        tenant_id: UUID,
        key: str,
        operation: IdempotentOperation,
    ) -> IdempotencyRecord | None:
        stmt = select(OrmIdempotencyRecord).where(
            OrmIdempotencyRecord.tenant_id == tenant_id,
            OrmIdempotencyRecord.idem_key == key,
            OrmIdempotencyRecord.operation == operation.value,
        )
        row = txn.scalars(stmt).first()
        return orm_to_idem_record(row) if row is not None else None

    def create(
        self,
        txn,
        tenant_id: UUID,
        record: IdempotencyRecord,
    ) -> IdempotencyRecord:
        row = idem_record_to_orm(tenant_id, record)
        txn.add(row)
        try:
            txn.flush()
        except IntegrityError as exc:
            raise IdempotencyConflictError(
                tenant_id, record.idempotency_key, record.operation
            ) from exc
        return orm_to_idem_record(row)

    def mark_completed(
        self,
        txn,
        tenant_id: UUID,
        key: str,
        operation: IdempotentOperation,
        result_ref: str,
    ) -> None:
        from datetime import datetime, timezone

        txn.execute(
            update(OrmIdempotencyRecord)
            .where(
                OrmIdempotencyRecord.tenant_id == tenant_id,
                OrmIdempotencyRecord.idem_key == key,
                OrmIdempotencyRecord.operation == operation.value,
            )
            .values(
                state="COMPLETED",
                result_ref=result_ref,
                entity_id=UUID(result_ref),
                completed_at=datetime.now(timezone.utc),
            )
        )
        txn.flush()


class SqlAlchemyWebhookEventRepository:
    def append(self, txn, tenant_id: UUID, event: WebhookEvent) -> WebhookEvent:
        row = webhook_to_orm(tenant_id, event)
        txn.add(row)
        txn.flush()
        return orm_to_webhook(row)

    def get_by_provider_event_id(
        self, txn, provider_event_id: str
    ) -> WebhookEvent | None:
        stmt = select(OrmWebhookEvent).where(
            OrmWebhookEvent.provider_event_id == provider_event_id
        )
        row = txn.scalars(stmt).first()
        return orm_to_webhook(row) if row is not None else None

    def update_status(
        self,
        txn,
        event_id: UUID,
        status: WebhookEventStatus,
        *,
        processed_at=None,
    ) -> None:
        from datetime import datetime as _dt, timezone

        values: dict = {"status": status.value}
        if processed_at is not None or status in (
            WebhookEventStatus.APPLIED,
            WebhookEventStatus.FAILED,
            WebhookEventStatus.REJECTED,
            WebhookEventStatus.DUPLICATE_IGNORED,
            WebhookEventStatus.DEAD_LETTERED,
        ):
            values["processed_at"] = processed_at or _dt.now(timezone.utc)
        txn.execute(
            update(OrmWebhookEvent).where(OrmWebhookEvent.id == event_id).values(**values)
        )
        txn.flush()


class SqlAlchemyReconciliationRecordRepository:
    """Append-only reconciliation verdicts (Task 13)."""

    def append(
        self, txn, tenant_id: UUID, record: ReconciliationRecord
    ) -> ReconciliationRecord:
        row = reconciliation_to_orm(tenant_id, record)
        txn.add(row)
        txn.flush()
        return orm_to_reconciliation(row)

    def get(self, txn, record_id: UUID) -> ReconciliationRecord | None:
        row = txn.get(OrmReconciliationRecord, record_id)
        return orm_to_reconciliation(row) if row is not None else None

    def list_unresolved(self, txn, *, limit: int = 100) -> list[ReconciliationRecord]:
        """The human-review work queue: verdicts nobody has settled yet."""
        stmt = (
            select(OrmReconciliationRecord)
            .where(OrmReconciliationRecord.resolved_at.is_(None))
            .order_by(OrmReconciliationRecord.created_at.asc())
            .limit(limit)
        )
        return [orm_to_reconciliation(row) for row in txn.scalars(stmt).all()]


class SqlAlchemyAuditEventRepository:
    def append(self, txn, tenant_id: UUID, event: AuditEvent) -> AuditEvent:
        row = audit_to_orm(tenant_id, event)
        txn.add(row)
        txn.flush()
        return event

