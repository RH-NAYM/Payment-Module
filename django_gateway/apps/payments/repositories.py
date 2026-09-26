"""Django ORM repositories for payments (Task 10).

Implements the ``payment_core.ports.repositories`` payment, transaction and
refund contracts against the Django ORM models. ``txn`` is the framework
transaction handle (the default DB connection within a ``transaction.atomic``
block supplied by :class:`django_gateway.apps.unit_of_work.DjangoUnitOfWork`).

Row locking uses Django's ``select_for_update()`` (``SELECT ... FOR UPDATE``)
so the Section 32 flow serializes concurrent transitions.
"""
from __future__ import annotations

from uuid import UUID

from django.db import transaction
from django.db.models.functions import Coalesce

from payment_core.domain.payment import Payment
from payment_core.domain.refund import Refund
from payment_core.domain.transaction import Transaction
from payment_core.services.refund_service import RefundNotFoundError
from payment_core.services.repository_workflows import PaymentNotFoundError

from django_gateway.apps.payments.models import Payment as OrmPayment
from django_gateway.apps.payments.models import Refund as OrmRefund
from django_gateway.apps.payments.models import Transaction as OrmTransaction
from django_gateway.apps.repository_mappers import (
    orm_to_payment,
    orm_to_refund,
    orm_to_transaction,
    payment_to_orm,
    refund_to_orm,
    transaction_to_orm,
)


class DjangoPaymentRepository:
    def get(self, txn, payment_id: UUID) -> Payment | None:
        row = OrmPayment.objects.using(txn).filter(id=payment_id).first()
        return orm_to_payment(row) if row is not None else None

    def get_for_update(self, txn, payment_id: UUID) -> Payment | None:
        row = (
            OrmPayment.objects.using(txn)
            .select_for_update()
            .filter(id=payment_id)
            .first()
        )
        return orm_to_payment(row) if row is not None else None

    def get_by_idempotency_key(
        self, txn, tenant_id: UUID, idempotency_key: str
    ) -> Payment | None:
        row = (
            OrmPayment.objects.using(txn)
            .filter(tenant_id=tenant_id, idempotency_key=idempotency_key)
            .first()
        )
        return orm_to_payment(row) if row is not None else None

    def get_by_provider_payment_id(
        self, txn, provider_payment_id: str
    ) -> Payment | None:
        row = (
            OrmPayment.objects.using(txn)
            .filter(provider_payment_id=provider_payment_id)
            .first()
        )
        return orm_to_payment(row) if row is not None else None

    def create(self, txn, payment: Payment) -> Payment:
        row = payment_to_orm(payment)
        row.save(using=txn)
        row.refresh_from_db(using=txn)
        return orm_to_payment(row)

    def save(self, txn, payment: Payment) -> Payment:
        """Persist a state-machine-produced aggregate (status from Task 04).

        The repository never mutates status on its own; it only writes the
        status/previous_status already produced and validated by
        :class:`payment_core.domain.state_machine.PaymentStateMachine`.
        Un-mapped financial columns (``captured_amount``) are preserved.
        """
        row = OrmPayment.objects.using(txn).filter(id=payment.payment_id).first()
        if row is None:
            raise PaymentNotFoundError(payment.payment_id)
        row.status = payment.status.value
        row.previous_status = (
            payment.previous_status.value if payment.previous_status else None
        )
        row.provider_payment_id = payment.provider_payment_id
        row.idempotency_key = payment.idempotency_key
        row.updated_at = payment.updated_at
        row.save(
            using=txn,
            update_fields=[
                "status",
                "previous_status",
                "provider_payment_id",
                "idempotency_key",
                "updated_at",
            ],
        )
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

        ``Coalesce(updated_at, created_at)`` is the age basis, because a payment
        that never transitioned has a NULL ``updated_at`` and is precisely the
        kind of stuck row reconciliation exists to find. Oldest first, bounded by
        ``limit``, and NOT locked — the repair path re-reads under
        ``get_for_update``.
        """
        queryset = (
            OrmPayment.objects.using(txn)
            .annotate(age=Coalesce("updated_at", "created_at"))
            .filter(status__in=[s.value for s in statuses], age__lte=older_than)
        )
        if tenant_id is not None:
            queryset = queryset.filter(tenant_id=tenant_id)
        return [orm_to_payment(row) for row in queryset.order_by("age")[:limit]]


class DjangoTransactionRepository:
    def append(self, txn, tenant_id: UUID, transaction: Transaction) -> Transaction:
        row = transaction_to_orm(tenant_id, transaction)
        row.save(using=txn)
        return orm_to_transaction(row)


class DjangoRefundRepository:
    def get(self, txn, refund_id: UUID) -> Refund | None:
        row = OrmRefund.objects.using(txn).filter(id=refund_id).first()
        return orm_to_refund(row) if row is not None else None

    def create(self, txn, refund: Refund) -> Refund:
        row = refund_to_orm(refund)
        row.save(using=txn)
        return orm_to_refund(row)

    def save(self, txn, refund: Refund) -> Refund:
        """Persist a refund's lifecycle change (status / provider id).

        The status written here is what the Task 14 service derived from the
        provider's answer; the repository never invents it.
        """
        row = OrmRefund.objects.using(txn).filter(id=refund.refund_id).first()
        if row is None:
            raise RefundNotFoundError(refund.refund_id)
        row.status = refund.status.value
        row.provider_refund_id = refund.provider_refund_id
        row.reason = refund.reason
        row.updated_at = refund.updated_at
        row.save(
            using=txn,
            update_fields=["status", "provider_refund_id", "reason", "updated_at"],
        )
        return orm_to_refund(row)

    def list_for_payment(self, txn, payment_id: UUID) -> list[Refund]:
        """Every refund recorded against a payment (the ceiling's input set)."""
        rows = OrmRefund.objects.using(txn).filter(payment_id=payment_id)
        return [orm_to_refund(row) for row in rows]

    def get_by_idempotency_key(
        self, txn, tenant_id: UUID, idempotency_key: str
    ) -> Refund | None:
        row = (
            OrmRefund.objects.using(txn)
            .filter(tenant_id=tenant_id, idempotency_key=idempotency_key)
            .first()
        )
        return orm_to_refund(row) if row is not None else None
