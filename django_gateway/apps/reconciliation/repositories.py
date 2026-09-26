"""Django ORM repository for reconciliation records (Task 13).

Implements ``payment_core.ports.repositories.ReconciliationRecordRepository``
against the Django model, mirroring
``fastapi_gateway.app.repositories.sqlalchemy_repositories.SqlAlchemyReconciliationRecordRepository``
exactly — same contract, same semantics, no business logic in either.
"""
from __future__ import annotations

from uuid import UUID

from payment_core.domain.reconciliation_record import ReconciliationRecord

from django_gateway.apps.reconciliation.models import (
    ReconciliationRecord as OrmReconciliationRecord,
)
from django_gateway.apps.repository_mappers import (
    orm_to_reconciliation,
    reconciliation_to_orm,
)


class DjangoReconciliationRecordRepository:
    """Append-only reconciliation verdicts."""

    def append(
        self, txn, tenant_id: UUID, record: ReconciliationRecord
    ) -> ReconciliationRecord:
        row = reconciliation_to_orm(tenant_id, record)
        row.save(using=txn)
        return orm_to_reconciliation(row)

    def get(self, txn, record_id: UUID) -> ReconciliationRecord | None:
        row = (
            OrmReconciliationRecord.objects.using(txn).filter(id=record_id).first()
        )
        return orm_to_reconciliation(row) if row is not None else None

    def list_unresolved(self, txn, *, limit: int = 100) -> list[ReconciliationRecord]:
        """The human-review work queue: verdicts nobody has settled yet."""
        rows = (
            OrmReconciliationRecord.objects.using(txn)
            .filter(resolved_at__isnull=True)
            .order_by("created_at")[:limit]
        )
        return [orm_to_reconciliation(row) for row in rows]
