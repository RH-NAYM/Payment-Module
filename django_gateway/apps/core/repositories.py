"""Django ORM repository for idempotency records (Task 10)."""

from __future__ import annotations

from datetime import UTC
from uuid import UUID

from django.db import IntegrityError

from django_gateway.apps.core.models import IdempotencyRecord as OrmIdempotencyRecord
from django_gateway.apps.repository_mappers import (
    idem_record_to_orm,
    orm_to_idem_record,
)
from payment_core.domain.idempotency_record import IdempotencyRecord
from payment_core.exceptions import IdempotencyConflictError
from payment_core.services.idempotent_operations import IdempotentOperation


class DjangoIdempotencyRepository:
    def get(
        self,
        txn,
        tenant_id: UUID,
        key: str,
        operation: IdempotentOperation,
    ) -> IdempotencyRecord | None:
        row = (
            OrmIdempotencyRecord.objects.using(txn)
            .filter(
                tenant_id=tenant_id,
                idem_key=key,
                operation=operation.value,
            )
            .first()
        )
        return orm_to_idem_record(row) if row is not None else None

    def create(
        self,
        txn,
        tenant_id: UUID,
        record: IdempotencyRecord,
    ) -> IdempotencyRecord:
        row = idem_record_to_orm(tenant_id, record)
        try:
            row.save(using=txn)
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
        from datetime import datetime

        OrmIdempotencyRecord.objects.using(txn).filter(
            tenant_id=tenant_id,
            idem_key=key,
            operation=operation.value,
            state="IN_PROGRESS",
        ).update(
            state="COMPLETED",
            result_ref=result_ref,
            entity_id=UUID(result_ref),
            completed_at=datetime.now(UTC),
        )
