"""Django ORM repository for the append-only audit trail (Task 10)."""
from __future__ import annotations

from uuid import UUID

from payment_core.domain.audit_event import AuditEvent

from django_gateway.apps.audit.models import AuditEvent as OrmAuditEvent
from django_gateway.apps.repository_mappers import audit_to_orm


class DjangoAuditEventRepository:
    def append(self, txn, tenant_id: UUID, event: AuditEvent) -> AuditEvent:
        row = audit_to_orm(tenant_id, event)
        row.save(using=txn)
        return event
