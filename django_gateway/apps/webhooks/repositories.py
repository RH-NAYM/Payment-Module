"""Django ORM repository for webhook events (Task 10)."""
from __future__ import annotations

from uuid import UUID

from payment_core.domain.webhook_event import WebhookEvent

from django_gateway.apps.repository_mappers import (
    orm_to_webhook,
    webhook_to_orm,
)
from django_gateway.apps.webhooks.models import WebhookEvent as OrmWebhookEvent


class DjangoWebhookEventRepository:
    def append(self, txn, tenant_id: UUID, event: WebhookEvent) -> WebhookEvent:
        row = webhook_to_orm(tenant_id, event)
        row.save(using=txn)
        return orm_to_webhook(row)

    def get_by_provider_event_id(
        self, txn, provider_event_id: str
    ) -> WebhookEvent | None:
        row = (
            OrmWebhookEvent.objects.using(txn)
            .filter(provider_event_id=provider_event_id)
            .first()
        )
        return orm_to_webhook(row) if row is not None else None

    def update_status(
        self,
        txn,
        event_id: UUID,
        status,
        *,
        processed_at=None,
    ) -> None:
        from datetime import datetime, timezone

        from payment_core.domain.enums import WebhookEventStatus

        values = {"status": status.value}
        terminal = (
            WebhookEventStatus.APPLIED,
            WebhookEventStatus.FAILED,
            WebhookEventStatus.REJECTED,
            WebhookEventStatus.DUPLICATE_IGNORED,
            WebhookEventStatus.DEAD_LETTERED,
        )
        if processed_at is not None or status in terminal:
            values["processed_at"] = processed_at or datetime.now(timezone.utc)
        OrmWebhookEvent.objects.using(txn).filter(id=event_id).update(**values)
