"""Webhook model: ``webhook_events``. {T}, append-only (never soft-deleted)."""

from __future__ import annotations

import uuid

from django.db import models
from django.db.models import Index, UniqueConstraint
from django.db.models.functions import Now

from django_gateway.apps.merchants.models import Tenant
from django_gateway.apps.providers.models import Provider

NOW = Now()


class WebhookEvent(models.Model):
    """An inbound provider webhook event. {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    provider = models.ForeignKey(
        Provider,
        on_delete=models.SET_NULL,
        db_column="provider_id",
        blank=True,
        null=True,
        db_index=False,
    )
    provider_event_id = models.CharField(max_length=255, blank=True, null=True)
    provider_webhook_id = models.CharField(max_length=255, blank=True, null=True)
    event_type = models.CharField(max_length=64)
    payload = models.JSONField(blank=True, null=True)
    # Task 12: SHA-256 of the canonical raw body. Only a redacted copy of the
    # body is retained, so the hash is what proves what was received.
    payload_hash = models.CharField(max_length=64, blank=True, null=True)
    signature = models.TextField(blank=True, null=True)
    received_at = models.DateTimeField(db_default=NOW)
    status = models.CharField(max_length=32, default="RECEIVED")
    processed_at = models.DateTimeField(blank=True, null=True)
    created_at = models.DateTimeField(db_default=NOW)

    class Meta:
        app_label = "webhooks"
        db_table = "webhook_events"
        constraints = [
            UniqueConstraint(
                fields=["provider", "provider_webhook_id"],
                name="uq_webhook_provider_webhook_id",
            ),
            # Task 12 replay protection: the same provider event id can never be
            # stored twice — the hard DB backstop behind the service-level check.
            UniqueConstraint(
                fields=["provider", "provider_event_id"],
                condition=models.Q(provider_event_id__isnull=False),
                name="uq_webhook_events_provider_event_id",
            ),
        ]
        indexes = [
            Index(fields=["tenant", "status"], name="ix_webhook_tenant_status"),
            Index(fields=["tenant", "created_at"], name="ix_webhook_tenant_created"),
        ]

    def __str__(self) -> str:
        return f"{self.event_type} {self.provider_event_id or ''}"
