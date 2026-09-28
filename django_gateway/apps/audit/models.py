"""Audit model: ``audit_events``. {T}, strictly append-only (never soft-deleted)."""

from __future__ import annotations

import uuid

from django.db import models
from django.db.models import Index
from django.db.models.functions import Now

from django_gateway.apps.merchants.models import Tenant

NOW = Now()


class AuditEvent(models.Model):
    """An immutable audit/event trail entry. {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    entity_type = models.CharField(max_length=64)
    entity_id = models.UUIDField(blank=True, null=True)
    action = models.CharField(max_length=64)
    actor_id = models.CharField(max_length=255, blank=True, null=True)
    previous_state = models.CharField(max_length=64, blank=True, null=True)
    current_state = models.CharField(max_length=64, blank=True, null=True)
    details = models.JSONField(blank=True, null=True)
    correlation_id = models.CharField(max_length=255, blank=True, null=True)
    occurred_at = models.DateTimeField(db_default=NOW)

    class Meta:
        app_label = "audit"
        db_table = "audit_events"
        indexes = [
            Index(
                fields=["tenant", "entity_type", "entity_id"],
                name="ix_audit_events_tenant_entity",
            ),
            Index(
                fields=["tenant", "occurred_at"],
                name="ix_audit_tenant_occurred",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.entity_type}:{self.entity_id} {self.action}"
