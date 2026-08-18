"""Core models: ``currencies`` (global catalog) and ``idempotency_records``.

Logical schema source: ``docs/05_ERD.md``. Mirrors the SQLAlchemy models in
``fastapi_gateway/app/infrastructure/db/models.py``.
"""
from __future__ import annotations

import uuid

from django.db import models
from django.db.models import CheckConstraint, Index, UniqueConstraint
from django.db.models.functions import Now

from django_gateway.apps.core.fields import FixedCharField

NOW = Now()


class Currency(models.Model):
    """Global ISO-4217 currency catalog (not tenant-scoped)."""

    code = FixedCharField(max_length=3, primary_key=True)
    name = models.CharField(max_length=64)
    precision = models.IntegerField()
    symbol = models.CharField(max_length=8, blank=True, null=True)
    subunit = models.CharField(max_length=32, blank=True, null=True)
    is_active = models.BooleanField(default=True, db_default=True)
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "core"
        db_table = "currencies"

    def __str__(self) -> str:
        return f"{self.code} ({self.name})"


class IdempotencyRecord(models.Model):
    """Idempotency keys (Task 07) — tenant-scoped {T}, append-only."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(
        "merchants.Tenant",
        on_delete=models.PROTECT,
        db_column="tenant_id",
    )
    idem_key = models.CharField(max_length=128)
    operation = models.CharField(max_length=64)
    scope = models.CharField(max_length=64)
    fingerprint = models.TextField(blank=True, null=True)
    state = models.CharField(max_length=32)
    entity_type = models.CharField(max_length=64, blank=True, null=True)
    entity_id = models.UUIDField(blank=True, null=True)
    result_ref = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(db_default=NOW)
    completed_at = models.DateTimeField(blank=True, null=True)

    class Meta:
        app_label = "core"
        db_table = "idempotency_records"
        constraints = [
            UniqueConstraint(
                fields=["tenant", "idem_key", "operation"],
                name="uq_idem_tenant_key_operation",
            ),
        ]
        indexes = [
            Index(fields=["tenant", "state"], name="ix_idempotency_tenant_state"),
        ]

    def __str__(self) -> str:
        return f"{self.operation}:{self.idem_key}"
