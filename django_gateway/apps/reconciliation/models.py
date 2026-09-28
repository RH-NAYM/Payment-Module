"""Reconciliation model: ``reconciliation_records``. {T}, append-only."""

from __future__ import annotations

import uuid
from decimal import Decimal

from django.db import models
from django.db.models import CheckConstraint, Index
from django.db.models.functions import Now

from django_gateway.apps.core.models import Currency
from django_gateway.apps.merchants.models import Tenant
from django_gateway.apps.payments.models import Payment
from django_gateway.apps.providers.models import Provider

NOW = Now()


class ReconciliationRecord(models.Model):
    """A scheduled reconciliation check for a payment/provider. {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    payment = models.ForeignKey(
        Payment,
        on_delete=models.SET_NULL,
        db_column="payment_id",
        blank=True,
        null=True,
    )
    provider = models.ForeignKey(
        Provider,
        on_delete=models.SET_NULL,
        db_column="provider_id",
        blank=True,
        null=True,
        db_index=False,
    )
    expected_amount = models.DecimalField(max_digits=19, decimal_places=2)
    actual_amount = models.DecimalField(max_digits=19, decimal_places=2, blank=True, null=True)
    currency = models.ForeignKey(
        Currency,
        on_delete=models.PROTECT,
        db_column="currency",
        db_index=False,
    )
    status = models.CharField(max_length=32, default="PENDING")
    # Task 13: which provider transaction was compared, and — when the verdict
    # was UNRESOLVABLE — what disagreed, so a human can act on the row.
    provider_transaction_id = models.CharField(max_length=255, blank=True, null=True)
    discrepancy = models.TextField(blank=True, null=True)
    matched_at = models.DateTimeField(blank=True, null=True)
    resolved_at = models.DateTimeField(blank=True, null=True)
    created_at = models.DateTimeField(db_default=NOW)

    class Meta:
        app_label = "reconciliation"
        db_table = "reconciliation_records"
        constraints = [
            CheckConstraint(
                condition=models.Q(expected_amount__gte=Decimal("0")),
                name="ck_reconc_expected_nonneg",
            ),
            CheckConstraint(
                condition=models.Q(actual_amount__isnull=True)
                | models.Q(actual_amount__gte=Decimal("0")),
                name="ck_reconciliation_actual_nonnegative",
            ),
        ]
        indexes = [
            Index(fields=["tenant", "status"], name="ix_reconc_tenant_status"),
            Index(fields=["tenant", "created_at"], name="ix_reconc_tenant_created"),
            Index(
                fields=["provider_transaction_id"],
                name="ix_reconc_provider_txn_id",
            ),
            # The human-review work queue (Task 13).
            Index(
                fields=["tenant", "created_at"],
                condition=models.Q(resolved_at__isnull=True),
                name="ix_reconciliation_unresolved",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.status} expected={self.expected_amount}"
