"""Financial models: ``payment_methods, orders, payments, payment_attempts,
transactions, refunds, refund_attempts, settlements``.

Logical schema source: ``docs/05_ERD.md``. All are tenant-scoped {T}. Per the
soft-deletion policy these tables are append-only / state-machine-updated and
carry NO ``deleted_at``/``is_deleted``.

Money columns are ``DecimalField`` -> ``NUMERIC(19,2)`` (never FLOAT/REAL).
The cross-table ``refund.amount <= captured_amount`` rule cannot be a plain
CHECK; it is enforced app-side in Task 14 (see docs/05_ERD.md §6).
"""
from __future__ import annotations

import uuid
from decimal import Decimal

from django.db import models
from django.db.models import CheckConstraint, Index, Q, UniqueConstraint
from django.db.models.functions import Now

from django_gateway.apps.core.models import Currency
from django_gateway.apps.merchants.models import Customer, Tenant
from django_gateway.apps.providers.models import Provider

NOW = Now()


class PaymentMethod(models.Model):
    """A customer's saved payment method (tokenized, never raw PAN/CVV). {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    customer = models.ForeignKey(
        Customer,
        on_delete=models.SET_NULL,
        db_column="customer_id",
        blank=True,
        null=True,
    )
    method_type = models.CharField(max_length=32)
    method_ref = models.CharField(max_length=255, blank=True, null=True)
    status = models.CharField(max_length=32, default="ACTIVE")
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "payments"
        db_table = "payment_methods"
        indexes = [
            Index(fields=["tenant", "customer"], name="ix_paymethod_tenant_customer"),
        ]

    def __str__(self) -> str:
        return f"{self.method_type}:{self.method_ref or ''}"

class Order(models.Model):
    """A tenant order being paid for. {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    customer = models.ForeignKey(
        Customer,
        on_delete=models.SET_NULL,
        db_column="customer_id",
        blank=True,
        null=True,
    )
    order_number = models.CharField(max_length=128)
    amount = models.DecimalField(max_digits=19, decimal_places=2)
    currency = models.ForeignKey(
        Currency,
        on_delete=models.PROTECT,
        db_column="currency",
        db_index=False,
    )
    status = models.CharField(max_length=32, default="CREATED")
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "payments"
        db_table = "orders"
        constraints = [
            UniqueConstraint(
                fields=["tenant", "order_number"],
                name="uq_orders_tenant_order_number",
            ),
            CheckConstraint(
                condition=models.Q(amount__gte=Decimal("0")),
                name="ck_orders_amount_nonnegative",
            ),
        ]
        indexes = [
            Index(fields=["tenant", "status"], name="ix_orders_tenant_status"),
        ]

    def __str__(self) -> str:
        return self.order_number


class Payment(models.Model):
    """A payment for an order. State-machine driven (Task 04). {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    order = models.ForeignKey(
        Order,
        on_delete=models.SET_NULL,
        db_column="order_id",
        blank=True,
        null=True,
    )
    customer = models.ForeignKey(
        Customer,
        on_delete=models.SET_NULL,
        db_column="customer_id",
        blank=True,
        null=True,
    )
    provider = models.ForeignKey(
        Provider,
        on_delete=models.SET_NULL,
        db_column="provider_id",
        blank=True,
        null=True,
    )
    amount = models.DecimalField(max_digits=19, decimal_places=2)
    captured_amount = models.DecimalField(
        max_digits=19, decimal_places=2, default=Decimal("0"), db_default=Decimal("0")
    )
    currency = models.ForeignKey(
        Currency,
        on_delete=models.PROTECT,
        db_column="currency",
        db_index=False,
    )
    status = models.CharField(max_length=32)  # Task 04 states
    previous_status = models.CharField(max_length=32, blank=True, null=True)
    provider_payment_id = models.CharField(
        max_length=255, blank=True, null=True, db_index=True
    )
    idempotency_key = models.CharField(max_length=128, blank=True, null=True)
    initiated_at = models.DateTimeField(blank=True, null=True)
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "payments"
        db_table = "payments"
        constraints = [
            CheckConstraint(
                condition=models.Q(amount__gte=Decimal("0")),
                name="ck_payments_amount_nonnegative",
            ),
            CheckConstraint(
                condition=models.Q(captured_amount__gte=Decimal("0")),
                name="ck_payments_captured_nonneg",
            ),
            CheckConstraint(
                condition=models.Q(captured_amount__lte=models.F("amount")),
                name="ck_payments_captured_le_amount",
            ),
            UniqueConstraint(
                fields=["tenant", "idempotency_key"],
                condition=Q(idempotency_key__isnull=False),
                name="uq_payments_tenant_idem",
            ),
        ]
        indexes = [
            Index(fields=["tenant", "status"], name="ix_payments_tenant_status"),
            Index(fields=["tenant", "created_at"], name="ix_payments_tenant_created"),
            Index(fields=["tenant", "idempotency_key"], name="ix_payments_tenant_idem"),
        ]

    def __str__(self) -> str:
        return str(self.id)


class PaymentAttempt(models.Model):
    """One attempt of a payment through a provider. {T}, append-only."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    payment = models.ForeignKey(Payment, on_delete=models.PROTECT, db_column="payment_id")
    attempt_number = models.IntegerField()
    provider_account_id = models.UUIDField(blank=True, null=True)  # no FK (domain id)
    status = models.CharField(max_length=32)
    request_json = models.JSONField(blank=True, null=True)
    response_json = models.JSONField(blank=True, null=True)
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "payments"
        db_table = "payment_attempts"
        constraints = [
            CheckConstraint(
                condition=models.Q(attempt_number__gte=0),
                name="ck_pay_attempt_number_nonneg",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.payment_id} attempt {self.attempt_number}"


class Transaction(models.Model):
    """A money movement event on a payment. {T}, strictly append-only."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    payment = models.ForeignKey(Payment, on_delete=models.PROTECT, db_column="payment_id")
    txn_type = models.CharField(max_length=32)
    txn_status = models.CharField(max_length=32)
    amount = models.DecimalField(max_digits=19, decimal_places=2)
    currency = models.ForeignKey(
        Currency,
        on_delete=models.PROTECT,
        db_column="currency",
        db_index=False,
    )
    provider_transaction_id = models.CharField(
        max_length=255, blank=True, null=True, db_index=True
    )
    created_at = models.DateTimeField(db_default=NOW)

    class Meta:
        app_label = "payments"
        db_table = "transactions"
        constraints = [
            CheckConstraint(
                condition=models.Q(amount__gte=Decimal("0")),
                name="ck_transactions_amount_nonneg",
            ),
        ]
        indexes = [
            Index(fields=["tenant", "created_at"], name="ix_transactions_tenant_created"),
        ]

    def __str__(self) -> str:
        return f"{self.txn_type} {self.amount}"


class Refund(models.Model):
    """A refund against a payment. Task 14 enforces amount <= captured. {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    payment = models.ForeignKey(Payment, on_delete=models.PROTECT, db_column="payment_id")
    amount = models.DecimalField(max_digits=19, decimal_places=2)
    currency = models.ForeignKey(
        Currency,
        on_delete=models.PROTECT,
        db_column="currency",
        db_index=False,
    )
    status = models.CharField(max_length=32, default="PENDING")
    reason = models.TextField(blank=True, null=True)
    # Task 14: the provider's own refund id, so a refund webhook or a refund
    # reconciliation pass can find the local row it belongs to.
    provider_refund_id = models.CharField(max_length=255, blank=True, null=True)
    idempotency_key = models.CharField(max_length=128, blank=True, null=True)
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "payments"
        db_table = "refunds"
        constraints = [
            CheckConstraint(
                condition=models.Q(amount__gt=Decimal("0")),
                name="ck_refunds_amount_positive",
            ),
            UniqueConstraint(
                fields=["tenant", "idempotency_key"],
                condition=Q(idempotency_key__isnull=False),
                name="uq_refunds_tenant_idem",
            ),
        ]
        indexes = [
            Index(fields=["tenant", "status"], name="ix_refunds_tenant_status"),
            Index(fields=["provider_refund_id"], name="ix_refunds_provider_refund_id"),
        ]

    def __str__(self) -> str:
        return f"refund {self.amount}"


class RefundAttempt(models.Model):
    """One attempt to execute a refund. {T}, append-only."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    refund = models.ForeignKey(Refund, on_delete=models.PROTECT, db_column="refund_id")
    attempt_number = models.IntegerField()
    provider_account_id = models.UUIDField(blank=True, null=True)  # no FK (domain id)
    provider_refund_id = models.CharField(max_length=255, blank=True, null=True)
    status = models.CharField(max_length=32)
    request_json = models.JSONField(blank=True, null=True)
    response_json = models.JSONField(blank=True, null=True)
    created_at = models.DateTimeField(db_default=NOW)

    class Meta:
        app_label = "payments"
        db_table = "refund_attempts"
        constraints = [
            CheckConstraint(
                condition=models.Q(attempt_number__gte=0),
                name="ck_refund_attempt_number_nonneg",
            ),
        ]

    def __str__(self) -> str:
        return f"refund {self.refund_id} attempt {self.attempt_number}"


class Settlement(models.Model):
    """A provider settlement/payout. {T}, append-only (never soft-deleted)."""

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
    txn_type = models.CharField(max_length=32)
    amount = models.DecimalField(max_digits=19, decimal_places=2)
    currency = models.ForeignKey(
        Currency,
        on_delete=models.PROTECT,
        db_column="currency",
        db_index=False,
    )
    status = models.CharField(max_length=32, default="SCHEDULED")
    reference = models.CharField(max_length=255, blank=True, null=True)
    settled_at = models.DateTimeField(blank=True, null=True)
    created_at = models.DateTimeField(db_default=NOW)

    class Meta:
        app_label = "payments"
        db_table = "settlements"
        constraints = [
            CheckConstraint(
                condition=models.Q(amount__gte=Decimal("0")),
                name="ck_settlements_amount_nonneg",
            ),
        ]
        indexes = [
            Index(fields=["tenant", "status"], name="ix_settlements_tenant_status"),
            Index(fields=["tenant", "created_at"], name="ix_settlements_tenant_created"),
        ]

    def __str__(self) -> str:
        return f"{self.txn_type} {self.amount}"

