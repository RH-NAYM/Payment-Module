"""Tenancy & identity models: ``tenants, applications, users, customers``.

Logical schema source: ``docs/05_ERD.md``. Every tenant-scoped ({T}) table
carries a ``tenant_id`` FK + index — the structural basis for Task 15
isolation. Mirrors the SQLAlchemy models on the FastAPI side.
"""
from __future__ import annotations

import uuid

from django.db import models
from django.db.models import Index, UniqueConstraint
from django.db.models.functions import Now

NOW = Now()


class Tenant(models.Model):
    """A merchant/tenant at the top of the Platform → Tenant → … hierarchy."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=255)
    code = models.CharField(max_length=64, unique=True)
    status = models.CharField(max_length=32, default="ACTIVE")
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "merchants"
        db_table = "tenants"

    def __str__(self) -> str:
        return f"{self.code} ({self.name})"


class Application(models.Model):
    """A tenant-scoped application (the gateway's own apps). {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    name = models.CharField(max_length=255)
    code = models.CharField(max_length=64)
    status = models.CharField(max_length=32, default="ACTIVE")
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "merchants"
        db_table = "applications"
        constraints = [
            UniqueConstraint(fields=["tenant", "code"], name="uq_applications_tenant_id_code"),
        ]

    def __str__(self) -> str:
        return f"{self.code}"


class User(models.Model):
    """A tenant-scoped back-office user. {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    email = models.EmailField(max_length=320, unique=True)
    full_name = models.CharField(max_length=255, blank=True, null=True)
    password_hash = models.CharField(max_length=255, blank=True, null=True)
    status = models.CharField(max_length=32, default="ACTIVE")
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "merchants"
        db_table = "users"

    def __str__(self) -> str:
        return self.email


class Customer(models.Model):
    """A tenant-scoped end customer paying through the gateway. {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    external_customer_id = models.CharField(max_length=255)
    email = models.EmailField(max_length=320, blank=True, null=True)
    full_name = models.CharField(max_length=255, blank=True, null=True)
    status = models.CharField(max_length=32, default="ACTIVE")
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "merchants"
        db_table = "customers"
        constraints = [
            UniqueConstraint(
                fields=["tenant", "external_customer_id"],
                name="uq_customers_tenant_ext_cust",
            ),
        ]

    def __str__(self) -> str:
        return self.external_customer_id
