"""Provider models: ``providers, provider_accounts, api_credentials``.

Logical schema source: ``docs/05_ERD.md``. ``providers`` is a global catalog
(not tenant-scoped); ``provider_accounts`` is tenant-scoped {T};
``api_credentials`` holds encrypted provider secrets keyed by provider.
"""

from __future__ import annotations

import uuid

from django.db import models
from django.db.models import Index, UniqueConstraint
from django.db.models.functions import Now

from django_gateway.apps.merchants.models import Tenant

NOW = Now()


class Provider(models.Model):
    """Global provider catalog (bKash, Nagad, …). Not tenant-scoped."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=64, unique=True)
    provider_type = models.CharField(max_length=32)
    is_active = models.BooleanField(default=True, db_default=True)
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "providers"
        db_table = "providers"

    def __str__(self) -> str:
        return self.name


class ProviderAccount(models.Model):
    """A tenant's configured provider account (sandbox|production). {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    provider = models.ForeignKey(Provider, on_delete=models.PROTECT, db_column="provider_id")
    scope = models.CharField(max_length=16)  # sandbox | production
    is_active = models.BooleanField(default=True, db_default=True)
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "providers"
        db_table = "provider_accounts"
        constraints = [
            UniqueConstraint(
                fields=["tenant", "provider", "scope"],
                name="uq_prov_accounts_tenant_scope",
            ),
        ]
        indexes = [
            Index(fields=["tenant", "provider"], name="ix_prov_accounts_tenant_prov"),
        ]

    def __str__(self) -> str:
        return f"{self.provider.name} ({self.scope})"


class ApiCredential(models.Model):
    """Encrypted provider API credentials. NOT tenant-scoped (global secret)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    provider = models.ForeignKey(Provider, on_delete=models.PROTECT, db_column="provider_id")
    encrypted_secret = models.BinaryField()
    key_version = models.CharField(max_length=64)
    scope = models.CharField(max_length=16)  # sandbox | production
    is_active = models.BooleanField(default=True, db_default=True)
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "providers"
        db_table = "api_credentials"
        constraints = [
            UniqueConstraint(
                fields=["provider", "scope"],
                name="uq_api_cred_provider_scope",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.provider.name} ({self.scope})"
