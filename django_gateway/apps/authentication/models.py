"""Authentication models: ``api_keys`` and ``oauth_clients``.

Logical schema source: ``docs/05_ERD.md``. Both are tenant-scoped {T}.
Secrets are stored as hashes only (see ``payment_core/security``).
"""

from __future__ import annotations

import uuid

from django.db import models
from django.db.models.functions import Now

from django_gateway.apps.merchants.models import Application, Tenant

NOW = Now()


class ApiKey(models.Model):
    """A tenant-issued API key for gateway access. {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    name = models.CharField(max_length=128)
    key_prefix = models.CharField(max_length=16, blank=True, null=True)
    hashed_secret = models.CharField(max_length=255, unique=True)
    scopes = models.JSONField(blank=True, null=True)
    status = models.CharField(max_length=32, default="ACTIVE")
    expires_at = models.DateTimeField(blank=True, null=True)
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "authentication"
        db_table = "api_keys"

    def __str__(self) -> str:
        return self.name


class OAuthClient(models.Model):
    """A tenant OAuth 2.0 client (optional app linkage). {T}"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, db_column="tenant_id")
    application = models.ForeignKey(
        Application,
        on_delete=models.SET_NULL,
        db_column="application_id",
        blank=True,
        null=True,
    )
    client_id = models.CharField(max_length=128, unique=True)
    client_secret_hash = models.CharField(max_length=255)
    name = models.CharField(max_length=128)
    redirect_uris = models.JSONField(blank=True, null=True)
    status = models.CharField(max_length=32, default="ACTIVE")
    created_at = models.DateTimeField(db_default=NOW)
    updated_at = models.DateTimeField(auto_now=True, null=True)

    class Meta:
        app_label = "authentication"
        db_table = "oauth_clients"

    def __str__(self) -> str:
        return self.client_id
