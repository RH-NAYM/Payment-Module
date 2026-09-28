"""Django app config for audit (Task 09)."""

from django.apps import AppConfig


class AuditConfig(AppConfig):
    name = "django_gateway.apps.audit"
    verbose_name = "Audit (immutable event trail)"
