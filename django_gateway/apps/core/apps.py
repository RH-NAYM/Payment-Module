"""Django app config for the core (cross-cutting) app (Task 09)."""

from django.apps import AppConfig


class CoreConfig(AppConfig):
    name = "django_gateway.apps.core"
    verbose_name = "Core (currencies, idempotency)"
