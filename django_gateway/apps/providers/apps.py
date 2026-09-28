"""Django app config for providers (Task 09)."""

from django.apps import AppConfig


class ProvidersConfig(AppConfig):
    name = "django_gateway.apps.providers"
    verbose_name = "Providers (catalog, accounts, credentials)"
