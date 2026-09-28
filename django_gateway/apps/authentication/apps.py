"""Django app config for authentication (Task 09)."""

from django.apps import AppConfig


class AuthenticationConfig(AppConfig):
    name = "django_gateway.apps.authentication"
    verbose_name = "Authentication (API keys, OAuth clients)"
