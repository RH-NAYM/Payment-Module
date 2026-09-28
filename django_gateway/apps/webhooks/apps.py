"""Django app config for webhooks (Task 09)."""

from django.apps import AppConfig


class WebhooksConfig(AppConfig):
    name = "django_gateway.apps.webhooks"
    verbose_name = "Webhooks (inbound provider events)"
