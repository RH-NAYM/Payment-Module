"""Django app config for payments (Task 09)."""

from django.apps import AppConfig


class PaymentsConfig(AppConfig):
    name = "django_gateway.apps.payments"
    verbose_name = (
        "Payments (methods, orders, payments, attempts, transactions, refunds, settlements)"
    )
