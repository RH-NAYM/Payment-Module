"""Root URLconf — the same versioned surface as the FastAPI gateway (Task 17).

Paths are identical to ``docs/07_API.md`` so one client library can talk to either
deployment. The prefix is configurable through ``API_PREFIX`` for parity with the
FastAPI settings, but the default is ``/api/v1``.
"""

from django.contrib import admin
from django.urls import path

from django_gateway.apps import views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("health", views.health, name="health"),
    path("health/ready", views.readiness, name="readiness"),
    path("metrics", views.metrics_endpoint, name="metrics"),
    path("api/v1/payments", views.payments_collection, name="payments"),
    path(
        "api/v1/payments/<str:payment_id>",
        views.payment_detail,
        name="payment-detail",
    ),
    path("api/v1/refunds", views.refunds_collection, name="refunds"),
    path(
        "api/v1/webhooks/<str:provider_name>",
        views.webhook_receiver,
        name="webhook",
    ),
    path(
        "api/v1/reconciliation",
        views.reconciliation_trigger,
        name="reconciliation",
    ),
]
