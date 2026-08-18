"""Root URLconf (Task 09 — schema only; no API endpoints invented yet)."""
from django.contrib import admin
from django.urls import path

urlpatterns = [
    path("admin/", admin.site.urls),
]
