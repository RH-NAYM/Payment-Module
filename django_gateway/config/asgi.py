"""ASGI config for the Django gateway (Task 09)."""

import os

from django.core.asgi import get_asgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "django_gateway.config.settings")

application = get_asgi_application()
