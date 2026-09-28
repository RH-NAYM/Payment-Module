"""WSGI config for the Django gateway (Task 09)."""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "django_gateway.config.settings")

application = get_wsgi_application()
