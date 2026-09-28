"""Django settings for the payment gateway Django gateway (Task 09).

The Django ORM here implements the SAME logical schema as the FastAPI/SQLAlchemy
side (``docs/05_ERD.md``). See ``docs/06_SCHEMA_PARITY.md`` for the parity
strategy and the deliberate divergences (index/constraint naming, default
generation style).

Security note: the SECRET_KEY / DB credentials here are development defaults so
the repo runs out-of-the-box. Production values MUST come from environment /
secret store (Task 15 + Task 20); never hardcode prod secrets.
"""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent

SECRET_KEY = os.environ.get(
    "DJANGO_SECRET_KEY",
    "dev-only-insecure-key-do-not-use-in-production-task09",
)

DEBUG = os.environ.get("DJANGO_DEBUG", "1") == "1"

ALLOWED_HOSTS = ["*"]  # dev only; tightened in Task 15/20.

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.admin",
    # Gateway apps (each owns part of the 22-table logical schema).
    "django_gateway.apps.core",
    "django_gateway.apps.merchants",
    "django_gateway.apps.providers",
    "django_gateway.apps.authentication",
    "django_gateway.apps.payments",
    "django_gateway.apps.webhooks",
    "django_gateway.apps.reconciliation",
    "django_gateway.apps.audit",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    # Task 17 — the gateway's own chain, in this order deliberately:
    # a rejected request still gets a correlation id, and rate limits can be
    # keyed on the tenant the authentication step established.
    "django_gateway.apps.middleware.CorrelationIdMiddleware",
    "django_gateway.apps.middleware.AuthenticationMiddleware",
    "django_gateway.apps.middleware.RateLimitMiddleware",
]

ROOT_URLCONF = "django_gateway.config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "django_gateway.config.wsgi.application"
ASGI_APPLICATION = "django_gateway.config.asgi.application"

# --- Database ---------------------------------------------------------------
# The single logical schema (docs/05_ERD.md) lives on shared PostgreSQL. The
# connection is configured via DATABASE_URL (env) with a dev default matching
# the FastAPI alembic.ini. Only migrations change schema.
_DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql://gateway:gateway@localhost:5432/payment_gateway",
)

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
    }
}

if _DATABASE_URL.startswith("postgres"):
    import urllib.parse

    parsed = urllib.parse.urlparse(_DATABASE_URL)
    # urlparse returns None for any component the URL omits, while Django expects
    # strings and reads "" as "not specified, use the driver default". Coercing here
    # keeps a partial DATABASE_URL (say, no explicit port) working instead of putting
    # a None into the connection parameters.
    DATABASES["default"].update(
        {
            "NAME": parsed.path.lstrip("/"),
            "USER": parsed.username or "",
            "PASSWORD": parsed.password or "",
            "HOST": parsed.hostname or "",
            "PORT": str(parsed.port) if parsed.port else "",
        }
    )

AUTH_PASSWORD_VALIDATORS: list[dict] = []

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"

# Not used (every domain PK is a UUID), but Django requires it.
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"


# --- Structured logging (Task 19, §30) --------------------------------------
# The SAME formatter the FastAPI gateway uses, so both services emit one field set
# (queryable across them) and — more importantly — both inherit one redaction
# implementation rather than two that could drift.
from django_gateway.config.gateway_settings import (
    get_gateway_settings as _gateway_settings,
)
from payment_core.services.observability import (
    configure_logging as _configure_logging,
)

_settings = _gateway_settings()
_configure_logging(
    service=_settings.SERVICE_NAME,
    environment=_settings.ENVIRONMENT,
    level=os.environ.get("LOG_LEVEL", "INFO"),
)

# Django's own dictConfig would replace the handlers installed above, so it is
# disabled: one logging configuration, not two fighting each other.
LOGGING_CONFIG = None
