"""Environment-driven gateway configuration for Django (§39, Task 17).

Deliberately the **same variable names** as
:mod:`fastapi_gateway.app.core.settings`, so one deployment's environment
configures either gateway and an operator never has to learn two schemas. Django's
own ``settings.py`` keeps the framework knobs (``INSTALLED_APPS``, templates,
database); this module holds the payment-gateway knobs.

It is a plain dataclass read from ``os.environ`` rather than Pydantic Settings:
Django projects configure through ``settings.py``, and adding a second settings
system on top would be two sources of truth. The *validation* the FastAPI side
gets from Pydantic is reproduced explicitly in :meth:`GatewaySettings.validate`.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, fields

__all__ = ["GatewaySettings", "get_gateway_settings"]


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    return int(raw) if raw not in (None, "") else default


def _float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    return float(raw) if raw not in (None, "") else default


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw in (None, ""):
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _str(name: str, default: str) -> str:
    raw = os.environ.get(name)
    return raw if raw not in (None, "") else default


@dataclass(frozen=True)
class GatewaySettings:
    """Payment-gateway configuration, read from the environment."""

    ENVIRONMENT: str = field(default_factory=lambda: _str("ENVIRONMENT", "development"))
    SERVICE_NAME: str = field(
        default_factory=lambda: _str("SERVICE_NAME", "payment-gateway-django")
    )
    API_PREFIX: str = field(default_factory=lambda: _str("API_PREFIX", "/api/v1"))

    # -- authentication -------------------------------------------------
    JWT_SIGNING_KEY: str = field(default_factory=lambda: _str("JWT_SIGNING_KEY", ""))
    JWT_KEY_ID: str = field(default_factory=lambda: _str("JWT_KEY_ID", "dev"))
    JWT_ISSUER: str = field(
        default_factory=lambda: _str("JWT_ISSUER", "payment-gateway")
    )
    JWT_TTL_SECONDS: int = field(default_factory=lambda: _int("JWT_TTL_SECONDS", 900))
    JWT_LEEWAY_SECONDS: int = field(
        default_factory=lambda: _int("JWT_LEEWAY_SECONDS", 30)
    )
    API_SIGNATURE_MAX_AGE_SECONDS: int = field(
        default_factory=lambda: _int("API_SIGNATURE_MAX_AGE_SECONDS", 300)
    )
    ENCRYPTION_KEY: str = field(default_factory=lambda: _str("ENCRYPTION_KEY", ""))

    # -- retry / webhooks / reconciliation ------------------------------
    RETRY_MAX_ATTEMPTS: int = field(default_factory=lambda: _int("RETRY_MAX_ATTEMPTS", 3))
    RETRY_BASE_DELAY_SECONDS: float = field(
        default_factory=lambda: _float("RETRY_BASE_DELAY_SECONDS", 1.0)
    )
    RETRY_MAX_DELAY_SECONDS: float = field(
        default_factory=lambda: _float("RETRY_MAX_DELAY_SECONDS", 60.0)
    )
    RETRY_MULTIPLIER: float = field(
        default_factory=lambda: _float("RETRY_MULTIPLIER", 2.0)
    )
    RETRY_JITTER_RATIO: float = field(
        default_factory=lambda: _float("RETRY_JITTER_RATIO", 0.2)
    )
    WEBHOOK_MAX_AGE_SECONDS: int = field(
        default_factory=lambda: _int("WEBHOOK_MAX_AGE_SECONDS", 300)
    )
    WEBHOOK_QUEUE_ENABLED: bool = field(
        default_factory=lambda: _bool("WEBHOOK_QUEUE_ENABLED", False)
    )
    RECONCILIATION_STALE_AFTER_SECONDS: int = field(
        default_factory=lambda: _int("RECONCILIATION_STALE_AFTER_SECONDS", 900)
    )
    RECONCILIATION_BATCH_LIMIT: int = field(
        default_factory=lambda: _int("RECONCILIATION_BATCH_LIMIT", 100)
    )
    RECONCILIATION_INTERVAL_SECONDS: int = field(
        default_factory=lambda: _int("RECONCILIATION_INTERVAL_SECONDS", 300)
    )

    # -- rate limits ----------------------------------------------------
    RATE_LIMIT_ENABLED: bool = field(
        default_factory=lambda: _bool("RATE_LIMIT_ENABLED", True)
    )
    RATE_LIMIT_AUTH_PER_MINUTE: int = field(
        default_factory=lambda: _int("RATE_LIMIT_AUTH_PER_MINUTE", 10)
    )
    RATE_LIMIT_PAYMENT_CREATE_PER_MINUTE: int = field(
        default_factory=lambda: _int("RATE_LIMIT_PAYMENT_CREATE_PER_MINUTE", 100)
    )
    RATE_LIMIT_REFUND_PER_MINUTE: int = field(
        default_factory=lambda: _int("RATE_LIMIT_REFUND_PER_MINUTE", 30)
    )
    RATE_LIMIT_WEBHOOK_PER_MINUTE: int = field(
        default_factory=lambda: _int("RATE_LIMIT_WEBHOOK_PER_MINUTE", 1000)
    )
    RATE_LIMIT_ADMIN_PER_MINUTE: int = field(
        default_factory=lambda: _int("RATE_LIMIT_ADMIN_PER_MINUTE", 60)
    )
    RATE_LIMIT_PUBLIC_READ_PER_MINUTE: int = field(
        default_factory=lambda: _int("RATE_LIMIT_PUBLIC_READ_PER_MINUTE", 300)
    )

    # -- providers / infra ----------------------------------------------
    ENABLED_PROVIDERS: str = field(
        default_factory=lambda: _str("ENABLED_PROVIDERS", "mock")
    )
    DEFAULT_PROVIDER: str = field(
        default_factory=lambda: _str("DEFAULT_PROVIDER", "mock")
    )
    DEFAULT_CURRENCY: str = field(
        default_factory=lambda: _str("DEFAULT_CURRENCY", "BDT").upper()
    )
    REDIS_URL: str = field(
        default_factory=lambda: _str("REDIS_URL", "redis://localhost:6379/0")
    )
    CELERY_BROKER_URL: str = field(
        default_factory=lambda: _str(
            "CELERY_BROKER_URL", _str("REDIS_URL", "redis://localhost:6379/0")
        )
    )
    #: Explicit, bounded Celery task timeouts — never unbounded (§34).
    CELERY_TASK_SOFT_TIME_LIMIT_SECONDS: int = field(
        default_factory=lambda: _int("CELERY_TASK_SOFT_TIME_LIMIT_SECONDS", 60)
    )
    CELERY_TASK_TIME_LIMIT_SECONDS: int = field(
        default_factory=lambda: _int("CELERY_TASK_TIME_LIMIT_SECONDS", 90)
    )

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Reproduce the bounds the FastAPI settings get from Pydantic.

        Kept explicit rather than trusting operators, because a zero or negative
        timeout, or a rate limit of 0, fails in a much more confusing way later.
        """
        positive_ints = (
            "JWT_TTL_SECONDS",
            "API_SIGNATURE_MAX_AGE_SECONDS",
            "WEBHOOK_MAX_AGE_SECONDS",
            "RECONCILIATION_STALE_AFTER_SECONDS",
            "RECONCILIATION_BATCH_LIMIT",
            "RECONCILIATION_INTERVAL_SECONDS",
            "RETRY_MAX_ATTEMPTS",
            "CELERY_TASK_SOFT_TIME_LIMIT_SECONDS",
            "CELERY_TASK_TIME_LIMIT_SECONDS",
        )
        for name in positive_ints:
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1")
        for name in (
            "RATE_LIMIT_AUTH_PER_MINUTE",
            "RATE_LIMIT_PAYMENT_CREATE_PER_MINUTE",
            "RATE_LIMIT_REFUND_PER_MINUTE",
            "RATE_LIMIT_WEBHOOK_PER_MINUTE",
            "RATE_LIMIT_ADMIN_PER_MINUTE",
            "RATE_LIMIT_PUBLIC_READ_PER_MINUTE",
        ):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1")
        if self.RETRY_MAX_DELAY_SECONDS < self.RETRY_BASE_DELAY_SECONDS:
            raise ValueError(
                "RETRY_MAX_DELAY_SECONDS must be >= RETRY_BASE_DELAY_SECONDS"
            )
        if not 0 <= self.RETRY_JITTER_RATIO <= 1:
            raise ValueError("RETRY_JITTER_RATIO must be within [0, 1]")
        if self.CELERY_TASK_TIME_LIMIT_SECONDS < self.CELERY_TASK_SOFT_TIME_LIMIT_SECONDS:
            raise ValueError(
                "CELERY_TASK_TIME_LIMIT_SECONDS must be >= the soft limit"
            )
        if not self.enabled_providers:
            raise ValueError("ENABLED_PROVIDERS must name at least one provider")

    @property
    def enabled_providers(self) -> tuple[str, ...]:
        return tuple(
            name.strip() for name in self.ENABLED_PROVIDERS.split(",") if name.strip()
        )

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT == "production"

    @property
    def debug_errors(self) -> bool:
        return self.ENVIRONMENT in ("development", "test")

    def assert_production_ready(self) -> None:
        """Refuse to run in production without real secrets.

        Same contract as the FastAPI side: not booting is better than booting with
        a development signing key.
        """
        if not self.is_production:
            return
        missing = [
            name
            for name in ("JWT_SIGNING_KEY", "ENCRYPTION_KEY")
            if not getattr(self, name)
        ]
        if missing:
            raise RuntimeError(
                "Refusing to start in production without: "
                + ", ".join(missing)
                + ". Provide them from the environment or secret store."
            )
        if len(self.JWT_SIGNING_KEY.encode()) < 32:
            raise RuntimeError(
                "JWT_SIGNING_KEY must be at least 32 bytes for HMAC-SHA256."
            )


_cached: GatewaySettings | None = None


def get_gateway_settings(*, refresh: bool = False) -> GatewaySettings:
    """The process-wide gateway settings. ``refresh=True`` re-reads the env (tests)."""
    global _cached
    if _cached is None or refresh:
        _cached = GatewaySettings()
    return _cached
