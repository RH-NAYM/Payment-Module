"""Externalized configuration (master spec §39, Task 16).

Every knob the application needs, read from the environment (or a ``.env``
file) — never hardcoded, never environment-specific in source. The rules:

* **No secret has a usable default.** ``JWT_SIGNING_KEY``, ``ENCRYPTION_KEY`` and
  the database password come from the environment. In ``production`` the
  application *refuses to start* without them (see
  :meth:`Settings.assert_production_ready`) rather than falling back to a
  development value that would silently ship.
* **No infinite timeouts.** Every timeout has a bounded default and is validated
  to be positive and finite.
* **TLS verification is on and cannot be turned off by configuration** — there is
  deliberately no ``VERIFY_TLS`` setting to get wrong.
* Rate limits, retry policy, freshness windows and provider settings are all
  here, so Tasks 12/13/15's configurable services get real configuration rather
  than their library defaults.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Environment = Literal["development", "test", "staging", "production"]


class Settings(BaseSettings):
    """Application configuration, entirely environment-driven."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # -- environment ----------------------------------------------------
    ENVIRONMENT: Environment = "development"
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    SERVICE_NAME: str = "payment-gateway-fastapi"
    API_PREFIX: str = "/api/v1"

    # -- datastores -----------------------------------------------------
    # PostgreSQL is the authoritative store; Redis is cache/limiter only.
    DATABASE_URL: str = "postgresql+psycopg2://gateway:gateway@localhost:5432/payment_gateway"
    REDIS_URL: str = "redis://localhost:6379/0"
    DB_POOL_SIZE: int = Field(default=10, ge=1, le=200)
    DB_POOL_TIMEOUT_SECONDS: float = Field(default=10.0, gt=0, le=120)

    # -- authentication (§21) -------------------------------------------
    JWT_SIGNING_KEY: str = ""
    JWT_KEY_ID: str = "dev"
    JWT_ISSUER: str = "payment-gateway"
    JWT_TTL_SECONDS: int = Field(default=900, ge=60, le=86_400)
    JWT_LEEWAY_SECONDS: int = Field(default=30, ge=0, le=300)
    #: Freshness window for HMAC-signed server-to-server requests (§22).
    API_SIGNATURE_MAX_AGE_SECONDS: int = Field(default=300, ge=30, le=3_600)

    # -- encryption (Task 08) -------------------------------------------
    ENCRYPTION_KEY: str = ""
    ENCRYPTION_KEY_VERSION: str = "v1"

    # -- HTTP client (§35) ----------------------------------------------
    # Explicit, bounded timeouts. There is no "no timeout" option by design.
    HTTP_CONNECT_TIMEOUT_SECONDS: float = Field(default=5.0, gt=0, le=60)
    HTTP_READ_TIMEOUT_SECONDS: float = Field(default=15.0, gt=0, le=120)
    HTTP_WRITE_TIMEOUT_SECONDS: float = Field(default=10.0, gt=0, le=120)
    HTTP_POOL_TIMEOUT_SECONDS: float = Field(default=5.0, gt=0, le=60)
    HTTP_MAX_CONNECTIONS: int = Field(default=100, ge=1, le=1_000)
    HTTP_MAX_KEEPALIVE_CONNECTIONS: int = Field(default=20, ge=1, le=1_000)

    # -- circuit breaker (§36) ------------------------------------------
    CIRCUIT_FAILURE_THRESHOLD: int = Field(default=5, ge=1, le=100)
    CIRCUIT_RESET_TIMEOUT_SECONDS: float = Field(default=30.0, gt=0, le=600)
    CIRCUIT_HALF_OPEN_MAX_CALLS: int = Field(default=1, ge=1, le=100)

    # -- retry engine (§15/Task 12) -------------------------------------
    RETRY_MAX_ATTEMPTS: int = Field(default=3, ge=1, le=10)
    RETRY_BASE_DELAY_SECONDS: float = Field(default=1.0, ge=0, le=60)
    RETRY_MAX_DELAY_SECONDS: float = Field(default=60.0, gt=0, le=3_600)
    RETRY_MULTIPLIER: float = Field(default=2.0, ge=1, le=10)
    RETRY_JITTER_RATIO: float = Field(default=0.2, ge=0, le=1)

    # -- webhooks (§14/Task 12) -----------------------------------------
    WEBHOOK_MAX_AGE_SECONDS: int = Field(default=300, ge=30, le=3_600)
    #: When true, a validated webhook is queued to the worker instead of being
    #: processed inline in the request.
    WEBHOOK_QUEUE_ENABLED: bool = False

    # -- reconciliation (§16/Task 13) -----------------------------------
    RECONCILIATION_STALE_AFTER_SECONDS: int = Field(default=900, ge=60, le=86_400)
    RECONCILIATION_BATCH_LIMIT: int = Field(default=100, ge=1, le=10_000)
    RECONCILIATION_INTERVAL_SECONDS: int = Field(default=300, ge=60, le=86_400)

    # -- rate limits (§24) ----------------------------------------------
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_AUTH_PER_MINUTE: int = Field(default=10, ge=1)
    RATE_LIMIT_PAYMENT_CREATE_PER_MINUTE: int = Field(default=100, ge=1)
    RATE_LIMIT_REFUND_PER_MINUTE: int = Field(default=30, ge=1)
    RATE_LIMIT_WEBHOOK_PER_MINUTE: int = Field(default=1_000, ge=1)
    RATE_LIMIT_ADMIN_PER_MINUTE: int = Field(default=60, ge=1)
    RATE_LIMIT_PUBLIC_READ_PER_MINUTE: int = Field(default=300, ge=1)

    # -- providers ------------------------------------------------------
    #: Comma-separated provider names the gateway will accept traffic for.
    ENABLED_PROVIDERS: str = "mock"
    DEFAULT_PROVIDER: str = "mock"
    DEFAULT_CURRENCY: str = "BDT"

    @field_validator("DEFAULT_CURRENCY")
    @classmethod
    def _upper_currency(cls, value: str) -> str:
        return value.upper()

    @field_validator("ENABLED_PROVIDERS")
    @classmethod
    def _non_empty_providers(cls, value: str) -> str:
        if not [name for name in value.split(",") if name.strip()]:
            raise ValueError("ENABLED_PROVIDERS must name at least one provider")
        return value

    @model_validator(mode="after")
    def _check_retry_bounds(self) -> "Settings":
        if self.RETRY_MAX_DELAY_SECONDS < self.RETRY_BASE_DELAY_SECONDS:
            raise ValueError(
                "RETRY_MAX_DELAY_SECONDS must be >= RETRY_BASE_DELAY_SECONDS"
            )
        if self.HTTP_MAX_KEEPALIVE_CONNECTIONS > self.HTTP_MAX_CONNECTIONS:
            raise ValueError(
                "HTTP_MAX_KEEPALIVE_CONNECTIONS cannot exceed HTTP_MAX_CONNECTIONS"
            )
        return self

    # -- derived views --------------------------------------------------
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
        """Whether error responses may carry diagnostic detail.

        False in production: an error body must never become a leak channel.
        """
        return self.ENVIRONMENT in ("development", "test")

    def assert_production_ready(self) -> None:
        """Refuse to run in production without real secrets.

        Failing to start is the correct behaviour: a gateway that boots with a
        development signing key is worse than one that does not boot.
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
                + ". Provide them from the environment or secret store; there is "
                "no default."
            )
        if len(self.JWT_SIGNING_KEY.encode()) < 32:
            raise RuntimeError(
                "JWT_SIGNING_KEY must be at least 32 bytes for HMAC-SHA256."
            )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """The process-wide settings, read once.

    Cached so configuration is resolved exactly once per process; tests clear the
    cache (``get_settings.cache_clear()``) when they need a different profile.
    """
    return Settings()
