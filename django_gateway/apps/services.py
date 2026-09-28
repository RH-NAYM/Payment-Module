"""Service construction for the Django gateway (Task 17).

The Django counterpart of ``fastapi_gateway/app/dependencies``: the one place
``payment_core`` services are built for this framework. Views receive finished
services and never wire them, so a view cannot accidentally construct one with the
wrong tenant, the wrong policy, or no idempotency protection.

Everything is overridable through module-level hooks (``set_provider``,
``set_unit_of_work_factory``, …), which is how the tests substitute the in-memory
Unit of Work and the Task 11 mock provider. Django has no dependency-injection
container, so an explicit registry is the idiomatic equivalent of FastAPI's
``dependency_overrides`` — not a copy of it.
"""

from __future__ import annotations

import secrets
import threading
from collections.abc import Callable
from datetime import timedelta
from typing import cast
from uuid import UUID

from django_gateway.config.gateway_settings import GatewaySettings, get_gateway_settings
from payment_core.contracts.checkout import OrderRepository
from payment_core.domain.webhook_event import WebhookEvent
from payment_core.ports.payment_provider import PaymentProvider
from payment_core.ports.repositories import UnitOfWork
from payment_core.security.auth import (
    ApiKeyStore,
    HmacRequestAuthenticator,
    InMemoryApiKeyStore,
    InMemoryNonceStore,
    JwtService,
)
from payment_core.security.rate_limit import (
    Dimension,
    EndpointCategory,
    InMemoryRateLimiterBackend,
    RateLimitBackend,
    RateLimitConfig,
    RateLimiter,
    RateLimitRule,
)
from payment_core.security.tenancy import TenantContext, TenantScopedUnitOfWork
from payment_core.services.idempotency import IdempotencyService
from payment_core.services.reconciliation import ReconciliationConfig
from payment_core.services.refund_service import RefundService
from payment_core.services.replay_protection import ReplayProtection
from payment_core.services.retry_engine import RetryEngine, RetryPolicy
from payment_core.services.webhook_pipeline import WebhookPipeline

__all__ = [
    "build_hmac_authenticator",
    "build_jwt_service",
    "build_rate_limit_config",
    "build_rate_limiter",
    "build_reconciliation_config",
    "build_refund_service",
    "build_retry_policy",
    "build_webhook_pipeline",
    "get_idempotency_service",
    "get_order_repository",
    "get_provider",
    "get_unit_of_work_factory",
    "get_webhook_tenant_id",
    "reset_registry",
    "scoped_unit_of_work_factory",
    "set_idempotency_service",
    "set_order_repository",
    "set_provider",
    "set_unit_of_work_factory",
    "set_webhook_tenant_id",
]

_lock = threading.Lock()
_registry: dict[str, object] = {}


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------
def _set(key: str, value: object) -> None:
    with _lock:
        _registry[key] = value


def _get(key: str, default: object = None) -> object:
    with _lock:
        return _registry.get(key, default)


def reset_registry() -> None:
    """Clear every registered override (used between tests)."""
    with _lock:
        _registry.clear()


def set_provider(provider: PaymentProvider) -> None:
    _set("provider", provider)


def get_provider() -> PaymentProvider:
    provider = cast("PaymentProvider | None", _get("provider"))
    if provider is None:
        raise RuntimeError(
            "No payment provider is registered. Register one during startup; the "
            "API must never fall back to a fake."
        )
    return provider


def set_unit_of_work_factory(factory: Callable[[], UnitOfWork]) -> None:
    _set("uow_factory", factory)


def get_unit_of_work_factory() -> Callable[[], UnitOfWork]:
    """The Unit of Work factory. Defaults to the real Django one."""
    factory = _get("uow_factory")
    if factory is None:
        from django_gateway.apps.unit_of_work import DjangoUnitOfWork

        return DjangoUnitOfWork
    return cast("Callable[[], UnitOfWork]", factory)


def scoped_unit_of_work_factory(
    context: TenantContext,
) -> Callable[[], UnitOfWork]:
    """A factory whose repositories are locked to ``context``'s tenant.

    Every service a view builds gets this, so cross-tenant access is structurally
    impossible inside the request rather than each view's responsibility (Task 15).
    """
    inner = get_unit_of_work_factory()

    def build() -> UnitOfWork:
        return TenantScopedUnitOfWork(inner(), context)

    return build


def set_idempotency_service(service: IdempotencyService) -> None:
    _set("idempotency", service)


def get_idempotency_service() -> IdempotencyService | None:
    return cast("IdempotencyService | None", _get("idempotency"))


def set_order_repository(repository: OrderRepository) -> None:
    _set("orders", repository)


def get_order_repository() -> OrderRepository:
    repository = cast("OrderRepository | None", _get("orders"))
    if repository is None:
        from django_gateway.apps.payments.orders import DjangoOrderRepository

        return DjangoOrderRepository()
    return repository


def set_webhook_tenant_id(tenant_id: UUID) -> None:
    _set("webhook_tenant_id", tenant_id)


def get_webhook_tenant_id() -> UUID | None:
    return cast("UUID | None", _get("webhook_tenant_id"))


def set_webhook_queue(queue: Callable[[WebhookEvent], None]) -> None:
    _set("webhook_queue", queue)


def get_webhook_queue() -> Callable[[WebhookEvent], None] | None:
    """The sink that hands a persisted webhook event to the background worker."""
    return cast("Callable[[WebhookEvent], None] | None", _get("webhook_queue"))


# ---------------------------------------------------------------------------
# Security services
# ---------------------------------------------------------------------------
def build_jwt_service(settings: GatewaySettings | None = None) -> JwtService:
    """JWT service keyed from configuration.

    Cached per process so a token issued by one request validates in the next —
    with a per-process random key outside production, rebuilding it each time would
    invalidate every token immediately.
    """
    existing = _get("jwt")
    if existing is not None:
        return existing  # type: ignore[return-value]
    settings = settings or get_gateway_settings()
    key = settings.JWT_SIGNING_KEY.encode() if settings.JWT_SIGNING_KEY else b""
    if len(key) < 32:
        if settings.is_production:  # pragma: no cover - guarded at startup
            raise RuntimeError("JWT_SIGNING_KEY is required in production")
        # A per-process random key, never a hardcoded development constant: a
        # constant has a way of reaching staging.
        key = secrets.token_bytes(32)
    service = JwtService(
        keys={settings.JWT_KEY_ID: key},
        active_key_id=settings.JWT_KEY_ID,
        issuer=settings.JWT_ISSUER,
        default_ttl=timedelta(seconds=settings.JWT_TTL_SECONDS),
        leeway=timedelta(seconds=settings.JWT_LEEWAY_SECONDS),
    )
    _set("jwt", service)
    return service


def get_api_key_store() -> ApiKeyStore:
    store = _get("api_keys")
    if store is None:
        store = InMemoryApiKeyStore()
        _set("api_keys", store)
    return store  # type: ignore[return-value]


def build_hmac_authenticator(
    settings: GatewaySettings | None = None,
) -> HmacRequestAuthenticator:
    """Server-to-server authenticator.

    The nonce store is process-wide: a per-request store would make replay
    detection useless, since every replay would meet a fresh empty store.
    """
    settings = settings or get_gateway_settings()
    nonces = _get("nonces")
    if nonces is None:
        nonces = InMemoryNonceStore()
        _set("nonces", nonces)
    return HmacRequestAuthenticator(
        key_store=get_api_key_store(),
        nonce_store=nonces,  # type: ignore[arg-type]
        max_age_seconds=settings.API_SIGNATURE_MAX_AGE_SECONDS,
    )


def build_rate_limit_config(
    settings: GatewaySettings | None = None,
) -> RateLimitConfig:
    """Translate configuration into Task 15 rules — no magic numbers in code.

    The dimension choices mirror the FastAPI gateway's because they are a property
    of the endpoint category, not of the framework: payment creation is limited per
    tenant and API key (a server-to-server integration legitimately shares one IP),
    while authentication is limited per IP and user.
    """
    settings = settings or get_gateway_settings()
    per_minute = {
        EndpointCategory.AUTHENTICATION: (
            settings.RATE_LIMIT_AUTH_PER_MINUTE,
            (Dimension.IP, Dimension.USER),
        ),
        EndpointCategory.PAYMENT_CREATE: (
            settings.RATE_LIMIT_PAYMENT_CREATE_PER_MINUTE,
            (Dimension.TENANT, Dimension.API_KEY),
        ),
        EndpointCategory.REFUND: (
            settings.RATE_LIMIT_REFUND_PER_MINUTE,
            (Dimension.TENANT, Dimension.API_KEY),
        ),
        EndpointCategory.WEBHOOK: (
            settings.RATE_LIMIT_WEBHOOK_PER_MINUTE,
            (Dimension.TENANT, Dimension.ENDPOINT),
        ),
        EndpointCategory.ADMIN: (
            settings.RATE_LIMIT_ADMIN_PER_MINUTE,
            (Dimension.USER, Dimension.ENDPOINT),
        ),
        EndpointCategory.PUBLIC_READ: (
            settings.RATE_LIMIT_PUBLIC_READ_PER_MINUTE,
            (Dimension.IP, Dimension.ENDPOINT),
        ),
    }
    return RateLimitConfig(
        rules={
            category: RateLimitRule(
                limit=limit,
                window_seconds=60,
                dimensions=dimensions,
                name=category.value.lower(),
            )
            for category, (limit, dimensions) in per_minute.items()
        },
        enabled=settings.RATE_LIMIT_ENABLED,
    )


def get_rate_limit_backend() -> RateLimitBackend:
    """The shared limiter backend.

    In-memory is correct for a single process; a multi-worker deployment must
    register a Redis-backed one, or each worker enforces its own private fraction
    of the limit.
    """
    backend = _get("rate_limit_backend")
    if backend is None:
        backend = InMemoryRateLimiterBackend()
        _set("rate_limit_backend", backend)
    return backend  # type: ignore[return-value]


def build_rate_limiter(settings: GatewaySettings | None = None) -> RateLimiter:
    return RateLimiter(backend=get_rate_limit_backend(), config=build_rate_limit_config(settings))


def build_retry_policy(settings: GatewaySettings | None = None) -> RetryPolicy:
    settings = settings or get_gateway_settings()
    return RetryPolicy(
        max_attempts=settings.RETRY_MAX_ATTEMPTS,
        base_delay_seconds=settings.RETRY_BASE_DELAY_SECONDS,
        max_delay_seconds=settings.RETRY_MAX_DELAY_SECONDS,
        multiplier=settings.RETRY_MULTIPLIER,
        jitter_ratio=settings.RETRY_JITTER_RATIO,
    )


# ---------------------------------------------------------------------------
# payment_core services
# ---------------------------------------------------------------------------
def build_refund_service(context: TenantContext) -> RefundService:
    return RefundService(
        uow_factory=scoped_unit_of_work_factory(context),
        provider=get_provider(),
        idempotency=get_idempotency_service(),
    )


def build_webhook_pipeline(
    settings: GatewaySettings | None = None,
) -> WebhookPipeline:
    """The Task 12 pipeline, configured from settings.

    The Unit of Work is deliberately **not** tenant-scoped: a webhook arrives
    unauthenticated from a provider, so there is no actor whose tenant could scope
    it. Its safety comes from the signature and from resolving the payment by the
    provider's own id — never from a client-supplied tenant.
    """
    settings = settings or get_gateway_settings()
    refund_service = _get("refund_service_for_webhooks")
    return WebhookPipeline(
        uow_factory=get_unit_of_work_factory(),
        provider=get_provider(),
        idempotency=get_idempotency_service(),
        replay=ReplayProtection(max_age_seconds=settings.WEBHOOK_MAX_AGE_SECONDS),
        retry_engine=RetryEngine(policy=build_retry_policy(settings)),
        queue=get_webhook_queue() if settings.WEBHOOK_QUEUE_ENABLED else None,
        refund_handler=getattr(refund_service, "handle_refund_webhook", None),
    )


def build_reconciliation_config(
    settings: GatewaySettings | None = None,
) -> ReconciliationConfig:
    settings = settings or get_gateway_settings()
    return ReconciliationConfig(
        stale_after=timedelta(seconds=settings.RECONCILIATION_STALE_AFTER_SECONDS),
        batch_limit=settings.RECONCILIATION_BATCH_LIMIT,
    )
