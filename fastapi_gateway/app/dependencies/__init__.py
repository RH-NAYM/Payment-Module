"""FastAPI dependency wiring (Task 16).

This is the only place ``payment_core`` services are constructed for HTTP. Route
handlers receive finished services and never build them, so a handler cannot
accidentally wire a service with the wrong tenant, the wrong policy, or no
idempotency protection.

Everything here is overridable via ``app.dependency_overrides``, which is how the
integration tests substitute the in-memory Unit of Work and the Task 11 mock
provider without a database.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from fastapi import Depends, Request

from fastapi_gateway.app.core.settings import Settings, get_settings
from fastapi_gateway.app.repositories.orders import SqlAlchemyOrderRepository
from fastapi_gateway.app.repositories.unit_of_work import SqlAlchemyUnitOfWork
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
    RequestIdentity,
)
from payment_core.security.rbac import Actor
from payment_core.security.tenancy import (
    TenantContext,
    TenantContextRequiredError,
    TenantScopedUnitOfWork,
)
from payment_core.services.idempotency import IdempotencyService
from payment_core.services.reconciliation import ReconciliationConfig
from payment_core.services.refund_service import RefundService
from payment_core.services.replay_protection import ReplayProtection
from payment_core.services.retry_engine import RetryEngine, RetryPolicy
from payment_core.services.webhook_pipeline import WebhookPipeline

__all__ = [
    "ActorDep",
    "SettingsDep",
    "TenantDep",
    "current_actor",
    "current_tenant_context",
    "enforce_tenant_rate_limit",
    "get_api_key_store",
    "get_hmac_authenticator",
    "get_jwt_service",
    "get_order_repository",
    "get_provider",
    "get_rate_limiter",
    "get_reconciliation_config",
    "get_refund_service",
    "get_retry_policy",
    "get_scoped_uow_factory",
    "get_uow_factory",
    "get_webhook_pipeline",
    "require",
]

SettingsDep = Annotated[Settings, Depends(get_settings)]


# ---------------------------------------------------------------------------
# Infrastructure
# ---------------------------------------------------------------------------
def get_uow_factory() -> Callable[[], UnitOfWork]:
    """Factory producing one Unit of Work (one DB transaction) per call.

    Overridden in tests with the in-memory fake.
    """
    return SqlAlchemyUnitOfWork


def get_provider(request: Request) -> PaymentProvider:
    """The provider adapter registered on the application.

    Resolved from application state (set at startup) rather than constructed here,
    so one adapter instance — and therefore one connection pool and one circuit
    breaker — is shared across requests.
    """
    provider = getattr(request.app.state, "provider", None)
    if provider is None:
        raise RuntimeError(
            "No payment provider is registered on the application. Register one "
            "during startup; the API must never fall back to a fake."
        )
    return provider


def get_order_repository() -> SqlAlchemyOrderRepository:
    return SqlAlchemyOrderRepository()


def get_rate_limit_backend(request: Request) -> RateLimitBackend:
    """The shared limiter backend.

    An in-memory backend is correct for a single process; a deployment with more
    than one worker must supply a Redis-backed one at startup, or each worker will
    enforce its own private fraction of the limit.
    """
    backend = getattr(request.app.state, "rate_limit_backend", None)
    if backend is None:
        backend = InMemoryRateLimiterBackend()
        request.app.state.rate_limit_backend = backend
    return backend


# ---------------------------------------------------------------------------
# Security services, built from configuration
# ---------------------------------------------------------------------------
def get_jwt_service(settings: SettingsDep) -> JwtService:
    """JWT service keyed from configuration (§39).

    The signing key comes from the environment. In production
    ``assert_production_ready`` has already refused to start without it; outside
    production a per-process random key is generated rather than shipping a
    constant — a hardcoded development key has a way of reaching staging.
    """
    key = settings.JWT_SIGNING_KEY.encode() if settings.JWT_SIGNING_KEY else None
    if key is None or len(key) < 32:
        if settings.is_production:  # pragma: no cover - guarded at startup
            raise RuntimeError("JWT_SIGNING_KEY is required in production")
        import secrets

        key = secrets.token_bytes(32)
    return JwtService(
        keys={settings.JWT_KEY_ID: key},
        active_key_id=settings.JWT_KEY_ID,
        issuer=settings.JWT_ISSUER,
        default_ttl=timedelta(seconds=settings.JWT_TTL_SECONDS),
        leeway=timedelta(seconds=settings.JWT_LEEWAY_SECONDS),
    )


def get_api_key_store(request: Request) -> ApiKeyStore:
    """The API key store. Shared via application state."""
    store = getattr(request.app.state, "api_key_store", None)
    if store is None:
        store = InMemoryApiKeyStore()
        request.app.state.api_key_store = store
    return store


def get_hmac_authenticator(
    settings: SettingsDep,
    request: Request,
    store: Annotated[ApiKeyStore, Depends(get_api_key_store)],
) -> HmacRequestAuthenticator:
    """Server-to-server authenticator (§22).

    The nonce store is shared across requests — a per-request store would make
    replay detection useless, since every replay would get a fresh empty store.
    """
    nonces = getattr(request.app.state, "nonce_store", None)
    if nonces is None:
        nonces = InMemoryNonceStore()
        request.app.state.nonce_store = nonces
    return HmacRequestAuthenticator(
        key_store=store,
        nonce_store=nonces,
        max_age_seconds=settings.API_SIGNATURE_MAX_AGE_SECONDS,
    )


def build_rate_limit_config(settings: Settings) -> RateLimitConfig:
    """Translate configuration into Task 15 rules — no magic numbers in code."""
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


def get_rate_limiter(
    settings: SettingsDep,
    backend: Annotated[RateLimitBackend, Depends(get_rate_limit_backend)],
) -> RateLimiter:
    return RateLimiter(backend=backend, config=build_rate_limit_config(settings))


def get_retry_policy(settings: SettingsDep) -> RetryPolicy:
    return RetryPolicy(
        max_attempts=settings.RETRY_MAX_ATTEMPTS,
        base_delay_seconds=settings.RETRY_BASE_DELAY_SECONDS,
        max_delay_seconds=settings.RETRY_MAX_DELAY_SECONDS,
        multiplier=settings.RETRY_MULTIPLIER,
        jitter_ratio=settings.RETRY_JITTER_RATIO,
    )


# ---------------------------------------------------------------------------
# Request identity
# ---------------------------------------------------------------------------
def current_actor(request: Request) -> Actor:
    """The authenticated actor, established by the auth middleware.

    Raises rather than returning an anonymous actor: a route that forgets to check
    a permission is a bug, but a route that silently receives a permission-less
    "anonymous" actor and proceeds is a vulnerability. Failing closed here means an
    unauthenticated request cannot reach a handler at all.
    """
    actor = getattr(request.state, "actor", None)
    if actor is None:
        raise TenantContextRequiredError("No authenticated actor on this request.")
    return actor


def current_tenant_context(request: Request) -> TenantContext:
    """The tenant context established by the auth middleware."""
    context = getattr(request.state, "tenant_context", None)
    if context is None:
        raise TenantContextRequiredError("No tenant context on this request.")
    return context


ActorDep = Annotated[Actor, Depends(current_actor)]
TenantDep = Annotated[TenantContext, Depends(current_tenant_context)]


def get_scoped_uow_factory(
    context: TenantDep,
    factory: Annotated[Callable[[], UnitOfWork], Depends(get_uow_factory)],
) -> Callable[[], UnitOfWork]:
    """A Unit of Work factory whose repositories are locked to this tenant.

    Every service a route builds gets *this* factory, so cross-tenant access is
    structurally impossible inside the request rather than being each handler's
    responsibility (Task 15).
    """

    def build() -> UnitOfWork:
        return TenantScopedUnitOfWork(factory(), context)

    return build


# ---------------------------------------------------------------------------
# payment_core services
# ---------------------------------------------------------------------------
def get_idempotency_service(request: Request) -> IdempotencyService | None:
    """The idempotency service.

    PostgreSQL-backed in a real deployment (Redis is never the source of truth);
    supplied on application state so tests can swap in the in-memory one.
    """
    return getattr(request.app.state, "idempotency_service", None)


def get_refund_service(
    provider: Annotated[PaymentProvider, Depends(get_provider)],
    scoped: Annotated[Callable[[], UnitOfWork], Depends(get_scoped_uow_factory)],
    idempotency: Annotated[IdempotencyService | None, Depends(get_idempotency_service)],
) -> RefundService:
    return RefundService(uow_factory=scoped, provider=provider, idempotency=idempotency)


def get_webhook_pipeline(
    settings: SettingsDep,
    request: Request,
    provider: Annotated[PaymentProvider, Depends(get_provider)],
    retry_policy: Annotated[RetryPolicy, Depends(get_retry_policy)],
    factory: Annotated[Callable[[], UnitOfWork], Depends(get_uow_factory)],
) -> WebhookPipeline:
    """The Task 12 pipeline, configured from settings.

    Note the Unit of Work here is **not** tenant-scoped: a webhook arrives
    unauthenticated from the provider, so there is no actor whose tenant could
    scope it. Its safety comes from the provider signature plus resolving the
    payment by the provider's own id — never from a client-supplied tenant.
    """
    refund_handler = None
    refund_service = getattr(request.app.state, "refund_service_for_webhooks", None)
    if refund_service is not None:
        refund_handler = refund_service.handle_refund_webhook
    return WebhookPipeline(
        uow_factory=factory,
        provider=provider,
        idempotency=getattr(request.app.state, "idempotency_service", None),
        replay=ReplayProtection(max_age_seconds=settings.WEBHOOK_MAX_AGE_SECONDS),
        retry_engine=RetryEngine(policy=retry_policy),
        queue=getattr(request.app.state, "webhook_queue", None)
        if settings.WEBHOOK_QUEUE_ENABLED
        else None,
        refund_handler=refund_handler,
    )


def get_reconciliation_config(settings: SettingsDep) -> ReconciliationConfig:
    return ReconciliationConfig(
        stale_after=timedelta(seconds=settings.RECONCILIATION_STALE_AFTER_SECONDS),
        batch_limit=settings.RECONCILIATION_BATCH_LIMIT,
    )


# ---------------------------------------------------------------------------
# RBAC as a dependency
# ---------------------------------------------------------------------------
def enforce_tenant_rate_limit(
    category: EndpointCategory,
) -> Callable[..., None]:
    """The second rate-limit stage, keyed on the *authenticated* tenant (§24).

    The middleware counts every request before authentication (so an
    unauthenticated flood is throttled), but it cannot know the tenant yet. This
    dependency runs after authentication on the money-moving endpoints, where the
    tenant and API key are known, so a per-tenant ceiling is genuinely enforced
    rather than approximated by IP — which would punish every merchant behind one
    NAT for the traffic of one.
    """

    def dependency(
        request: Request,
        actor: ActorDep,
        limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    ) -> None:
        limiter.enforce(
            category,
            RequestIdentity(
                ip=request.client.host if request.client else None,
                tenant_id=actor.tenant_id,
                api_key_id=request.headers.get("X-Api-Key-Id"),
                user_id=actor.actor_id,
                endpoint=request.url.path,
            ),
        )

    return dependency


@dataclass(frozen=True)
class require:
    """Declare a route's required permission: ``Depends(require(Permission.X))``.

    Putting the permission in the signature means it shows up in the route
    definition and in the OpenAPI schema, instead of being buried in the body
    where it can be forgotten.
    """

    permission: object

    def __call__(self, actor: ActorDep) -> Actor:
        from payment_core.security.rbac import require_permission

        require_permission(actor, self.permission)  # type: ignore[arg-type]
        return actor
