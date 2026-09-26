"""FastAPI application factory (§34, §42, Task 16).

Assembles the app from the pieces built elsewhere: settings (§39), middleware
(correlation id → authentication → rate limiting), the v1 router, the shared
async HTTP client (§35), and the exception handlers that keep internals off the
wire (§38).

The app contains no business logic. It owns lifecycle (open and close the
connection pool), composition, and error translation.
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from payment_core.security.rate_limit import RateLimitExceeded
from payment_core.services.observability import (
    HealthReport,
    HealthStatus,
    MetricName,
    configure_logging,
    metrics,
)

from fastapi_gateway.app.api.v1 import router as v1_router
from fastapi_gateway.app.core.errors import map_exception
from fastapi_gateway.app.core.settings import Settings, get_settings
from fastapi_gateway.app.dependencies import (
    get_hmac_authenticator,
    get_jwt_service,
    get_rate_limiter,
)
from fastapi_gateway.app.infrastructure.http.client import (
    CircuitBreaker,
    ProviderHttpClient,
)
from fastapi_gateway.app.middleware import (
    CORRELATION_HEADER,
    AuthenticationMiddleware,
    CorrelationIdMiddleware,
    RateLimitMiddleware,
)
from fastapi_gateway.app.schemas.payments import HealthOut

__all__ = ["create_app", "app"]

logger = logging.getLogger(__name__)


def _configure_logging(settings: Settings) -> None:
    """Install the shared JSON formatter (Task 19, §30).

    Shared with the Django gateway so both services emit the same field set and one
    query works across them — and, more importantly, so both get the same redaction
    guarantee from one implementation.
    """
    configure_logging(
        service=settings.SERVICE_NAME,
        environment=settings.ENVIRONMENT,
        level=settings.LOG_LEVEL,
        # A traceback belongs in a server-side log; the HTTP error mapping is what
        # keeps it away from clients.
        include_traceback=True,
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the application.

    A factory rather than a module-level singleton, so tests can build an app with
    a different configuration profile without mutating global state.
    """
    settings = settings or get_settings()
    # Refuse to boot in production without real secrets, before serving anything.
    settings.assert_production_ready()
    _configure_logging(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # One pooled HTTP client for the whole process (§35): per-request clients
        # would mean a TLS handshake per provider call and no shared breaker.
        app.state.http_client = ProviderHttpClient(
            connect_timeout=settings.HTTP_CONNECT_TIMEOUT_SECONDS,
            read_timeout=settings.HTTP_READ_TIMEOUT_SECONDS,
            write_timeout=settings.HTTP_WRITE_TIMEOUT_SECONDS,
            pool_timeout=settings.HTTP_POOL_TIMEOUT_SECONDS,
            max_connections=settings.HTTP_MAX_CONNECTIONS,
            max_keepalive_connections=settings.HTTP_MAX_KEEPALIVE_CONNECTIONS,
            breaker=CircuitBreaker(
                failure_threshold=settings.CIRCUIT_FAILURE_THRESHOLD,
                reset_timeout_seconds=settings.CIRCUIT_RESET_TIMEOUT_SECONDS,
                half_open_max_calls=settings.CIRCUIT_HALF_OPEN_MAX_CALLS,
            ),
            default_headers={"User-Agent": f"{settings.SERVICE_NAME}/1"},
        )
        await app.state.http_client.start()
        try:
            yield
        finally:
            await app.state.http_client.aclose()

    app = FastAPI(
        title="Payment Gateway API",
        version="1",
        description=(
            "Versioned payment API. All business behaviour lives in payment_core "
            "and is shared with the Django gateway; these routes are adapters."
        ),
        lifespan=lifespan,
        # Docs are disabled in production: the schema is a map of the attack
        # surface, and it does not need to be public.
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None if settings.is_production else "/redoc",
        openapi_url=None if settings.is_production else "/openapi.json",
    )
    app.state.settings = settings

    # ---- middleware ---------------------------------------------------
    # Starlette runs middleware in reverse registration order, so the LAST
    # registered is outermost. Registering auth → limiter → correlation gives the
    # outer-to-inner order: correlation, then RATE LIMITING, then authentication.
    #
    # Rate limiting sits *outside* authentication deliberately. Putting it inside
    # meant an unauthenticated flood was rejected by auth before the limiter ever
    # ran — so the §24 authentication limit, whose entire purpose is to throttle
    # credential guessing, applied to nobody. Outside, every request is counted.
    #
    # The cost is that the tenant is not yet known here, so the middleware keys on
    # what a request carries before authentication: IP, API key id and endpoint.
    # The tenant-keyed limits for money-moving endpoints are enforced separately,
    # as a route dependency, where the authenticated actor exists.
    app.add_middleware(
        AuthenticationMiddleware,
        jwt_service_factory=lambda request: get_jwt_service(settings),
        hmac_factory=lambda request: get_hmac_authenticator(
            settings, request, _api_keys(request)
        ),
    )
    app.add_middleware(
        RateLimitMiddleware,
        limiter_factory=lambda request: get_rate_limiter(
            settings, _backend(request)
        ),
    )
    app.add_middleware(CorrelationIdMiddleware)

    # ---- routes -------------------------------------------------------
    app.include_router(v1_router, prefix=settings.API_PREFIX, tags=["v1"])

    @app.get("/health", response_model=HealthOut, tags=["ops"])
    async def health() -> HealthOut:
        """Liveness: is this process alive? Reveals nothing but its identity.

        Deliberately does **not** check dependencies. Liveness failing tells an
        orchestrator to *restart* the process, and restarting it will not fix a
        database that is down — that is what readiness is for.
        """
        return HealthOut(
            status="ok",
            service=settings.SERVICE_NAME,
            environment=settings.ENVIRONMENT,
        )

    @app.get("/health/ready", tags=["ops"])
    async def readiness():
        """Readiness: can this process serve traffic right now?

        Checks its dependencies, so an instance that cannot reach PostgreSQL is taken
        out of rotation rather than being sent requests it cannot serve.
        """
        checks: dict[str, str] = {
            "http_client": HealthStatus.OK
            if getattr(app.state, "http_client", None) is not None
            and app.state.http_client.is_started
            else HealthStatus.DEGRADED,
            "provider": HealthStatus.OK
            if getattr(app.state, "provider", None) is not None
            else HealthStatus.FAILING,
            "database": _database_health(),
        }
        report = HealthReport.from_checks(checks)
        return JSONResponse(
            status_code=200 if report.is_ready else 503,
            content={"status": report.status, "checks": dict(report.checks)},
        )

    @app.get("/metrics", tags=["ops"])
    async def metrics_endpoint():
        """The §29 instrumentation, as collected in-process.

        TODO(REQUIRES INFRASTRUCTURE DECISION): no metrics backend has been chosen,
        so this serves the raw snapshot rather than a Prometheus exposition or an OTLP
        push. The instrumentation points are in the code; only the export is pending.
        """
        snapshot = metrics.snapshot()
        snapshot["rates"] = {
            "provider_error_rate": metrics.rate(
                MetricName.PROVIDER_ERRORS, MetricName.PROVIDER_CALLS
            ),
            "webhook_rejection_rate": metrics.rate(
                MetricName.WEBHOOK_REJECTED, MetricName.WEBHOOK_RECEIVED
            ),
        }
        return JSONResponse(content=snapshot)

    # ---- error handling (§38) -----------------------------------------
    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        """Report *where* a request was malformed, never echo the value.

        Echoing the offending input back is how a validation error becomes a
        reflection channel, so only the field location and the rule are returned.
        """
        details = {
            ".".join(str(part) for part in error.get("loc", ())): error.get("msg", "")
            for error in exc.errors()
        }
        return _json_error(
            request,
            status=422,
            code="request.validation_failed",
            message="The request body or parameters are invalid.",
            details=details,
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        """Translate every escaped exception through the mapping table.

        An unmapped exception gets a flat 500 whose body says nothing. The full
        detail — including the traceback — goes to the log against the correlation
        id, which is the only place it belongs.
        """
        mapping, message = map_exception(exc)
        if mapping.status >= 500:
            logger.exception(
                "unhandled_exception",
                extra={
                    "event": "unhandled_exception",
                    "path": request.url.path,
                    "correlation_id": getattr(request.state, "correlation_id", None),
                },
            )
        else:
            logger.warning(
                "request_failed",
                extra={
                    "event": "request_failed",
                    "path": request.url.path,
                    "code": mapping.code,
                    "error": type(exc).__name__,
                    "correlation_id": getattr(request.state, "correlation_id", None),
                },
            )
        headers = None
        if isinstance(exc, RateLimitExceeded):
            headers = {"Retry-After": str(exc.retry_after_seconds)}
        return _json_error(
            request,
            status=mapping.status,
            code=mapping.code,
            message=message,
            headers=headers,
        )

    return app


def _json_error(
    request: Request,
    *,
    status: int,
    code: str,
    message: str,
    details: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    cid = getattr(request.state, "correlation_id", None)
    body: dict[str, object] = {"code": code, "message": message, "correlation_id": cid}
    if details:
        body["details"] = details
    response_headers = dict(headers or {})
    if cid:
        response_headers[CORRELATION_HEADER] = cid
    return JSONResponse(status_code=status, content=body, headers=response_headers or None)


def _database_health() -> str:
    """Whether the authoritative datastore is reachable.

    PostgreSQL is the source of truth, so its absence means not-ready, never
    merely degraded.
    """
    try:
        from sqlalchemy import text

        from fastapi_gateway.app.infrastructure.db.session import session_factory

        with session_factory() as session:
            session.execute(text("SELECT 1"))
        return HealthStatus.OK
    except Exception:  # noqa: BLE001 - a probe reports, it does not raise
        return HealthStatus.FAILING


def _backend(request: Request):
    from payment_core.security.rate_limit import InMemoryRateLimiterBackend

    backend = getattr(request.app.state, "rate_limit_backend", None)
    if backend is None:
        backend = InMemoryRateLimiterBackend()
        request.app.state.rate_limit_backend = backend
    return backend


def _api_keys(request: Request):
    from payment_core.security.auth import InMemoryApiKeyStore

    store = getattr(request.app.state, "api_key_store", None)
    if store is None:
        store = InMemoryApiKeyStore()
        request.app.state.api_key_store = store
    return store


#: The ASGI application uvicorn serves.
app = create_app()
