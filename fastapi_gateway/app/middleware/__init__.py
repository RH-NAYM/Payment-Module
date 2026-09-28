"""Request middleware: correlation ids, authentication, rate limiting (Task 16).

Order matters and is enforced by how they are installed in
:mod:`fastapi_gateway.app.main`:

1. **Correlation id** — outermost, so even a request rejected by authentication
   gets an id that appears in both the log line and the error response.
2. **Authentication** — establishes ``request.state.actor`` and
   ``request.state.tenant_context``. It does not authorize; RBAC is per route
   (Task 15's ``require_permission`` via a dependency).
3. **Rate limiting** — innermost of the three, so limits can be keyed on the
   authenticated tenant and API key, which is only known after authentication.
   Unauthenticated traffic is still limited, by IP.

None of these contain business logic; they establish and enforce the Task 15
contracts.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Awaitable, Callable
from contextvars import Token

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from fastapi_gateway.app.core.errors import map_exception
from fastapi_gateway.app.infrastructure.http.client import (
    new_correlation_id,
    set_correlation_id,
)
from payment_core.contracts.api_v1 import (
    PUBLIC_PATH_PREFIXES,
    category_for_path,
    is_public_path,
)
from payment_core.security.auth import AuthenticationError, SignedRequest
from payment_core.security.rate_limit import (
    RateLimitExceeded,
    RequestIdentity,
)
from payment_core.security.rbac import Actor, Role
from payment_core.security.tenancy import TenantContext
from payment_core.services.audit import AuditContext, audit_context
from payment_core.services.observability import (
    LogContext,
    MetricName,
    log_context,
    metrics,
    observe_duration,
)

__all__ = [
    "CORRELATION_HEADER",
    "AuthenticationMiddleware",
    "CorrelationIdMiddleware",
    "RateLimitMiddleware",
]

logger = logging.getLogger(__name__)

CORRELATION_HEADER = "X-Correlation-ID"


class CorrelationIdMiddleware(BaseHTTPMiddleware):
    """Assign (or adopt) a correlation id and echo it on the response.

    A client-supplied id is adopted so a caller can trace a request across its own
    systems and ours, but it is length-capped and stripped of control characters —
    an unbounded client string that ends up in every log line is a log-injection
    vector.
    """

    MAX_LENGTH = 64

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        supplied = request.headers.get(CORRELATION_HEADER, "")
        cleaned = "".join(ch for ch in supplied if ch.isalnum() or ch in "-_")[: self.MAX_LENGTH]
        cid = cleaned or new_correlation_id()
        request.state.correlation_id = cid
        token = set_correlation_id(cid)
        started = time.monotonic()
        try:
            # §67: establishing the log context here means every line emitted
            # downstream — including from payment_core, which knows nothing about
            # HTTP — carries the same correlation id without anyone threading it
            # through. observe_duration records the request latency either way,
            # including when the handler raises.
            with (
                log_context(LogContext(request_id=cid, correlation_id=cid)),
                observe_duration(MetricName.HTTP_REQUEST_MS, attributes={"path": request.url.path}),
            ):
                response = await call_next(request)
                response.headers[CORRELATION_HEADER] = cid
                return response
        finally:
            # In a finally, so a request that raised is still logged — the failures
            # are the lines you most want.
            logger.info(
                "http_request",
                extra={
                    "event": "http_request",
                    "method": request.method,
                    "path": request.url.path,
                    "correlation_id": cid,
                    "duration_ms": (time.monotonic() - started) * 1000,
                },
            )
            _reset_correlation_id(token)


def _reset_correlation_id(token: Token[str | None]) -> None:
    """Restore the previous correlation id for this context."""
    from fastapi_gateway.app.infrastructure.http import client as _client

    _client._correlation_id.reset(token)


class AuthenticationMiddleware(BaseHTTPMiddleware):
    """Establish the actor and tenant context, or reject.

    Two schemes (§21):

    * ``Authorization: Bearer <jwt>`` for user-facing calls;
    * ``X-Api-Key-Id`` + ``X-Signature`` + ``X-Timestamp`` + ``X-Nonce`` for
      server-to-server calls, verified as an HMAC over the canonical request
      including a hash of the body (§22).

    A request that presents neither is rejected unless the path is public. Note it
    **reads the body** to verify the signature and then makes it available again;
    a signature that did not cover the body would be close to worthless.
    """

    def __init__(self, app, *, jwt_service_factory, hmac_factory) -> None:
        super().__init__(app)
        self._jwt_factory = jwt_service_factory
        self._hmac_factory = hmac_factory

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if is_public_path(request.url.path):
            return await call_next(request)

        try:
            actor, context = await self._authenticate(request)
        except AuthenticationError as error:
            metrics.add(MetricName.AUTH_FAILED)
            return _error_response(request, error)

        request.state.actor = actor
        request.state.tenant_context = context
        cid = getattr(request.state, "correlation_id", None)
        # The audit context is established from the *verified* credential, so every
        # audit row written downstream is attributed correctly without each service
        # being handed the actor.
        with (
            audit_context(
                AuditContext(
                    actor_id=actor.actor_id,
                    tenant_id=actor.tenant_id,
                    correlation_id=cid,
                    request_id=cid,
                    ip_address=request.client.host if request.client else None,
                    user_agent=request.headers.get("User-Agent"),
                )
            ),
            log_context(tenant_id=str(actor.tenant_id) if actor.tenant_id else None),
        ):
            return await call_next(request)

    async def _authenticate(self, request: Request) -> tuple[Actor, TenantContext]:
        authorization = request.headers.get("Authorization", "")
        if authorization.lower().startswith("bearer "):
            return self._authenticate_jwt(request, authorization[7:].strip())
        if request.headers.get("X-Api-Key-Id"):
            return await self._authenticate_hmac(request)
        raise AuthenticationError(
            "No credentials presented. Supply a bearer token or a signed API key."
        )

    def _authenticate_jwt(self, request: Request, token: str) -> tuple[Actor, TenantContext]:
        claims = self._jwt_factory(request).validate(token)
        actor = claims.to_actor()
        return actor, _context_for(actor)

    async def _authenticate_hmac(self, request: Request) -> tuple[Actor, TenantContext]:
        body = await request.body()
        signed = SignedRequest(
            method=request.method,
            path=request.url.path,
            query=request.url.query or "",
            timestamp=request.headers.get("X-Timestamp", ""),
            nonce=request.headers.get("X-Nonce", ""),
            body=body,
            key_id=request.headers.get("X-Api-Key-Id", ""),
            signature=request.headers.get("X-Signature", ""),
        )
        actor = self._hmac_factory(request).authenticate(signed)
        return actor, _context_for(actor)


def _context_for(actor: Actor) -> TenantContext:
    """Derive the tenant context from the authenticated actor — never from input.

    This is the crux of tenancy safety at the HTTP edge: the tenant comes from the
    verified credential, so a client cannot select a tenant by sending a header or
    a body field. A platform-level actor gets an explicitly cross-tenant context.
    """
    if actor.tenant_id is None:
        if Role.SUPER_ADMIN in actor.roles:
            return TenantContext.crossing_tenants(actor_id=actor.actor_id)
        raise AuthenticationError(
            "The presented credential names no tenant and is not platform-scoped."
        )
    return TenantContext.for_tenant(actor.tenant_id, actor_id=actor.actor_id)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Apply §24 limits, keyed on whatever identity is available."""

    def __init__(self, app, *, limiter_factory) -> None:
        super().__init__(app)
        self._limiter_factory = limiter_factory

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.url.path.startswith(PUBLIC_PATH_PREFIXES):
            return await call_next(request)

        actor = getattr(request.state, "actor", None)
        identity = RequestIdentity(
            ip=request.client.host if request.client else None,
            tenant_id=getattr(actor, "tenant_id", None),
            api_key_id=request.headers.get("X-Api-Key-Id"),
            user_id=getattr(actor, "actor_id", None),
            endpoint=_endpoint_key(request),
        )
        category = category_for_path(request.method, request.url.path)
        try:
            self._limiter_factory(request).enforce(category, identity)
        except RateLimitExceeded as error:
            metrics.add(MetricName.RATE_LIMITED, attributes={"category": category.value})
            response = _error_response(request, error)
            response.headers["Retry-After"] = str(error.retry_after_seconds)
            return response
        return await call_next(request)


#: Path segments that are identifiers rather than route structure.
_ID_SEGMENT = re.compile(
    r"^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d+)$",
    re.IGNORECASE,
)


def _endpoint_key(request: Request) -> str:
    """A rate-limit bucket key for the *route*, not the individual resource.

    This matters more than it looks. Using ``request.url.path`` puts every distinct
    payment id in its own bucket, so a per-endpoint limit would never trip — an
    attacker enumerating ids would be unlimited by construction. The route template
    is used when routing has already happened; when the limiter runs before routing
    (which it does, so that unauthenticated floods are counted), identifier-looking
    segments are collapsed to ``{id}`` to reconstruct the template.
    """
    route = request.scope.get("route")
    template = getattr(route, "path", None)
    if template:
        return template
    segments = [
        "{id}" if _ID_SEGMENT.match(segment) else segment for segment in request.url.path.split("/")
    ]
    return "/".join(segments)


def _error_response(request: Request, error: Exception) -> JSONResponse:
    """Build the standard error body for a middleware-level rejection."""
    mapping, message = map_exception(error)
    cid = getattr(request.state, "correlation_id", None)
    logger.warning(
        "request_rejected",
        extra={
            "event": "request_rejected",
            "path": request.url.path,
            "code": mapping.code,
            "status": mapping.status,
            "correlation_id": cid,
            # The exception type, never its message: an auth error's text can
            # name a key id.
            "error": type(error).__name__,
        },
    )
    return JSONResponse(
        status_code=mapping.status,
        content={"code": mapping.code, "message": message, "correlation_id": cid},
        headers={CORRELATION_HEADER: cid} if cid else None,
    )
