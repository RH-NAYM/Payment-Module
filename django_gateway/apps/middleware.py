"""Django middleware: correlation ids, authentication, rate limiting (Task 17).

Enforces exactly the same Task 15 contracts as the FastAPI side, written
idiomatically for Django's synchronous ``get_response`` middleware rather than
ported from Starlette's ``BaseHTTPMiddleware``. The *rules* are shared
(:mod:`payment_core.contracts.api_v1` classifies routes,
:mod:`payment_core.contracts.http_errors` maps failures), so the two gateways
cannot diverge on which paths are public, which limit applies, or what a given
failure returns.

Install order in ``settings.MIDDLEWARE`` is correlation → authentication → rate
limiting, so that a rejected request still gets an id, and limits can be keyed on
the authenticated tenant.
"""
from __future__ import annotations

import logging
import time
from typing import Callable

from django.http import HttpRequest, HttpResponse, JsonResponse

from payment_core.contracts.api_v1 import (
    PUBLIC_PATH_PREFIXES,
    category_for_path,
    is_public_path,
)
from payment_core.contracts.http_errors import map_exception
from payment_core.security.auth import AuthenticationError, SignedRequest
from payment_core.security.rate_limit import RateLimitExceeded, RequestIdentity
from payment_core.security.rbac import Actor, Role
from payment_core.security.tenancy import TenantContext

from django_gateway.apps.services import (
    build_hmac_authenticator,
    build_jwt_service,
    build_rate_limiter,
)

__all__ = [
    "CorrelationIdMiddleware",
    "AuthenticationMiddleware",
    "RateLimitMiddleware",
    "CORRELATION_HEADER",
    "error_response",
]

logger = logging.getLogger(__name__)

CORRELATION_HEADER = "X-Correlation-ID"
_MAX_CORRELATION_LENGTH = 64


class CorrelationIdMiddleware:
    """Assign (or adopt) a correlation id and echo it on the response.

    A client-supplied id is adopted so a caller can trace across both systems, but
    it is sanitized and length-capped: an unbounded client string that lands in
    every log line is a log-injection vector.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        supplied = request.headers.get(CORRELATION_HEADER, "")
        cleaned = "".join(ch for ch in supplied if ch.isalnum() or ch in "-_")[
            :_MAX_CORRELATION_LENGTH
        ]
        from payment_core.domain.clock import utcnow  # local: keeps import graph flat
        from uuid import uuid4

        cid = cleaned or uuid4().hex
        request.correlation_id = cid  # type: ignore[attr-defined]
        started = time.monotonic()
        try:
            response = self.get_response(request)
        finally:
            logger.info(
                "http_request",
                extra={
                    "event": "http_request",
                    "method": request.method,
                    "path": request.path,
                    "correlation_id": cid,
                    "elapsed_ms": (time.monotonic() - started) * 1000,
                },
            )
        response[CORRELATION_HEADER] = cid
        return response


class AuthenticationMiddleware:
    """Establish ``request.actor`` and ``request.tenant_context``, or reject.

    Same two schemes as the FastAPI gateway: a JWT bearer token, or an API key with
    an HMAC signature over the canonical request (including a hash of the body).

    The tenant always comes from the **verified credential**, never from a header or
    body field, so no client input can select a tenant.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if is_public_path(request.path):
            return self.get_response(request)
        try:
            actor, context = self._authenticate(request)
        except AuthenticationError as error:
            return error_response(request, error)
        request.actor = actor  # type: ignore[attr-defined]
        request.tenant_context = context  # type: ignore[attr-defined]
        return self.get_response(request)

    def _authenticate(self, request: HttpRequest) -> tuple[Actor, TenantContext]:
        authorization = request.headers.get("Authorization", "")
        if authorization.lower().startswith("bearer "):
            claims = build_jwt_service().validate(authorization[7:].strip())
            actor = claims.to_actor()
            return actor, context_for(actor)
        if request.headers.get("X-Api-Key-Id"):
            signed = SignedRequest(
                method=request.method or "GET",
                path=request.path,
                query=request.META.get("QUERY_STRING", ""),
                timestamp=request.headers.get("X-Timestamp", ""),
                nonce=request.headers.get("X-Nonce", ""),
                # Django has already read the body; ``request.body`` is the same
                # bytes the signature covered.
                body=request.body,
                key_id=request.headers.get("X-Api-Key-Id", ""),
                signature=request.headers.get("X-Signature", ""),
            )
            actor = build_hmac_authenticator().authenticate(signed)
            return actor, context_for(actor)
        raise AuthenticationError(
            "No credentials presented. Supply a bearer token or a signed API key."
        )


def context_for(actor: Actor) -> TenantContext:
    """Derive the tenant context from the authenticated actor."""
    if actor.tenant_id is None:
        if Role.SUPER_ADMIN in actor.roles:
            return TenantContext.crossing_tenants(actor_id=actor.actor_id)
        raise AuthenticationError(
            "The presented credential names no tenant and is not platform-scoped."
        )
    return TenantContext.for_tenant(actor.tenant_id, actor_id=actor.actor_id)


class RateLimitMiddleware:
    """Apply §24 limits, keyed on whatever identity is available."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.path.startswith(PUBLIC_PATH_PREFIXES):
            return self.get_response(request)
        actor = getattr(request, "actor", None)
        identity = RequestIdentity(
            ip=request.META.get("REMOTE_ADDR"),
            tenant_id=getattr(actor, "tenant_id", None),
            api_key_id=request.headers.get("X-Api-Key-Id"),
            user_id=getattr(actor, "actor_id", None),
            endpoint=request.path,
        )
        try:
            build_rate_limiter().enforce(
                category_for_path(request.method or "GET", request.path), identity
            )
        except RateLimitExceeded as error:
            response = error_response(request, error)
            response["Retry-After"] = str(error.retry_after_seconds)
            return response
        return self.get_response(request)


def error_response(request: HttpRequest, error: BaseException) -> JsonResponse:
    """The shared error body — identical in shape to the FastAPI gateway's."""
    mapping, message = map_exception(error)
    cid = getattr(request, "correlation_id", None)
    if mapping.status >= 500:
        logger.exception(
            "unhandled_exception",
            extra={
                "event": "unhandled_exception",
                "path": request.path,
                "correlation_id": cid,
            },
        )
    else:
        logger.warning(
            "request_rejected",
            extra={
                "event": "request_rejected",
                "path": request.path,
                "code": mapping.code,
                "status": mapping.status,
                "correlation_id": cid,
                # The exception type, never its message: an auth error's text can
                # name a key id.
                "error": type(error).__name__,
            },
        )
    response = JsonResponse(
        {"code": mapping.code, "message": message, "correlation_id": cid},
        status=mapping.status,
    )
    if cid:
        response[CORRELATION_HEADER] = cid
    return response
