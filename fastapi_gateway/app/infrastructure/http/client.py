"""Shared async HTTP client for provider communication (§35, §36, Task 16).

**One** client, used by every provider adapter, so the safety properties below are
guaranteed once instead of re-argued per provider:

* **Connection pooling** — a single long-lived ``httpx.AsyncClient`` with bounded
  pool limits, rather than a new connection (and TLS handshake) per call.
* **Explicit, bounded timeouts** — connect / read / write / pool are all set from
  configuration. There is no code path that passes ``timeout=None``:
  :class:`ProviderHttpClient` rejects a non-positive or infinite timeout at
  construction. A payment call that hangs forever holds a database connection and
  a worker slot; it is strictly worse than a call that fails fast.
* **TLS verification always on** — ``verify`` is hardcoded ``True`` and is not a
  parameter, so it cannot be disabled by configuration, by a test helper, or by a
  provider adapter having a bad day.
* **Retry policy comes from Task 12's retry engine** — the client does not invent
  its own. Failures are classified and only safe classes are retried, and a
  money-moving call is never retried without an idempotency key.
* **Correlation IDs** — every request carries ``X-Correlation-ID``, taken from the
  ambient request context so a provider call can be tied back to the inbound API
  request in logs.
* **Redacted logging** — headers and bodies are never logged verbatim; secrets are
  scrubbed through the Task 08 redaction discipline before anything is emitted.
* **Circuit breaker** — a per-host breaker stops hammering a provider that is
  clearly down, and fails fast instead of queueing timeouts.

The client is provider-agnostic: it knows nothing about bKash or Nagad. Adapters
(Task 18) pass their own URLs, headers and bodies.
"""
from __future__ import annotations

import logging
import math
import time
from contextvars import ContextVar
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping
from uuid import uuid4

import httpx

from payment_core.security.redact import REDACTED
from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.retry_engine import (
    ErrorClass,
    RetryEngine,
    RetryPolicy,
    classify_error,
)

__all__ = [
    "CircuitBreaker",
    "CircuitBreakerOpen",
    "CircuitState",
    "HttpClientError",
    "ProviderHttpClient",
    "ProviderHttpError",
    "correlation_id",
    "set_correlation_id",
    "new_correlation_id",
    "SENSITIVE_HEADERS",
]

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Correlation IDs
# ---------------------------------------------------------------------------
# A ContextVar rather than a thread-local: the FastAPI side is async, so one
# thread serves many concurrent requests and a thread-local would cross-talk.
_correlation_id: ContextVar[str | None] = ContextVar("correlation_id", default=None)


def correlation_id() -> str | None:
    """The correlation id for the request being served, if one was set."""
    return _correlation_id.get()


def set_correlation_id(value: str) -> object:
    """Set the correlation id; returns a token for ``reset``."""
    return _correlation_id.set(value)


def new_correlation_id() -> str:
    return uuid4().hex


#: Header names whose values are never logged.
SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-app-key",
        "x-signature",
        "x-hmac-signature",
        "cookie",
        "set-cookie",
        "x-auth-token",
    }
)


def _safe_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Header map with every credential-bearing value replaced."""
    if not headers:
        return {}
    return {
        key: (REDACTED if key.lower() in SENSITIVE_HEADERS else value)
        for key, value in headers.items()
    }


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class HttpClientError(Exception):
    """Base class for transport-level failures raised by this client."""


class ProviderHttpError(HttpClientError):
    """A provider returned a non-success status.

    Carries ``http_status`` so Task 12's :func:`classify_error` can map it onto
    the §15 taxonomy without this module duplicating that logic. The body is
    *not* attached: a provider error body can contain credentials or PII, and it
    must not travel attached to an exception that might be logged.
    """

    def __init__(self, status_code: int, *, url: str, method: str) -> None:
        self.http_status = status_code
        self.url = url
        self.method = method
        super().__init__(
            f"Provider returned HTTP {status_code} for {method} {url}. "
            "Response body withheld: it may contain credentials or PII."
        )


class CircuitBreakerOpen(HttpClientError):
    """The breaker is open for this host; the call was not attempted."""

    #: Treated as "provider unavailable", which the retry engine considers
    #: retryable — after the reset timeout, not immediately.
    error_class = ErrorClass.PROVIDER_UNAVAILABLE

    def __init__(self, host: str, retry_after_seconds: float) -> None:
        self.host = host
        self.retry_after_seconds = retry_after_seconds
        super().__init__(
            f"Circuit breaker is open for {host}; failing fast for another "
            f"{retry_after_seconds:.0f}s instead of queueing a call that is "
            "very likely to time out."
        )


# ---------------------------------------------------------------------------
# Circuit breaker (§36)
# ---------------------------------------------------------------------------


class CircuitState(str, Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


@dataclass
class CircuitBreaker:
    """Per-host breaker: closed → open → half-open → closed.

    Only failures the retry engine classes as *infrastructure* trouble
    (``TRANSIENT``, ``PROVIDER_UNAVAILABLE``, ``RATE_LIMITED``) count toward
    tripping. A ``VALIDATION`` rejection means our request was wrong, not that
    the provider is down — counting it would take a provider offline over a bad
    payload.
    """

    failure_threshold: int = 5
    reset_timeout_seconds: float = 30.0
    half_open_max_calls: int = 1
    time_fn: Any = time.monotonic

    #: Failure classes that indicate the *provider* is in trouble.
    TRIPPING_CLASSES = frozenset(
        {ErrorClass.TRANSIENT, ErrorClass.PROVIDER_UNAVAILABLE, ErrorClass.RATE_LIMITED}
    )

    def __post_init__(self) -> None:
        if self.failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if self.reset_timeout_seconds <= 0:
            raise ValueError("reset_timeout_seconds must be positive")
        self._failures: dict[str, int] = {}
        self._opened_at: dict[str, float] = {}
        self._half_open_calls: dict[str, int] = {}

    def state(self, host: str) -> CircuitState:
        opened = self._opened_at.get(host)
        if opened is None:
            return CircuitState.CLOSED
        if self.time_fn() - opened >= self.reset_timeout_seconds:
            return CircuitState.HALF_OPEN
        return CircuitState.OPEN

    def before_request(self, host: str) -> None:
        """Raise :exc:`CircuitBreakerOpen` if the call must not be attempted."""
        state = self.state(host)
        if state is CircuitState.OPEN:
            elapsed = self.time_fn() - self._opened_at[host]
            raise CircuitBreakerOpen(host, self.reset_timeout_seconds - elapsed)
        if state is CircuitState.HALF_OPEN:
            # Let a limited number of probes through to test the water.
            attempts = self._half_open_calls.get(host, 0)
            if attempts >= self.half_open_max_calls:
                raise CircuitBreakerOpen(host, self.reset_timeout_seconds)
            self._half_open_calls[host] = attempts + 1

    def record_success(self, host: str) -> None:
        """A success closes the breaker and clears the failure count."""
        self._failures.pop(host, None)
        self._opened_at.pop(host, None)
        self._half_open_calls.pop(host, None)

    def record_failure(self, host: str, error: BaseException) -> None:
        """Count a failure, and trip if it crosses the threshold."""
        if classify_error(error) not in self.TRIPPING_CLASSES:
            return
        if self.state(host) is CircuitState.HALF_OPEN:
            # The probe failed: re-open for another full timeout.
            self._opened_at[host] = self.time_fn()
            self._half_open_calls.pop(host, None)
            return
        count = self._failures.get(host, 0) + 1
        self._failures[host] = count
        if count >= self.failure_threshold:
            self._opened_at[host] = self.time_fn()
            logger.warning(
                "circuit_breaker_opened",
                extra={"host": host, "consecutive_failures": count},
            )


# ---------------------------------------------------------------------------
# The client
# ---------------------------------------------------------------------------


class ProviderHttpClient:
    """The single async HTTP client every provider adapter uses.

    :param connect_timeout/read_timeout/write_timeout/pool_timeout: explicit,
        finite, positive. Validated — there is no way to request "no timeout".
    :param retry_policy: Task 12's policy; the client does not invent retries.
    :param breaker: per-host circuit breaker (§36).
    :param max_connections/max_keepalive_connections: pool bounds.
    :param default_headers: sent on every request (e.g. a user agent).
    """

    def __init__(
        self,
        *,
        connect_timeout: float = 5.0,
        read_timeout: float = 15.0,
        write_timeout: float = 10.0,
        pool_timeout: float = 5.0,
        max_connections: int = 100,
        max_keepalive_connections: int = 20,
        retry_policy: RetryPolicy | None = None,
        breaker: CircuitBreaker | None = None,
        default_headers: Mapping[str, str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        for name, value in (
            ("connect_timeout", connect_timeout),
            ("read_timeout", read_timeout),
            ("write_timeout", write_timeout),
            ("pool_timeout", pool_timeout),
        ):
            if value is None or not math.isfinite(value) or value <= 0:
                raise ValueError(
                    f"{name} must be a positive, finite number of seconds. "
                    "An infinite timeout is never permitted: a hung provider call "
                    "holds a connection and a worker slot indefinitely."
                )
        self._timeout = httpx.Timeout(
            connect=connect_timeout,
            read=read_timeout,
            write=write_timeout,
            pool=pool_timeout,
        )
        self._limits = httpx.Limits(
            max_connections=max_connections,
            max_keepalive_connections=max_keepalive_connections,
        )
        self._retry_engine = RetryEngine(policy=retry_policy or RetryPolicy())
        self._breaker = breaker or CircuitBreaker()
        self._default_headers = dict(default_headers or {})
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    # -- lifecycle -------------------------------------------------------
    async def __aenter__(self) -> "ProviderHttpClient":
        await self.start()
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def start(self) -> None:
        """Open the pooled client. Called once at application startup."""
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self._timeout,
                limits=self._limits,
                # TLS verification is not configurable. Disabling it on a payment
                # integration would make the whole channel worthless.
                verify=True,
                follow_redirects=False,
                transport=self._transport,
                headers=self._default_headers,
            )

    async def aclose(self) -> None:
        """Close the pool at shutdown, so connections are not leaked."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @property
    def is_started(self) -> bool:
        return self._client is not None

    # -- requests --------------------------------------------------------
    async def request(
        self,
        method: str,
        url: str,
        *,
        json: Any = None,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        operation: IdempotentOperation | None = None,
        idempotency_key: str | None = None,
    ) -> httpx.Response:
        """Perform one provider call, with retries, breaker and safe logging.

        :param operation: the financial operation this call performs, when it is
            one. Passing it makes the retry engine refuse to repeat the call
            without ``idempotency_key`` — the guard against a double charge.
        :raises CircuitBreakerOpen: the host is being failed fast.
        :raises ProviderHttpError: non-2xx response.
        :raises httpx.HTTPError: transport failure after retries are exhausted.
        """
        if self._client is None:
            raise RuntimeError(
                "ProviderHttpClient is not started; call start() during "
                "application startup so the connection pool is shared."
            )

        host = httpx.URL(url).host or "unknown"
        request_headers = dict(headers or {})
        cid = correlation_id() or new_correlation_id()
        request_headers.setdefault("X-Correlation-ID", cid)

        attempt = 0
        while True:
            attempt += 1
            self._breaker.before_request(host)
            started = time.monotonic()
            try:
                response = await self._client.request(
                    method.upper(),
                    url,
                    json=json,
                    content=content,
                    headers=request_headers,
                    params=params,
                )
                if response.status_code >= 400:
                    raise ProviderHttpError(
                        response.status_code, url=url, method=method.upper()
                    )
            except BaseException as error:  # noqa: BLE001 - re-raised below
                self._breaker.record_failure(host, error)
                self._log(
                    "provider_request_failed",
                    method=method,
                    url=url,
                    host=host,
                    headers=request_headers,
                    correlation_id=cid,
                    attempt=attempt,
                    elapsed_ms=(time.monotonic() - started) * 1000,
                    error=type(error).__name__,
                    error_class=classify_error(error).value,
                    level=logging.WARNING,
                )
                decision = self._retry_engine.decide(
                    error,
                    attempt=attempt,
                    operation=operation,
                    idempotency_key=idempotency_key,
                )
                if decision.should_retry:
                    import asyncio

                    # Async sleep: never block the event loop on a backoff.
                    await asyncio.sleep(decision.delay_seconds)
                    continue
                raise

            self._breaker.record_success(host)
            self._log(
                "provider_request_succeeded",
                method=method,
                url=url,
                host=host,
                headers=request_headers,
                correlation_id=cid,
                attempt=attempt,
                elapsed_ms=(time.monotonic() - started) * 1000,
                status=response.status_code,
                level=logging.INFO,
            )
            return response

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    # -- logging ---------------------------------------------------------
    def _log(self, event: str, *, level: int = logging.INFO, **fields: Any) -> None:
        """Emit a structured log line with every secret scrubbed.

        Only the metadata of a provider exchange is recorded: method, host, path,
        status, timing, correlation id. Request and response *bodies* are never
        logged — a payment body carries PII and sometimes credentials, and a log
        aggregator is not a place to put either. Task 19 formalizes the format.
        """
        fields["headers"] = _safe_headers(fields.get("headers"))
        logger.log(level, event, extra={"event": event, **fields})
