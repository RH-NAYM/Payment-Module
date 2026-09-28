"""Rate limiting (master spec §24, Task 15).

A configuration-driven limiter with a backend interface. Two rules shape it:

* **No magic numbers.** Every limit is a :class:`RateLimitRule` supplied through
  :class:`RateLimitConfig`. This module ships a *documented default profile* per
  endpoint category (§24's categories: authentication, payment creation, refunds,
  webhooks, administration, public reads), but any of it can be replaced from
  externalized configuration (§39) in Tasks 16/17. Nothing is hardcoded at a call
  site.
* **Redis is a limiter, never a source of truth.** The backend interface is
  storage-agnostic; a Redis implementation belongs in each gateway's infra layer.
  Losing the limiter's state degrades rate limiting, never financial correctness —
  PostgreSQL remains authoritative for everything that matters
  (``GLOBAL_RULES``).

Dimensions
----------
A rule is applied along one or more of five dimensions — IP, tenant, API key,
user, endpoint — and the limiter builds its bucket key from exactly the
dimensions a rule names. So "100 payment creations per tenant per minute" and
"10 auth attempts per IP per minute" are the same mechanism with different
dimension sets, not two code paths.

Algorithm
---------
A fixed-window counter over the backend, which is what a Redis ``INCR`` + ``EXPIRE``
gives cheaply and atomically. :class:`InMemoryRateLimiterBackend` models the same
semantics for tests. The window is deliberately simple and explicit; the
docstrings state its known edge (a burst straddling a window boundary can reach
up to 2x the limit), because a rate limiter that silently under-delivers on its
promise is worse than one whose limits are understood.

Framework-free: stdlib only, no Redis client.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from uuid import UUID

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_PROFILE",
    "Dimension",
    "EndpointCategory",
    "InMemoryRateLimiterBackend",
    "RateLimitBackend",
    "RateLimitConfig",
    "RateLimitDecision",
    "RateLimitExceeded",
    "RateLimitRule",
    "RateLimiter",
    "RequestIdentity",
]


class Dimension(str, Enum):
    """What a limit is counted *per*. §24's five dimensions."""

    IP = "IP"
    TENANT = "TENANT"
    API_KEY = "API_KEY"
    USER = "USER"
    ENDPOINT = "ENDPOINT"


class EndpointCategory(str, Enum):
    """The §24 endpoint categories that carry distinct limits."""

    AUTHENTICATION = "AUTHENTICATION"
    PAYMENT_CREATE = "PAYMENT_CREATE"
    REFUND = "REFUND"
    WEBHOOK = "WEBHOOK"
    ADMIN = "ADMIN"
    PUBLIC_READ = "PUBLIC_READ"


@dataclass(frozen=True)
class RateLimitRule:
    """One limit: ``limit`` requests per ``window_seconds``, per ``dimensions``.

    :param limit: maximum requests allowed in a window.
    :param window_seconds: the window length.
    :param dimensions: which parts of the request identity form the bucket key.
        Naming :attr:`Dimension.ENDPOINT` alongside others gives a per-endpoint
        limit; omitting it shares one budget across endpoints.
    :param name: a label used in the bucket key and in error messages.
    """

    limit: int
    window_seconds: int
    dimensions: tuple[Dimension, ...]
    name: str = ""

    def __post_init__(self) -> None:
        if self.limit < 1:
            raise ValueError("limit must be >= 1")
        if self.window_seconds < 1:
            raise ValueError("window_seconds must be >= 1")
        if not self.dimensions:
            raise ValueError(
                "a rule must name at least one dimension; a global counter would "
                "let one noisy caller throttle everybody"
            )
        for dimension in self.dimensions:
            if not isinstance(dimension, Dimension):
                raise TypeError("dimensions must contain Dimension members")

    @property
    def per_minute(self) -> float:
        """The limit normalized to requests per minute, for comparison/logging."""
        return self.limit * 60 / self.window_seconds


# The documented default profile. Every value is a deliberate starting point,
# overridable from configuration — the *shape* is the contract, not the numbers.
DEFAULT_PROFILE: Mapping[EndpointCategory, RateLimitRule] = {
    # Credential-guessing defence: tight, and per IP *and* per user so neither a
    # single source nor a single targeted account can be ground down.
    EndpointCategory.AUTHENTICATION: RateLimitRule(
        limit=10,
        window_seconds=60,
        dimensions=(Dimension.IP, Dimension.USER),
        name="authentication",
    ),
    # Payment creation is the expensive path (it calls a provider), so it is
    # limited per tenant and API key rather than per IP — a server-to-server
    # integration legitimately shares one IP.
    EndpointCategory.PAYMENT_CREATE: RateLimitRule(
        limit=100,
        window_seconds=60,
        dimensions=(Dimension.TENANT, Dimension.API_KEY),
        name="payment_create",
    ),
    # Refunds move money outward; a runaway loop here is worse than a slow
    # integration, so the ceiling is deliberately lower than payment creation.
    EndpointCategory.REFUND: RateLimitRule(
        limit=30,
        window_seconds=60,
        dimensions=(Dimension.TENANT, Dimension.API_KEY),
        name="refund",
    ),
    # Webhooks are inbound from the provider: generous, because throttling a
    # provider's retries hurts us, and keyed per tenant+endpoint. Correctness
    # here comes from replay protection (Task 12), not from the rate limiter.
    EndpointCategory.WEBHOOK: RateLimitRule(
        limit=1000,
        window_seconds=60,
        dimensions=(Dimension.TENANT, Dimension.ENDPOINT),
        name="webhook",
    ),
    # Administration is low-volume by nature; a spike means something is wrong.
    EndpointCategory.ADMIN: RateLimitRule(
        limit=60,
        window_seconds=60,
        dimensions=(Dimension.USER, Dimension.ENDPOINT),
        name="admin",
    ),
    EndpointCategory.PUBLIC_READ: RateLimitRule(
        limit=300,
        window_seconds=60,
        dimensions=(Dimension.IP, Dimension.ENDPOINT),
        name="public_read",
    ),
}


@dataclass(frozen=True)
class RateLimitConfig:
    """The active set of rules. Supplied by configuration, never hardcoded.

    :param rules: category → rule. Defaults to :data:`DEFAULT_PROFILE`.
    :param overrides: per-tenant overrides, so a high-volume merchant can be
        raised without touching code or affecting anyone else.
    :param enabled: a kill switch for local development and load testing.
    """

    rules: Mapping[EndpointCategory, RateLimitRule] = field(
        default_factory=lambda: dict(DEFAULT_PROFILE)
    )
    overrides: Mapping[tuple[UUID, EndpointCategory], RateLimitRule] = field(default_factory=dict)
    enabled: bool = True

    def rule_for(
        self, category: EndpointCategory, tenant_id: UUID | None = None
    ) -> RateLimitRule | None:
        """The rule that applies, honouring a per-tenant override."""
        if tenant_id is not None:
            override = self.overrides.get((tenant_id, category))
            if override is not None:
                return override
        return self.rules.get(category)

    def with_rule(self, category: EndpointCategory, rule: RateLimitRule) -> RateLimitConfig:
        """Return a copy with ``category``'s rule replaced."""
        rules = dict(self.rules)
        rules[category] = rule
        return replace(self, rules=rules)

    def with_override(
        self, tenant_id: UUID, category: EndpointCategory, rule: RateLimitRule
    ) -> RateLimitConfig:
        """Return a copy with a per-tenant override added."""
        overrides = dict(self.overrides)
        overrides[(tenant_id, category)] = rule
        return replace(self, overrides=overrides)


@dataclass(frozen=True)
class RequestIdentity:
    """The parts of a request a limit can be counted against."""

    ip: str | None = None
    tenant_id: UUID | None = None
    api_key_id: str | None = None
    user_id: str | None = None
    endpoint: str | None = None

    def value_for(self, dimension: Dimension) -> str:
        """This identity's value along ``dimension``.

        A dimension the request cannot supply becomes ``"-"`` rather than an
        error: an unauthenticated auth attempt has no user id, and it must still
        be counted (by IP) rather than escaping the limit.
        """
        mapping = {
            Dimension.IP: self.ip,
            Dimension.TENANT: str(self.tenant_id) if self.tenant_id else None,
            Dimension.API_KEY: self.api_key_id,
            Dimension.USER: self.user_id,
            Dimension.ENDPOINT: self.endpoint,
        }
        return mapping.get(dimension) or "-"


@dataclass(frozen=True)
class RateLimitDecision:
    """The limiter's verdict on one request."""

    allowed: bool
    rule: RateLimitRule | None
    key: str = ""
    count: int = 0
    remaining: int = 0
    retry_after_seconds: int = 0
    #: True when the counter store could not be reached and the request was allowed
    #: through un-counted. Callers surface this (log line, metric) rather than
    #: treating the request as normally within its limit.
    backend_unavailable: bool = False

    @property
    def limit(self) -> int | None:
        return self.rule.limit if self.rule else None


class RateLimitExceeded(Exception):
    """The request exceeded its limit.

    Carries ``retry_after_seconds`` so the HTTP layer can set ``Retry-After``
    honestly instead of guessing.
    """

    as_http_status = 429

    def __init__(self, decision: RateLimitDecision) -> None:
        self.decision = decision
        self.retry_after_seconds = decision.retry_after_seconds
        rule = decision.rule
        super().__init__(
            f"Rate limit exceeded for {rule.name if rule else 'request'}: "
            f"{decision.count}/{rule.limit if rule else '?'} in "
            f"{rule.window_seconds if rule else '?'}s. Retry after "
            f"{decision.retry_after_seconds}s."
        )


class RateLimitBackend:
    """Counter storage interface (a Redis implementation satisfies this).

    Losing this store degrades rate limiting only; it is never the source of
    truth for anything financial.
    """

    def incr(self, key: str, window_seconds: int) -> tuple[int, int]:  # pragma: no cover
        """Increment ``key``'s counter; return ``(count, seconds_until_reset)``."""
        raise NotImplementedError

    def reset(self, key: str) -> None:  # pragma: no cover - protocol
        raise NotImplementedError


class InMemoryRateLimiterBackend(RateLimitBackend):
    """Thread-safe fixed-window counter, for tests and single-process dev use.

    Mirrors Redis ``INCR`` + ``EXPIRE`` semantics: the first increment in a window
    starts the clock, and the counter disappears when the window ends.
    """

    def __init__(self, *, time_fn: Callable[[], float] = time.monotonic) -> None:
        self._counters: dict[str, tuple[int, float]] = {}
        self._time = time_fn
        self._guard = threading.Lock()

    def incr(self, key: str, window_seconds: int) -> tuple[int, int]:
        now = self._time()
        with self._guard:
            entry = self._counters.get(key)
            if entry is None or entry[1] <= now:
                expires = now + window_seconds
                self._counters[key] = (1, expires)
                return 1, window_seconds
            count, expires = entry
            count += 1
            self._counters[key] = (count, expires)
            return count, max(1, round(expires - now))

    def reset(self, key: str) -> None:
        with self._guard:
            self._counters.pop(key, None)

    def peek(self, key: str) -> int:
        """Current count without incrementing (tests/diagnostics only)."""
        with self._guard:
            entry = self._counters.get(key)
            if entry is None or entry[1] <= self._time():
                return 0
            return entry[0]


class RateLimiter:
    """Applies :class:`RateLimitConfig` to requests via a backend.

    :param backend: counter storage.
    :param config: the active rules. Required — there is no implicit default
        profile at the call site, so limits always come from configuration.
    """

    def __init__(self, *, backend: RateLimitBackend, config: RateLimitConfig) -> None:
        self._backend = backend
        self._config = config

    @property
    def config(self) -> RateLimitConfig:
        return self._config

    def bucket_key(self, rule: RateLimitRule, identity: RequestIdentity) -> str:
        """The counter key: the rule's name plus its dimensions' values.

        Only the dimensions the rule names appear, so two rules over the same
        request never share a counter.
        """
        parts = [rule.name or "rule"]
        for dimension in rule.dimensions:
            parts.append(f"{dimension.value}={identity.value_for(dimension)}")
        return "ratelimit:" + "|".join(parts)

    def check(self, category: EndpointCategory, identity: RequestIdentity) -> RateLimitDecision:
        """Count this request and decide whether it is allowed.

        A category with no configured rule is allowed — an unconfigured limit is
        an absent limit, not an accidental zero.
        """
        if not self._config.enabled:
            return RateLimitDecision(allowed=True, rule=None)
        rule = self._config.rule_for(category, identity.tenant_id)
        if rule is None:
            return RateLimitDecision(allowed=True, rule=None)

        key = self.bucket_key(rule, identity)
        try:
            count, reset_in = self._backend.incr(key, rule.window_seconds)
        except Exception:
            # Fail OPEN, deliberately, and say so loudly.
            #
            # The counter store (Redis in production) is an availability control, not
            # a correctness one — see RateLimitBackend's docstring: losing it degrades
            # rate limiting only, and it is never the source of truth for anything
            # financial. Failing closed would turn a cache outage into a total payment
            # outage for every merchant, which is a far larger incident than a window
            # of un-throttled requests.
            #
            # The trade-off is real and worth stating: while the store is down, limits
            # are not enforced, so an attacker who can take Redis down also removes
            # throttling. That is why this is logged at WARNING and counted as its own
            # metric rather than passing silently — an operator must be able to see
            # that limits are currently not being applied.
            logger.warning(
                "rate_limit_backend_unavailable",
                exc_info=True,
                extra={"rule": rule.name, "category": category.value},
            )
            return RateLimitDecision(allowed=True, rule=rule, key=key, backend_unavailable=True)
        allowed = count <= rule.limit
        return RateLimitDecision(
            allowed=allowed,
            rule=rule,
            key=key,
            count=count,
            remaining=max(0, rule.limit - count),
            retry_after_seconds=0 if allowed else reset_in,
        )

    def enforce(self, category: EndpointCategory, identity: RequestIdentity) -> RateLimitDecision:
        """Like :meth:`check`, but raises :exc:`RateLimitExceeded` when over.

        The enforcement path for middleware: it cannot be forgotten the way an
        unchecked boolean can.
        """
        decision = self.check(category, identity)
        if not decision.allowed:
            raise RateLimitExceeded(decision)
        return decision
