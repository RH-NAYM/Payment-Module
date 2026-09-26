"""Retry engine — error classification and retry policy (master spec §15, Task 12).

Everything that may fail against an external provider funnels through this
module so *one* place decides whether a failure is safe to retry, how long to
wait, and when to give up and dead-letter.

Design rules (GLOBAL_RULES):

* **Classification first, retry second.** A failure is never retried because
  "it failed"; it is retried because it was classified as
  :attr:`ErrorClass.TRANSIENT`, :attr:`ErrorClass.RATE_LIMITED` or
  :attr:`ErrorClass.PROVIDER_UNAVAILABLE`. ``PERMANENT``, ``VALIDATION`` and
  ``AUTHENTICATION`` are never retried by default — retrying them burns budget
  and, for a money-moving call, risks a double charge.
* **No provider-name conditionals.** Classification is driven by a registry of
  ``(exception type) -> ErrorClass`` rules plus duck-typed hints on the
  exception (``error_class`` / ``retryable`` / ``http_status`` / ``code``).
  A provider adapter (Task 18) teaches the engine about its own errors by
  registering a rule or exposing those attributes — never by the engine growing
  an ``if provider == "bkash"`` branch.
* **Never retry an unprotected money-moving call.** A financial operation from
  :class:`~payment_core.services.idempotent_operations.IdempotentOperation` may
  only be retried when the caller supplies the idempotency key that makes the
  retry safe; otherwise :exc:`UnsafeRetryError` is raised instead of silently
  risking a duplicate charge.
* **Configurable, not hardcoded.** Attempts, backoff base/cap, multiplier,
  jitter and the retryable set all live on :class:`RetryPolicy`, which Tasks
  16/17 populate from configuration (§39).
* **Framework-free.** stdlib only; no HTTP client, no Celery/ARQ, no ORM. The
  engine *decides*; the caller (or a worker) performs the waiting.
* **Never swallow an exception.** Exhausting the retry budget re-raises the
  final error wrapped in :exc:`RetryBudgetExhausted`, which carries the
  dead-letter verdict.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Callable, Mapping, Sequence

from payment_core.services.idempotent_operations import IdempotentOperation

__all__ = [
    "ErrorClass",
    "RetryPolicy",
    "RetryDecision",
    "RetryEngine",
    "RetryBudgetExhausted",
    "UnsafeRetryError",
    "DEFAULT_RETRYABLE",
    "DEFAULT_POLICY",
    "classify_error",
    "register_error_rule",
    "retryable_classes",
]


class ErrorClass(str, Enum):
    """The §15 error taxonomy every failure is mapped onto."""

    TRANSIENT = "TRANSIENT"
    PERMANENT = "PERMANENT"
    AUTHENTICATION = "AUTHENTICATION"
    RATE_LIMITED = "RATE_LIMITED"
    PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
    VALIDATION = "VALIDATION"
    UNKNOWN = "UNKNOWN"


#: The only classes retried unless a policy explicitly widens the set. Note that
#: ``UNKNOWN`` is deliberately absent: an unclassified failure against a payment
#: provider is treated as "do not repeat" until someone classifies it.
DEFAULT_RETRYABLE: frozenset[ErrorClass] = frozenset(
    {
        ErrorClass.TRANSIENT,
        ErrorClass.RATE_LIMITED,
        ErrorClass.PROVIDER_UNAVAILABLE,
    }
)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------
# Registry of exception-type rules. Provider adapters (Task 18) and the gateways
# register their own error types here instead of the engine special-casing them.
_TYPE_RULES: list[tuple[type[BaseException], ErrorClass]] = [
    (TimeoutError, ErrorClass.TRANSIENT),
    (ConnectionError, ErrorClass.PROVIDER_UNAVAILABLE),
    (ValueError, ErrorClass.VALIDATION),
    (TypeError, ErrorClass.VALIDATION),
    (PermissionError, ErrorClass.AUTHENTICATION),
]

#: ``http_status`` hint → class, for adapters that only surface a status code.
_STATUS_RULES: Mapping[int, ErrorClass] = {
    400: ErrorClass.VALIDATION,
    401: ErrorClass.AUTHENTICATION,
    403: ErrorClass.AUTHENTICATION,
    404: ErrorClass.PERMANENT,
    409: ErrorClass.PERMANENT,
    422: ErrorClass.VALIDATION,
    429: ErrorClass.RATE_LIMITED,
    500: ErrorClass.TRANSIENT,
    502: ErrorClass.PROVIDER_UNAVAILABLE,
    503: ErrorClass.PROVIDER_UNAVAILABLE,
    504: ErrorClass.TRANSIENT,
}

#: ``code`` hint → class, for adapters that surface a symbolic error code.
_CODE_RULES: Mapping[str, ErrorClass] = {
    "TIMEOUT": ErrorClass.TRANSIENT,
    "RATE_LIMITED": ErrorClass.RATE_LIMITED,
    "THROTTLED": ErrorClass.RATE_LIMITED,
    "UNAVAILABLE": ErrorClass.PROVIDER_UNAVAILABLE,
    "PROVIDER_ERROR": ErrorClass.TRANSIENT,
    "INTERNAL": ErrorClass.TRANSIENT,
    "AUTH": ErrorClass.AUTHENTICATION,
    "UNAUTHORIZED": ErrorClass.AUTHENTICATION,
    "VALIDATION": ErrorClass.VALIDATION,
    "NOT_FOUND": ErrorClass.PERMANENT,
    "BAD_STATE": ErrorClass.PERMANENT,
}


def register_error_rule(exc_type: type[BaseException], error_class: ErrorClass) -> None:
    """Teach the classifier that ``exc_type`` means ``error_class``.

    The extension point a provider adapter uses so business code never needs a
    provider-name conditional. Most recently registered rules win, so a specific
    adapter error can override a broad builtin rule.
    """
    if not isinstance(exc_type, type) or not issubclass(exc_type, BaseException):
        raise TypeError("exc_type must be an exception class")
    if not isinstance(error_class, ErrorClass):
        raise TypeError("error_class must be an ErrorClass")
    _TYPE_RULES.append((exc_type, error_class))


def classify_error(error: BaseException) -> ErrorClass:
    """Map ``error`` onto the §15 taxonomy.

    Resolution order, most explicit first:

    1. an ``error_class`` attribute the raiser set deliberately;
    2. a registered exception-type rule (most specific / most recent wins);
    3. a ``code`` hint;
    4. an ``http_status`` hint;
    5. a boolean ``retryable`` hint;
    6. :attr:`ErrorClass.UNKNOWN` — explicitly *not* retryable.
    """
    explicit = getattr(error, "error_class", None)
    if isinstance(explicit, ErrorClass):
        return explicit
    if isinstance(explicit, str):
        try:
            return ErrorClass(explicit)
        except ValueError:
            pass

    # Among matching rules prefer the closest subclass; break ties by the most
    # recently registered rule, so an adapter can override a broad builtin rule.
    best_rank: tuple[int, int] | None = None
    best_class: ErrorClass | None = None
    for index, (exc_type, error_class) in enumerate(_TYPE_RULES):
        if not isinstance(error, exc_type):
            continue
        specificity = len(exc_type.__mro__)
        rank = (specificity, index)
        if best_rank is None or rank > best_rank:
            best_rank, best_class = rank, error_class
    if best_class is not None:
        return best_class

    code = getattr(error, "code", None)
    if isinstance(code, str):
        mapped = _CODE_RULES.get(code.upper())
        if mapped is not None:
            return mapped

    status = getattr(error, "http_status", None)
    if isinstance(status, int):
        mapped = _STATUS_RULES.get(status)
        if mapped is not None:
            return mapped
        if 500 <= status < 600:
            return ErrorClass.PROVIDER_UNAVAILABLE
        if 400 <= status < 500:
            return ErrorClass.PERMANENT

    retryable = getattr(error, "retryable", None)
    if retryable is True:
        return ErrorClass.TRANSIENT
    if retryable is False:
        return ErrorClass.PERMANENT

    return ErrorClass.UNKNOWN


# ---------------------------------------------------------------------------
# Policy & decision
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RetryPolicy:
    """Exponential-backoff-with-jitter policy. Configuration, never hardcoded.

    :param max_attempts: total attempts including the first (``3`` = 1 try +
        2 retries). Must be >= 1.
    :param base_delay_seconds: delay before the first retry.
    :param max_delay_seconds: cap the exponential growth at this delay.
    :param multiplier: exponential growth factor per attempt.
    :param jitter_ratio: fraction of the computed delay used as random jitter
        (``0.2`` = +/-20%), to avoid a synchronized retry stampede. ``0``
        disables jitter, which makes tests deterministic.
    :param retryable: the classes this policy is willing to retry.
    :param dead_letter_on_exhaustion: whether an exhausted budget is handed to
        the dead-letter path (the default) or simply reported as failed.
    """

    max_attempts: int = 3
    base_delay_seconds: float = 1.0
    max_delay_seconds: float = 60.0
    multiplier: float = 2.0
    jitter_ratio: float = 0.2
    retryable: frozenset[ErrorClass] = DEFAULT_RETRYABLE
    dead_letter_on_exhaustion: bool = True

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if self.base_delay_seconds < 0:
            raise ValueError("base_delay_seconds must be >= 0")
        if self.max_delay_seconds < self.base_delay_seconds:
            raise ValueError("max_delay_seconds must be >= base_delay_seconds")
        if self.multiplier < 1:
            raise ValueError("multiplier must be >= 1")
        if not 0 <= self.jitter_ratio <= 1:
            raise ValueError("jitter_ratio must be within [0, 1]")
        if not isinstance(self.retryable, frozenset):
            object.__setattr__(self, "retryable", frozenset(self.retryable))

    def allows(self, error_class: ErrorClass) -> bool:
        """True iff this policy is willing to retry ``error_class``."""
        return error_class in self.retryable

    def with_retryable(self, *classes: ErrorClass) -> "RetryPolicy":
        """Return a copy whose retryable set is exactly ``classes``."""
        return replace(self, retryable=frozenset(classes))


#: A conservative default used when a caller does not supply configuration.
DEFAULT_POLICY = RetryPolicy()


@dataclass(frozen=True)
class RetryDecision:
    """The engine's verdict on one failed attempt."""

    should_retry: bool
    error_class: ErrorClass
    attempt: int
    delay_seconds: float = 0.0
    dead_letter: bool = False
    reason: str = ""

    @property
    def exhausted(self) -> bool:
        """True iff the failure was retryable but the attempt budget ran out."""
        return not self.should_retry and self.dead_letter


class UnsafeRetryError(Exception):
    """A money-moving operation was about to be retried without idempotency.

    Raised instead of performing the retry: repeating an unprotected
    ``CAPTURE``/``REFUND``/``CREATE_PAYMENT`` call can move money twice.
    """

    def __init__(self, operation: IdempotentOperation) -> None:
        self.operation = operation
        super().__init__(
            f"Refusing to retry operation {operation.value!r} without an "
            "idempotency key: an unprotected retry of a financial operation can "
            "duplicate a money movement."
        )


class RetryBudgetExhausted(Exception):
    """All attempts were used and the operation is handed to the dead letter."""

    def __init__(self, attempts: int, last_error: BaseException, error_class: ErrorClass) -> None:
        self.attempts = attempts
        self.last_error = last_error
        self.error_class = error_class
        super().__init__(
            f"Retry budget exhausted after {attempts} attempt(s); last failure "
            f"classified {error_class.value}: {last_error!r}"
        )


@dataclass
class RetryEngine:
    """Decides (and optionally drives) retries for a failing operation.

    :param policy: the governing :class:`RetryPolicy`.
    :param rng: random source for jitter; injectable so tests are deterministic.
    :param classifier: override the default :func:`classify_error`.
    :param sleep: how a driven retry waits. Defaults to :func:`time.sleep`; a
        worker may pass an async-aware or no-op sleeper.
    :param dead_letter_sink: optional ``(operation, error, attempts) -> None``
        callback invoked when the budget is exhausted.
    """

    policy: RetryPolicy = DEFAULT_POLICY
    rng: random.Random = field(default_factory=random.Random)
    classifier: Callable[[BaseException], ErrorClass] = classify_error
    sleep: Callable[[float], None] | None = None
    dead_letter_sink: Callable[..., None] | None = None

    # -- pure decision API ---------------------------------------------------
    def backoff_delay(self, attempt: int) -> float:
        """Delay before retry number ``attempt`` (1-based), jittered and capped."""
        if attempt < 1:
            raise ValueError("attempt must be >= 1")
        raw = self.policy.base_delay_seconds * (self.policy.multiplier ** (attempt - 1))
        capped = min(raw, self.policy.max_delay_seconds)
        if self.policy.jitter_ratio == 0:
            return capped
        spread = capped * self.policy.jitter_ratio
        jittered = capped + self.rng.uniform(-spread, spread)
        return max(0.0, jittered)

    def decide(
        self,
        error: BaseException,
        *,
        attempt: int,
        operation: IdempotentOperation | None = None,
        idempotency_key: str | None = None,
    ) -> RetryDecision:
        """Classify ``error`` and decide whether attempt ``attempt`` may repeat.

        :param attempt: the 1-based number of the attempt that just failed.
        :param operation: the financial operation being performed, when it is one
            of the six idempotent operations.
        :param idempotency_key: the key that makes repeating ``operation`` safe.

        :raises UnsafeRetryError: when the failure *is* retryable but
            ``operation`` is a money-moving operation with no idempotency key.
        """
        if attempt < 1:
            raise ValueError("attempt must be >= 1")
        error_class = self.classifier(error)

        if not self.policy.allows(error_class):
            return RetryDecision(
                should_retry=False,
                error_class=error_class,
                attempt=attempt,
                dead_letter=False,
                reason=(
                    f"{error_class.value} is not retryable under this policy; "
                    "repeating it cannot succeed and may be unsafe"
                ),
            )

        if attempt >= self.policy.max_attempts:
            return RetryDecision(
                should_retry=False,
                error_class=error_class,
                attempt=attempt,
                dead_letter=self.policy.dead_letter_on_exhaustion,
                reason=(
                    f"attempt budget exhausted ({attempt}/{self.policy.max_attempts})"
                ),
            )

        # Retryable and budget remains — but only if repeating is safe.
        self.assert_safe_to_retry(operation, idempotency_key)

        return RetryDecision(
            should_retry=True,
            error_class=error_class,
            attempt=attempt,
            delay_seconds=self.backoff_delay(attempt),
            reason=f"{error_class.value} is retryable; backing off",
        )

    @staticmethod
    def assert_safe_to_retry(
        operation: IdempotentOperation | None,
        idempotency_key: str | None,
    ) -> None:
        """Guard: a money-moving operation is never repeated unprotected.

        ``WEBHOOK_PROCESSING`` is exempt because the webhook pipeline dedupes on
        the provider event id, which *is* its idempotency key.
        """
        if operation is None:
            return
        if operation is IdempotentOperation.WEBHOOK_PROCESSING:
            return
        if not idempotency_key:
            raise UnsafeRetryError(operation)

    # -- optional driver -----------------------------------------------------
    def run(
        self,
        func: Callable[[], object],
        *,
        operation: IdempotentOperation | None = None,
        idempotency_key: str | None = None,
    ) -> object:
        """Call ``func`` under this policy, retrying only safe failures.

        Returns ``func``'s result on success. On exhaustion raises
        :exc:`RetryBudgetExhausted` (chained to the last error, never swallowed);
        on a non-retryable class re-raises the original error untouched.
        """
        sleeper = self.sleep if self.sleep is not None else _default_sleep
        attempt = 0
        while True:
            attempt += 1
            try:
                return func()
            except BaseException as error:  # noqa: BLE001 - re-raised below
                decision = self.decide(
                    error,
                    attempt=attempt,
                    operation=operation,
                    idempotency_key=idempotency_key,
                )
                if decision.should_retry:
                    sleeper(decision.delay_seconds)
                    continue
                if decision.dead_letter:
                    if self.dead_letter_sink is not None:
                        self.dead_letter_sink(
                            operation=operation, error=error, attempts=attempt
                        )
                    raise RetryBudgetExhausted(
                        attempt, error, decision.error_class
                    ) from error
                raise


def _default_sleep(seconds: float) -> None:
    import time

    time.sleep(seconds)


def retryable_classes(policy: RetryPolicy | None = None) -> Sequence[ErrorClass]:
    """Convenience read-only view of a policy's retryable set (stable order)."""
    chosen = (policy or DEFAULT_POLICY).retryable
    return tuple(c for c in ErrorClass if c in chosen)
