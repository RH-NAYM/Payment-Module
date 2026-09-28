"""The error taxonomy (master spec §15, §38).

A deliberately **leaf module**: it imports nothing from ``payment_core``, so both
the exception hierarchy (:mod:`payment_core.exceptions`) and the retry engine
(:mod:`payment_core.services.retry_engine`) can depend on it without a cycle.

The taxonomy is shared on purpose. An exception declares its class once, and the
retry engine reads that declaration rather than maintaining a parallel table of
which exception types are retryable — two tables would eventually disagree, and the
disagreement would show up as either a lost payment or a double charge.
"""

from __future__ import annotations

from enum import Enum

__all__ = ["DEFAULT_RETRYABLE", "ErrorClass"]


class ErrorClass(str, Enum):
    """How a failure should be treated on retry."""

    #: A temporary fault; the same call may well succeed shortly.
    TRANSIENT = "TRANSIENT"
    #: A definite answer. Repeating it changes nothing.
    PERMANENT = "PERMANENT"
    #: Our credentials were rejected. Retrying invites a lockout.
    AUTHENTICATION = "AUTHENTICATION"
    #: We are being throttled. Retry, but later and with backoff.
    RATE_LIMITED = "RATE_LIMITED"
    #: The provider is down or unreachable.
    PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"
    #: The request itself was wrong. Repeating it cannot fix it.
    VALIDATION = "VALIDATION"
    #: Unclassified — and therefore **not** retried. An unknown failure against a
    #: payment provider is treated as "do not repeat" until someone classifies it.
    UNKNOWN = "UNKNOWN"


#: The only classes retried unless a policy explicitly widens the set.
#: ``UNKNOWN`` is absent by design (see above).
DEFAULT_RETRYABLE: frozenset[ErrorClass] = frozenset(
    {
        ErrorClass.TRANSIENT,
        ErrorClass.RATE_LIMITED,
        ErrorClass.PROVIDER_UNAVAILABLE,
    }
)
