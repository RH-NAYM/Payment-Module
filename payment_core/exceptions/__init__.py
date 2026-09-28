"""The payment error hierarchy (master spec §38, Task 19).

One base class, one set of rules, every error in the platform under it.

Why a hierarchy rather than plain exceptions
--------------------------------------------
Two properties matter for a payment system and neither comes free:

1. **Every error carries a stable, machine-readable ``code`` and a message that is
   safe to show a client.** ``str(error)`` on a payment error must never contain a
   provider secret, a credential, a SQL fragment, or a stack trace, because it ends
   up in a response body and in log lines. Each subclass sets ``code`` once, so the
   HTTP mapping (``payment_core.contracts.http_errors``) resolves by *type* and
   clients branch on ``code`` while messages stay free to improve.
2. **Diagnostic context is separated from the client-facing message.** The
   ``context`` mapping carries structured detail for logs and the audit trail; it is
   deliberately *not* serialized into the response. That separation is what lets an
   error be genuinely useful internally and genuinely uninformative externally.

Every error also carries ``error_class``, so Task 12's retry engine classifies it
without a lookup table: a :class:`ProviderTimeoutError` is transient by
construction, and a :class:`ValidationError` is never retried.

Backwards compatibility
-----------------------
Tasks 04, 06, 08 and 14 defined placeholder exceptions. They are now *aliases* into
this hierarchy rather than separate types, so every ``except`` clause written
against them keeps working while the objects gain the structured behaviour above.
The placeholder modules re-export from here; there is exactly one class per concept.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any
from uuid import UUID

from payment_core.error_taxonomy import ErrorClass

if TYPE_CHECKING:  # pragma: no cover - annotations only (PEP 563 defers evaluation)
    from payment_core.domain.enums import PaymentStatus
    from payment_core.money import Money

__all__ = [
    "PaymentError",
    # request / input
    "ValidationError",
    "CurrencyError",
    "MissingIdempotencyKeyError",
    # authn / authz
    "AuthenticationError",
    "AuthorizationError",
    "TenancyError",
    # lookup
    "NotFoundError",
    "PaymentNotFoundError",
    "RefundNotFoundError",
    "OrderNotFoundError",
    # state
    "StateError",
    "InvalidStateTransitionError",
    "IdempotencyConflictError",
    # providers
    "ProviderError",
    "ProviderTimeoutError",
    "ProviderUnavailableError",
    "ProviderAuthenticationError",
    "ProviderCapabilityError",
    "ProviderRejectedError",
    # money movement
    "RefundError",
    "RefundCeilingExceededError",
    "RefundNotAllowedError",
    "ReconciliationError",
    "AmountMismatchError",
    # infrastructure
    "ConfigurationError",
    "RateLimitError",
    "WebhookError",
    "WebhookVerificationError",
    "WebhookReplayError",
]


class PaymentError(Exception):
    """Base class for every error this platform raises deliberately.

    :param message: **client-safe** text. Must never contain a secret, a credential,
        a provider response body, or an internal identifier a caller should not see.
    :param code: stable machine-readable code (``noun.reason``). Defaults to the
        class's ``default_code``.
    :param context: structured diagnostic detail for logs and the audit trail.
        **Not** serialized into a client response.
    :param cause: the underlying error, if any. Chained, never swallowed.
    """

    #: Stable code used when none is supplied. Subclasses override.
    default_code: str = "internal_error"

    #: How Task 12's retry engine classifies this error, by construction.
    error_class: ErrorClass = ErrorClass.UNKNOWN

    #: Whether this error's own message is safe to return verbatim. False means the
    #: HTTP layer substitutes a fixed message — used where a message could name an
    #: internal resource or a credential id.
    message_is_client_safe: bool = True

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        context: Mapping[str, Any] | None = None,
        cause: BaseException | None = None,
    ) -> None:
        self.code = code or self.default_code
        # Copied, so a caller mutating the mapping afterwards cannot alter what an
        # audit record reports.
        self.context: dict[str, Any] = dict(context or {})
        self.cause = cause
        super().__init__(message)
        if cause is not None:
            self.__cause__ = cause

    @property
    def message(self) -> str:
        return str(self)

    def safe_message(self, fallback: str = "An error occurred.") -> str:
        """The message that may cross the API boundary."""
        return self.message if self.message_is_client_safe else fallback

    def to_dict(self) -> dict[str, Any]:
        """Structured form for logging and audit — includes ``context``.

        Never use this to build a client response: that is what
        :meth:`safe_message` plus the HTTP mapping are for.
        """
        return {
            "error": type(self).__name__,
            "code": self.code,
            "message": self.message,
            "error_class": self.error_class.value,
            "context": dict(self.context),
        }

    def __repr__(self) -> str:
        return f"{type(self).__name__}(code={self.code!r}, message={self.message!r})"


# ---------------------------------------------------------------------------
# Request / input
# ---------------------------------------------------------------------------
class ValidationError(PaymentError):
    """The request is malformed or violates a domain rule.

    Never retried: repeating an invalid request cannot make it valid.
    """

    default_code = "request.validation_failed"
    error_class = ErrorClass.VALIDATION


class CurrencyError(ValidationError):
    """A currency is unknown, or two amounts' currencies disagree."""

    default_code = "money.currency_error"


class MissingIdempotencyKeyError(ValidationError):
    """A money-moving operation was requested without an idempotency key."""

    default_code = "idempotency.key_required"

    def __init__(self, operation: str | None = None) -> None:
        super().__init__(
            "An idempotency key is required for this operation: without one, a "
            "retried request could move money twice.",
            context={"operation": operation} if operation else None,
        )
        self.operation = operation


# ---------------------------------------------------------------------------
# Authentication / authorization / tenancy
# ---------------------------------------------------------------------------
class AuthenticationError(PaymentError):
    """The caller could not be authenticated.

    ``message_is_client_safe`` is False: the internal message distinguishes an
    unknown key from a bad signature, which is exactly what an attacker would use to
    enumerate. The HTTP layer substitutes one uniform message.
    """

    default_code = "auth.invalid_credentials"
    error_class = ErrorClass.AUTHENTICATION
    message_is_client_safe = False


class AuthorizationError(PaymentError):
    """The caller is authenticated but not permitted to do this."""

    default_code = "auth.permission_denied"
    error_class = ErrorClass.PERMANENT


class TenancyError(AuthorizationError):
    """An entity belonging to another tenant was reached.

    Deliberately presented to clients as "not found" (see the HTTP mapping): a
    permission error would confirm the other tenant's identifier exists.
    """

    default_code = "resource.not_found"
    message_is_client_safe = False


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------
class NotFoundError(PaymentError):
    """A required record does not exist."""

    default_code = "resource.not_found"
    error_class = ErrorClass.PERMANENT


class PaymentNotFoundError(NotFoundError):
    """A required payment row does not exist."""

    default_code = "payment.not_found"

    def __init__(self, payment_id: object) -> None:
        self.payment_id = payment_id
        super().__init__(
            "The requested payment does not exist.",
            context={"payment_id": str(payment_id)},
        )


class RefundNotFoundError(NotFoundError):
    """A required refund row does not exist."""

    default_code = "refund.not_found"

    def __init__(self, refund_id: object) -> None:
        self.refund_id = refund_id
        super().__init__(
            "The requested refund does not exist.",
            context={"refund_id": str(refund_id)},
        )


class OrderNotFoundError(NotFoundError):
    """The order does not exist, or does not belong to the acting tenant.

    One error for both, so a caller cannot tell them apart and use the endpoint as
    an order-enumeration oracle.
    """

    default_code = "order.not_found"

    def __init__(self, order_id: object) -> None:
        self.order_id = order_id
        super().__init__(
            "The requested order does not exist.",
            context={"order_id": str(order_id)},
        )


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------
class StateError(PaymentError):
    """An operation conflicts with the entity's current state."""

    default_code = "state.conflict"
    error_class = ErrorClass.PERMANENT


class InvalidStateTransitionError(StateError):
    """An explicit state transition is not permitted.

    Carries the source and attempted target so the audit trail can report exactly
    what was rejected — never the lossy "just message text" pattern for a financial
    rule that must be introspectable.
    """

    default_code = "payment.invalid_state_transition"

    def __init__(
        self,
        current: PaymentStatus,
        target: PaymentStatus,
        reason: str | None = None,
    ) -> None:
        self.current = current
        self.target = target
        self.reason = reason
        base = f"Illegal payment state transition: {current} -> {target}"
        if reason:
            base = f"{base}: {reason}"
        super().__init__(
            base,
            context={
                "current": getattr(current, "value", str(current)),
                "target": getattr(target, "value", str(target)),
                "reason": reason,
            },
        )


class IdempotencyConflictError(StateError):
    """A concurrent request already claimed this idempotency key.

    Raised when the ``(tenant_id, idem_key, operation)`` unique constraint is
    violated. The caller re-reads the existing record to decide whether it is
    in-flight or already completed.
    """

    default_code = "idempotency.conflict"

    def __init__(self, tenant_id: UUID, key: str, operation: str) -> None:
        self.tenant_id = tenant_id
        self.key = key
        self.operation = operation
        super().__init__(
            "A request with this idempotency key is already being processed.",
            context={
                "tenant_id": str(tenant_id),
                # The key is a client-chosen opaque string, not a secret, and it is
                # what makes this conflict diagnosable.
                "idempotency_key": key,
                "operation": operation,
            },
        )


# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------
class ProviderError(PaymentError):
    """A provider call failed.

    ``message_is_client_safe`` is False: a provider's own error text can contain
    account identifiers or credential hints, so it stays internal.
    """

    default_code = "provider.error"
    error_class = ErrorClass.TRANSIENT
    message_is_client_safe = False

    def __init__(
        self,
        message: str,
        *,
        provider: str | None = None,
        provider_code: str | None = None,
        http_status: int | None = None,
        code: str | None = None,
        context: Mapping[str, Any] | None = None,
        cause: BaseException | None = None,
    ) -> None:
        self.provider = provider
        self.provider_code = provider_code
        self.http_status = http_status
        merged = {
            "provider": provider,
            "provider_code": provider_code,
            "http_status": http_status,
            **dict(context or {}),
        }
        super().__init__(message, code=code, context=merged, cause=cause)


class ProviderTimeoutError(ProviderError):
    """The provider did not respond in time.

    The most dangerous provider failure, because the operation's outcome is
    *unknown*: it may have succeeded. Never resolve one by assuming failure — that is
    what reconciliation (Task 13) is for.
    """

    default_code = "provider.timeout"
    error_class = ErrorClass.TRANSIENT


class ProviderUnavailableError(ProviderError):
    """The provider is unreachable or refusing traffic."""

    default_code = "provider.unavailable"
    error_class = ErrorClass.PROVIDER_UNAVAILABLE


class ProviderAuthenticationError(ProviderError):
    """Our credentials were rejected by the provider.

    Not retryable: repeating the call with the same rejected credentials cannot
    succeed, and hammering an auth endpoint invites a lockout.
    """

    default_code = "provider.authentication_failed"
    error_class = ErrorClass.AUTHENTICATION


class ProviderCapabilityError(ProviderError):
    """An operation was attempted that the provider does not support.

    Client-safe: naming the unsupported operation reveals nothing sensitive and is
    genuinely useful to the caller.
    """

    default_code = "provider.capability_unsupported"
    error_class = ErrorClass.PERMANENT
    message_is_client_safe = True

    def __init__(self, provider_name: str, capability: str) -> None:
        self.provider_name = provider_name
        self.capability = capability
        super().__init__(
            f"Provider {provider_name!r} does not support capability "
            f"{capability!r}. Call supports() before invoking an operation; "
            "never fake an unsupported success.",
            provider=provider_name,
            context={"capability": capability},
        )


class ProviderRejectedError(ProviderError):
    """The provider declined the operation on its own terms (e.g. insufficient
    funds, limit exceeded).

    Permanent by construction: a decline is an answer, not a failure to get one, so
    retrying it is pointless and looks like abuse.
    """

    default_code = "provider.rejected"
    error_class = ErrorClass.PERMANENT


# ---------------------------------------------------------------------------
# Money movement
# ---------------------------------------------------------------------------
class RefundError(PaymentError):
    """Base class for every refund refusal."""

    default_code = "refund.error"
    error_class = ErrorClass.PERMANENT


class RefundCeilingExceededError(RefundError):
    """The requested refund would push total refunds past the captured amount.

    Client-safe and deliberately specific: the caller needs the three numbers to
    correct its request.
    """

    default_code = "refund.ceiling_exceeded"
    error_class = ErrorClass.VALIDATION

    def __init__(
        self,
        *,
        payment_id: UUID,
        requested: Money,
        already_refunded: Money,
        captured: Money,
    ) -> None:
        self.payment_id = payment_id
        self.requested = requested
        self.already_refunded = already_refunded
        self.captured = captured
        self.headroom = captured - already_refunded
        super().__init__(
            f"Refund of {requested} would exceed the captured amount for payment "
            f"{payment_id}: {already_refunded} already refunded of {captured} "
            f"captured, leaving {self.headroom} available.",
            context={
                "payment_id": str(payment_id),
                "requested": str(requested),
                "already_refunded": str(already_refunded),
                "captured": str(captured),
                "headroom": str(self.headroom),
            },
        )


class RefundNotAllowedError(RefundError):
    """The payment is not in a state from which a refund may be requested."""

    default_code = "refund.not_allowed"

    def __init__(self, payment_id: UUID, status: PaymentStatus) -> None:
        self.payment_id = payment_id
        self.status = status
        super().__init__(
            f"Payment {payment_id} is {getattr(status, 'value', status)}; a refund "
            "may only be requested for a payment whose funds were actually "
            "captured.",
            context={
                "payment_id": str(payment_id),
                "status": getattr(status, "value", str(status)),
            },
        )


class ReconciliationError(PaymentError):
    """Reconciliation could not complete or reach a verdict."""

    default_code = "reconciliation.error"
    error_class = ErrorClass.TRANSIENT


class AmountMismatchError(ReconciliationError):
    """Local and provider disagree about an amount.

    Never auto-resolved — a disagreement about money is not something software
    should pick a winner for. Always flagged for human review.
    """

    default_code = "reconciliation.amount_mismatch"
    error_class = ErrorClass.PERMANENT

    def __init__(
        self,
        *,
        payment_id: UUID,
        local_amount: Money,
        provider_amount: Money,
    ) -> None:
        self.payment_id = payment_id
        self.local_amount = local_amount
        self.provider_amount = provider_amount
        super().__init__(
            f"Amount mismatch for payment {payment_id}: local {local_amount} vs "
            f"provider {provider_amount}. Never auto-resolved — a money "
            "disagreement requires human review.",
            context={
                "payment_id": str(payment_id),
                "local_amount": str(local_amount),
                "provider_amount": str(provider_amount),
            },
        )


# ---------------------------------------------------------------------------
# Infrastructure
# ---------------------------------------------------------------------------
class ConfigurationError(PaymentError):
    """Required configuration is missing or invalid.

    ``message_is_client_safe`` is False: a configuration message names internal
    settings, which a client has no business learning.
    """

    default_code = "configuration.invalid"
    error_class = ErrorClass.PERMANENT
    message_is_client_safe = False


class RateLimitError(PaymentError):
    """The caller exceeded its rate limit."""

    default_code = "rate_limit.exceeded"
    error_class = ErrorClass.RATE_LIMITED

    def __init__(self, message: str, *, retry_after_seconds: int = 0, **kwargs: Any) -> None:
        self.retry_after_seconds = retry_after_seconds
        super().__init__(message, **kwargs)


class WebhookError(PaymentError):
    """A webhook could not be accepted."""

    default_code = "webhook.rejected"
    error_class = ErrorClass.PERMANENT
    #: A verification failure's detail tells a forger which check they failed.
    message_is_client_safe = False


class WebhookVerificationError(WebhookError):
    """The webhook's signature or timestamp did not verify."""

    default_code = "webhook.verification_failed"


class WebhookReplayError(WebhookError):
    """The webhook is a replay (duplicate event id, or outside the window)."""

    default_code = "webhook.replay_detected"
