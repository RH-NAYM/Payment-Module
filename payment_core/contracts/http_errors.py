"""Exception → HTTP status/code mapping (§38, Tasks 16/17).

Framework-free on purpose: the decision "which failure becomes which status and
which stable code" is a property of the *contract*, not of FastAPI or Django. Both
gateways import this table, so the two APIs cannot drift into answering the same
failure differently — which would be a real problem, since clients are documented
against one contract (``docs/07_API.md``).

The rules the table encodes:

* **Nothing internal crosses the boundary.** A mapping may override the
  exception's own message, and an unmapped exception becomes a flat
  ``500 internal_error`` saying nothing; detail belongs in the log, against the
  correlation id the client can quote.
* **A cross-tenant read answers 404, not 403.** A 403 confirms the other tenant's
  identifier exists, which is what the prober wanted. The audit trail records the
  real reason.
* **Every authentication failure returns one uniform 401.** Distinguishing
  "unknown key" from "bad signature" helps an attacker enumerate.
* **Codes are stable**; clients branch on ``code``, so messages stay free to
  improve.
"""
from __future__ import annotations

from dataclasses import dataclass

from payment_core.contracts.checkout import (
    OrderNotFoundError,
    OrderNotPayableError,
    ProviderNotEnabledError,
)
from payment_core.exceptions import (
    IdempotencyConflictError,
    InvalidStateTransitionError,
)
from payment_core.money.currency import CurrencyMismatchError
from payment_core.ports.payment_provider import NotSupportedError
from payment_core.security.auth import AuthenticationError
from payment_core.security.rate_limit import RateLimitExceeded
from payment_core.security.rbac import PermissionDeniedError
from payment_core.security.tenancy import (
    CrossTenantAccessError,
    TenantContextRequiredError,
)
from payment_core.services.refund_service import (
    MissingIdempotencyKeyError,
    RefundCeilingExceeded,
    RefundNotAllowedError,
    RefundNotFoundError,
)
from payment_core.services.replay_protection import ReplayProtectionError
from payment_core.services.repository_workflows import PaymentNotFoundError
from payment_core.services.retry_engine import RetryBudgetExhausted, UnsafeRetryError

__all__ = ["ErrorMapping", "ERROR_MAP", "map_exception", "GENERIC_500"]


@dataclass(frozen=True)
class ErrorMapping:
    """How one exception type is presented over HTTP."""

    status: int
    code: str
    #: When set, replaces the exception's own message, so a message that might
    #: carry internals never reaches the client.
    message: str | None = None


ERROR_MAP: dict[type[BaseException], ErrorMapping] = {
    # --- authorization / tenancy -------------------------------------
    PermissionDeniedError: ErrorMapping(
        403,
        "auth.permission_denied",
        "You do not have permission to perform this action.",
    ),
    CrossTenantAccessError: ErrorMapping(
        404, "resource.not_found", "The requested resource does not exist."
    ),
    TenantContextRequiredError: ErrorMapping(
        401, "auth.required", "Authentication is required."
    ),
    AuthenticationError: ErrorMapping(
        401, "auth.invalid_credentials", "Authentication failed."
    ),
    RateLimitExceeded: ErrorMapping(
        429, "rate_limit.exceeded", "Too many requests. Please retry later."
    ),
    # --- request / state validity ------------------------------------
    InvalidStateTransitionError: ErrorMapping(409, "payment.invalid_state_transition"),
    IdempotencyConflictError: ErrorMapping(
        409,
        "idempotency.conflict",
        "A request with this idempotency key is already being processed.",
    ),
    PaymentNotFoundError: ErrorMapping(
        404, "payment.not_found", "The requested payment does not exist."
    ),
    RefundNotFoundError: ErrorMapping(
        404, "refund.not_found", "The requested refund does not exist."
    ),
    CurrencyMismatchError: ErrorMapping(422, "money.currency_mismatch"),
    # --- refunds ------------------------------------------------------
    RefundCeilingExceeded: ErrorMapping(422, "refund.ceiling_exceeded"),
    RefundNotAllowedError: ErrorMapping(409, "refund.not_allowed"),
    MissingIdempotencyKeyError: ErrorMapping(400, "idempotency.key_required"),
    # --- checkout (§65) -----------------------------------------------
    OrderNotFoundError: ErrorMapping(
        404, "order.not_found", "The requested order does not exist."
    ),
    OrderNotPayableError: ErrorMapping(
        409, "order.not_payable", "This order cannot be paid for in its current state."
    ),
    ProviderNotEnabledError: ErrorMapping(
        422, "provider.not_enabled", "The requested payment provider is not available."
    ),
    # --- webhooks -----------------------------------------------------
    ReplayProtectionError: ErrorMapping(
        400, "webhook.rejected", "The webhook could not be verified."
    ),
    # --- providers / retries ------------------------------------------
    NotSupportedError: ErrorMapping(
        422,
        "provider.capability_unsupported",
        "The selected provider does not support this operation.",
    ),
    UnsafeRetryError: ErrorMapping(
        409,
        "operation.retry_unsafe",
        "This operation cannot be retried without an idempotency key.",
    ),
    RetryBudgetExhausted: ErrorMapping(
        502,
        "provider.unavailable",
        "The payment provider did not respond. The operation was not completed.",
    ),
}

#: The catch-all. Says nothing about the failure.
GENERIC_500 = ErrorMapping(
    500,
    "internal_error",
    "An unexpected error occurred. Quote the correlation id when contacting support.",
)


def map_exception(error: BaseException) -> tuple[ErrorMapping, str]:
    """Resolve ``error`` to its mapping and the message to return.

    Walks the MRO so a subclass inherits its base's mapping — which is how every
    :class:`AuthenticationError` subclass gets the uniform 401 without being
    listed.
    """
    for candidate in type(error).__mro__:
        mapping = ERROR_MAP.get(candidate)  # type: ignore[arg-type]
        if mapping is not None:
            return mapping, mapping.message or str(error)
    return GENERIC_500, GENERIC_500.message or "Internal error"
