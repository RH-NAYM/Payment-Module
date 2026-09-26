"""Mapping ``payment_core`` exceptions to safe HTTP responses (§38, Task 16).

One table, one handler, one response shape. The rules this enforces:

* **Nothing internal crosses the boundary.** No stack traces, no SQL, no provider
  response bodies, no credentials. An unmapped exception becomes a flat
  ``500 internal_error`` whose message says nothing about what broke; the detail
  goes to the log, tied to the correlation id the client can quote.
* **A cross-tenant read answers 404, not 403.** 403 would confirm that the other
  tenant's identifier exists, which is the information the attacker wanted. The
  audit log records the real reason (Task 15's ``CrossTenantAccessError``).
* **Error codes are stable and machine-readable.** Clients branch on ``code``, not
  on message text, so messages can be improved without breaking integrations.
* The full error *hierarchy* is Task 19's; this is the HTTP mapping for what
  exists now, plus a safe catch-all.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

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

from fastapi_gateway.app.repositories.orders import (
    OrderNotFoundError,
    OrderNotPayableError,
)

__all__ = [
    "ErrorMapping",
    "ERROR_MAP",
    "map_exception",
    "GENERIC_500",
    "ProviderNotEnabledError",
]

logger = logging.getLogger(__name__)


class ProviderNotEnabledError(Exception):
    """A payment was requested through a provider this deployment does not run."""

    def __init__(self, provider: str) -> None:
        self.provider = provider
        super().__init__(f"Provider {provider!r} is not enabled on this deployment.")


@dataclass(frozen=True)
class ErrorMapping:
    """How one exception type is presented over HTTP."""

    status: int
    code: str
    #: When set, this replaces the exception's own message in the response, so a
    #: message that might carry internals never reaches the client.
    message: str | None = None


#: Deliberately explicit. A new exception type is a 500 until someone decides
#: what it should say — which is the safe default, not an oversight.
ERROR_MAP: dict[type[BaseException], ErrorMapping] = {
    # --- authorization / tenancy -------------------------------------
    PermissionDeniedError: ErrorMapping(
        403,
        "auth.permission_denied",
        "You do not have permission to perform this action.",
    ),
    CrossTenantAccessError: ErrorMapping(
        # 404, NOT 403: a 403 would confirm the resource exists.
        404,
        "resource.not_found",
        "The requested resource does not exist.",
    ),
    TenantContextRequiredError: ErrorMapping(
        401, "auth.required", "Authentication is required."
    ),
    AuthenticationError: ErrorMapping(
        401,
        "auth.invalid_credentials",
        # Uniform message for every authentication failure: distinguishing
        # "unknown key" from "bad signature" would help an attacker enumerate.
        "Authentication failed.",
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
    # --- orders (checkout, §65) ---------------------------------------
    # Both answer 404 with the same body. An order belonging to another tenant
    # must be indistinguishable from one that does not exist, or the endpoint
    # becomes an order-enumeration oracle.
    OrderNotFoundError: ErrorMapping(
        404, "order.not_found", "The requested order does not exist."
    ),
    OrderNotPayableError: ErrorMapping(
        409,
        "order.not_payable",
        "This order cannot be paid for in its current state.",
    ),
    ProviderNotEnabledError: ErrorMapping(
        422,
        "provider.not_enabled",
        "The requested payment provider is not available.",
    ),
    # --- webhooks -----------------------------------------------------
    ReplayProtectionError: ErrorMapping(
        400,
        "webhook.rejected",
        "The webhook could not be verified.",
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

#: The catch-all. Says nothing about the failure — the specifics go to the log.
GENERIC_500 = ErrorMapping(
    500,
    "internal_error",
    "An unexpected error occurred. Quote the correlation id when contacting support.",
)


def map_exception(error: BaseException) -> tuple[ErrorMapping, str]:
    """Resolve ``error`` to its mapping and the message to return.

    Walks the exception's MRO so a subclass inherits its base's mapping — which is
    how every :class:`AuthenticationError` subclass gets the same uniform 401
    without being listed individually.

    :returns: ``(mapping, message)``. The message is the mapping's fixed text when
        it has one; otherwise the exception's own ``str()``, which is safe only for
        the types deliberately left without an override (domain rule violations
        whose text is written for the caller, like the refund ceiling).
    """
    for candidate in type(error).__mro__:
        mapping = ERROR_MAP.get(candidate)  # type: ignore[arg-type]
        if mapping is not None:
            return mapping, mapping.message or str(error)
    return GENERIC_500, GENERIC_500.message or "Internal error"
