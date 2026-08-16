"""Payment provider port — the strict adapter contract.

This is the ONLY interface through which business logic ever talks to an
external payment provider (bKash, Nagad, Rocket, Upay, Visa, Mastercard,
banking channels, and the future mock/sandbox provider — master spec Sections
4, 5, 6, 41).

Rules enforced by this module and its consumers:
- **No provider-name conditionals.** Business logic selects a provider through
  :class:`payment_core.providers.registry.ProviderRegistry` and calls it via
  :cls:`PaymentProvider` + ``supports()`` — never ``if provider == "bkash"``.
- **Capabilities are first-class and checked.** Every operation maps to a
  :class:`Capability`; a provider that does not declare a capability must
  not be called for it. Calling an unsupported capability raises
  :exc:`NotSupportedError` rather than returning a fabricated success.
- **No SDK coupling.** This interface imports no concrete provider SDK. Concrete
  request/response DTOs are chosen per-adapter (Task 18); this port only fixes
  the shape of the *operation* contract.
- Framework/database free: only stdlib + sibling ``payment_core`` types.
"""

from __future__ import annotations

from enum import Enum
from typing import Protocol, runtime_checkable

from payment_core.domain import Payment
from payment_core.money import Money

__all__ = [
    "Capability",
    "NotSupportedError",
    "PaymentProvider",
    "require_supported",
]


class Capability(str, Enum):
    """The set of payment capabilities a provider may (or may not) offer.

    Business logic checks ``provider.supports(capability)`` before invoking any
    operation and never calls an unsupported one (an unsupported call raises
    :exc:`NotSupportedError`). This is how a provider implements a *subset* of
    the interface without fake placeholder logic.
    """

    AUTHENTICATE = "AUTHENTICATE"
    CREATE_PAYMENT = "CREATE_PAYMENT"
    INITIATE_CHECKOUT = "INITIATE_CHECKOUT"
    GET_PAYMENT = "GET_PAYMENT"
    VERIFY_PAYMENT = "VERIFY_PAYMENT"
    AUTHORIZE = "AUTHORIZE"
    CAPTURE = "CAPTURE"
    CANCEL = "CANCEL"
    REFUND = "REFUND"
    GET_REFUND = "GET_REFUND"
    WEBHOOK_VERIFICATION = "WEBHOOK_VERIFICATION"
    WEBHOOK_PARSING = "WEBHOOK_PARSING"
    RECONCILIATION = "RECONCILIATION"


class NotSupportedError(Exception):
    """Raised when a capability is invoked on a provider that lacks it.

    Carries the provider name and the capability requested so callers and the
    eventual audit/logging tooling can report exactly what was attempted. A
    provider is never forced to implement an unsupported operation with fake
    success logic — it is expected to let this error propagate instead.
    """

    def __init__(self, provider_name: str, capability: str) -> None:
        self.provider_name = provider_name
        self.capability = capability
        super().__init__(
            f"Provider {provider_name!r} does not support capability "
            f"{capability!r}. Call supports() before invoking an operation; "
            "never fake an unsupported success."
        )


def require_supported(provider: "PaymentProvider", capability: Capability) -> None:
    """Raise :exc:`NotSupportedError` unless ``provider`` supports ``capability``.

    The single guard adapters and business logic use before invoking an
    operation — keeps the "unsupported call raises" rule in one place.
    """
    if not provider.supports(capability):
        name = getattr(provider, "NAME", type(provider).__name__)
        raise NotSupportedError(name, capability.value)


@runtime_checkable
class PaymentProvider(Protocol):
    """Structural contract satisfied by every provider adapter.

    A conforming provider implements only the operations it supports and
    reports them truthfully through :meth:`supports`. Concrete request/response
    payload shapes are adapter-specific (Task 18); the operations are typed
    loosely here (``object``) so this port stays SDK- and framework-agnostic
    while the domain ends (``Payment``, ``Money``) express the real inputs.
    """

    #: Human/registry name of this provider (e.g. ``"bkash"``).
    name: str

    def supports(self, capability: Capability) -> bool: ...

    # -- capabilities map 1:1 to methods -----------------------------------
    def authenticate(self, credentials: object) -> None: ...
    def create_payment(self, request: object) -> object: ...
    def initiate_checkout(self, request: object) -> object: ...
    def get_payment(self, provider_payment_id: str) -> object: ...
    def verify_payment(self, provider_payment_id: str) -> object: ...
    def authorize(self, payment: Payment, amount: Money | None = None) -> object: ...
    def capture(self, payment: Payment, amount: Money | None = None) -> object: ...
    def cancel(self, payment: Payment) -> object: ...
    def refund(self, payment: Payment, amount: Money) -> object: ...
    def get_refund(self, provider_refund_id: str) -> object: ...
    def verify_webhook(
        self, *, payload: object, signature: str, timestamp: str
    ) -> bool: ...
    def parse_webhook(self, payload: object) -> object: ...
    def reconcile_transaction(self, provider_transaction_id: str) -> object: ...