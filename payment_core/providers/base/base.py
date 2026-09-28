"""Shared base types for provider adapters.

``BasePaymentProvider`` is the recommended starting point for every adapter. It
owns two cross-cutting pieces of behaviour that would otherwise be duplicated:

* ``supports(capability)`` — a truthful, class-declared capability set
  (``SUPPORTED_CAPABILITIES``). A provider implements a *subset* of the
  interface and reports exactly that subset; it never fakes the rest.
* The "unsupported call raises" rule: every capability method on the base calls
  :meth:`require_supported` first, so invoking an operation the provider does
  not support raises :exc:`NotSupportedError` immediately instead of silently
  returning a fake success (master spec / GLOBAL_RULES: no fake successes). If a
  capability *is* declared supported but the subclass forgot to override it, we
  raise a deliberate ``NotImplementedError`` so the gap is loud, not hidden.

Adapters subclass this and override only the methods they truly implement.
They must set ``NAME`` and ``SUPPORTED_CAPABILITIES``.

Framework/database free: stdlib + ``payment_core`` port/domain types only.
"""

from __future__ import annotations

from typing import NoReturn

from payment_core.domain import Payment
from payment_core.money import Money
from payment_core.ports.payment_provider import (
    Capability,
    require_supported,
)

__all__ = ["BasePaymentProvider"]


class BasePaymentProvider:
    """Base class giving adapters a truthful capability set + safe defaults."""

    #: Human/registry identifier for this provider (e.g. ``"bkash"``).
    NAME: str = "abstract-provider"

    #: Capabilities this provider actually implements. Subclasses override.
    SUPPORTED_CAPABILITIES: frozenset[Capability] = frozenset()

    name: str  # instance-level alias used by business logic / registry

    def __init__(self) -> None:
        object.__setattr__(self, "name", self.NAME)

    # -- capability querying --------------------------------------------------
    def supports(self, capability: Capability) -> bool:
        """True iff this provider declares support for ``capability``."""
        return capability in self.SUPPORTED_CAPABILITIES

    def require_supported(self, capability: Capability) -> None:
        """Raise :exc:`NotSupportedError` unless ``capability`` is supported."""
        require_supported(self, capability)

    def _must_override(self, capability: Capability) -> NoReturn:
        raise NotImplementedError(
            f"{self.NAME} declares {capability} as supported but does not "
            "override the corresponding method. This is an adapter bug."
        )

    # -- capability methods: safe by default (raise for unsupported) ---------
    def authenticate(self, credentials: object) -> None:
        self._guard(Capability.AUTHENTICATE)

    def create_payment(self, request: object) -> object:
        self._guard(Capability.CREATE_PAYMENT)

    def initiate_checkout(self, request: object) -> object:
        self._guard(Capability.INITIATE_CHECKOUT)

    def get_payment(self, provider_payment_id: str) -> object:
        self._guard(Capability.GET_PAYMENT)

    def verify_payment(self, provider_payment_id: str) -> object:
        self._guard(Capability.VERIFY_PAYMENT)

    def authorize(self, payment: Payment, amount: Money | None = None) -> object:
        self._guard(Capability.AUTHORIZE)

    def capture(self, payment: Payment, amount: Money | None = None) -> object:
        self._guard(Capability.CAPTURE)

    def cancel(self, payment: Payment) -> object:
        self._guard(Capability.CANCEL)

    def refund(self, payment: Payment, amount: Money) -> object:
        self._guard(Capability.REFUND)

    def get_refund(self, provider_refund_id: str) -> object:
        self._guard(Capability.GET_REFUND)

    def verify_webhook(self, *, payload: object, signature: str, timestamp: str) -> bool:
        self._guard(Capability.WEBHOOK_VERIFICATION)

    def parse_webhook(self, payload: object) -> object:
        self._guard(Capability.WEBHOOK_PARSING)

    def reconcile_transaction(self, provider_transaction_id: str) -> object:
        self._guard(Capability.RECONCILIATION)

    # -- internal -------------------------------------------------------------
    def _guard(self, capability: Capability) -> NoReturn:
        """Raise NotSupportedError if unsupported, else demand an override.

        ``NoReturn`` is the point: every capability method above delegates here and
        has no other body, so a subclass that declares a capability supported but
        forgets to override the method fails loudly instead of returning ``None``
        into caller code that expects a provider response.
        """
        self.require_supported(capability)
        self._must_override(capability)
