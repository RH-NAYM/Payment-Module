"""Shared checkout contract (§65, Tasks 16/17).

The §65 rule — the payable amount, currency, customer and merchant are derived
from trusted internal records, never from the request — is one rule, so it is
expressed once here and consumed by both gateways.

What lives here is the framework-free part: the shape of a trusted order, which
order states may be paid for, and the errors raised when they cannot be. The
actual query is per-gateway (SQLAlchemy on one side, the Django ORM on the other)
because that is genuinely framework-specific; the *decision* is not.

An ``Order`` is not a payment-domain entity, so there is no ``Order`` aggregate in
``payment_core.domain``. This module is deliberately a contract, not a domain
model: it is the narrow interface through which a merchant-catalogue concept is
allowed to price a payment.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable
from uuid import UUID

from payment_core.money import Money
from payment_core.ports.repositories import Txn

__all__ = [
    "PAYABLE_ORDER_STATUSES",
    "OrderNotFoundError",
    "OrderNotPayableError",
    "OrderRepository",
    "ProviderNotEnabledError",
    "TrustedOrder",
]


#: Order states a payment may be started against. Anything else — already paid,
#: cancelled, expired — is refused, so a settled order cannot be paid twice.
PAYABLE_ORDER_STATUSES: frozenset[str] = frozenset({"CREATED", "PENDING", "AWAITING_PAYMENT"})


class OrderNotFoundError(Exception):
    """The order does not exist, or does not belong to the acting tenant.

    One error for both cases on purpose: the caller must not be able to tell
    "someone else's order" from "no such order", or the endpoint becomes an
    order-enumeration oracle.
    """

    def __init__(self, order_id: UUID) -> None:
        self.order_id = order_id
        super().__init__(f"Order {order_id} does not exist.")


class OrderNotPayableError(Exception):
    """The order exists but is not in a state that can be paid for."""

    def __init__(self, order_id: UUID, status: str) -> None:
        self.order_id = order_id
        self.status = status
        super().__init__(f"Order {order_id} is {status} and cannot be paid for.")


class ProviderNotEnabledError(Exception):
    """A payment was requested through a provider this deployment does not run."""

    def __init__(self, provider: str) -> None:
        self.provider = provider
        super().__init__(f"Provider {provider!r} is not enabled on this deployment.")


@dataclass(frozen=True)
class TrustedOrder:
    """The server's own view of what an order costs and who it belongs to."""

    order_id: UUID
    tenant_id: UUID
    amount: Money
    customer_id: UUID | None = None
    status: str = "CREATED"

    def assert_payable(self) -> TrustedOrder:
        """Raise unless this order may be paid for.

        Shared by both gateways' repositories so the rule cannot drift between
        them.
        """
        if self.status not in PAYABLE_ORDER_STATUSES:
            raise OrderNotPayableError(self.order_id, self.status)
        return self


@runtime_checkable
class OrderRepository(Protocol):
    """The read both gateways implement against their own ORM.

    A Protocol: each gateway implements it against its own ORM and satisfies it
    structurally, which is what keeps this contract free of any framework base class.
    """

    def get_payable(
        self, txn: Txn, *, tenant_id: UUID, order_id: UUID
    ) -> TrustedOrder:  # pragma: no cover - protocol
        """Return the trusted order, or raise.

        Implementations must put the tenant **in the query**, not in a check
        afterwards, so another tenant's order is simply not found.
        """
        raise NotImplementedError
