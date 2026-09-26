"""Read-only order lookup for checkout security (§65, Task 16).

The §65 rule is that the payable amount, currency, customer and merchant for a
payment must be derived from **trusted internal records**, never from the request
body. This module is that trusted read.

It lives in the gateway rather than in ``payment_core`` because an order is a
merchant-catalogue concept, not a payment-domain one: ``payment_core`` has no
``Order`` entity and should not grow one just to price a checkout. What crosses
into the core is the resulting :class:`~payment_core.money.Money`, already
validated.
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from uuid import UUID

from sqlalchemy import select

from payment_core.money import Money

from fastapi_gateway.app.infrastructure.db.models import Order as OrmOrder

__all__ = ["TrustedOrder", "OrderNotFoundError", "OrderNotPayableError", "SqlAlchemyOrderRepository"]


class OrderNotFoundError(Exception):
    """The order does not exist, or does not belong to the acting tenant."""

    def __init__(self, order_id: UUID) -> None:
        self.order_id = order_id
        super().__init__(f"Order {order_id} does not exist.")


class OrderNotPayableError(Exception):
    """The order exists but is not in a state that can be paid for."""

    def __init__(self, order_id: UUID, status: str) -> None:
        self.order_id = order_id
        self.status = status
        super().__init__(f"Order {order_id} is {status} and cannot be paid for.")


#: Order states a payment may be started against. Anything else — already paid,
#: cancelled, expired — is refused, so a client cannot re-pay a settled order.
PAYABLE_ORDER_STATUSES: frozenset[str] = frozenset({"CREATED", "PENDING", "AWAITING_PAYMENT"})


@dataclass(frozen=True)
class TrustedOrder:
    """The server's own view of what an order costs and who it belongs to."""

    order_id: UUID
    tenant_id: UUID
    amount: Money
    customer_id: UUID | None = None
    status: str = "CREATED"


class SqlAlchemyOrderRepository:
    """Resolves an order to its server-side amount, scoped to one tenant."""

    def get_payable(self, txn, *, tenant_id: UUID, order_id: UUID) -> TrustedOrder:
        """Return the trusted order, or raise.

        The tenant is part of the query, not a check afterwards, so another
        tenant's order is simply not found — the response cannot distinguish
        "someone else's order" from "no such order", which is the point.

        :raises OrderNotFoundError: unknown order, or not this tenant's.
        :raises OrderNotPayableError: the order cannot be paid for.
        """
        row = txn.scalars(
            select(OrmOrder).where(
                OrmOrder.id == order_id, OrmOrder.tenant_id == tenant_id
            )
        ).first()
        if row is None:
            raise OrderNotFoundError(order_id)
        if row.status not in PAYABLE_ORDER_STATUSES:
            raise OrderNotPayableError(order_id, row.status)
        return TrustedOrder(
            order_id=row.id,
            tenant_id=row.tenant_id,
            # Decimal straight from NUMERIC(19,2) — never via float.
            amount=Money(Decimal(row.amount), row.currency),
            customer_id=row.customer_id,
            status=row.status,
        )
