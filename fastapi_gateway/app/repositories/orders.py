"""Trusted order lookup for checkout security (§65, Task 16).

The *contract* — what a trusted order is, which states are payable, and the errors
— lives in :mod:`payment_core.contracts.checkout` and is shared with the Django
gateway. What is genuinely framework-specific, and therefore all that lives here,
is the SQLAlchemy query.
"""
from __future__ import annotations

from decimal import Decimal
from uuid import UUID

from sqlalchemy import select

from payment_core.contracts.checkout import (
    OrderNotFoundError,
    OrderNotPayableError,
    TrustedOrder,
)
from payment_core.money import Money

from fastapi_gateway.app.infrastructure.db.models import Order as OrmOrder

__all__ = [
    "SqlAlchemyOrderRepository",
    "TrustedOrder",
    "OrderNotFoundError",
    "OrderNotPayableError",
]


class SqlAlchemyOrderRepository:
    """Resolves an order to its server-side amount, scoped to one tenant."""

    def get_payable(self, txn, *, tenant_id: UUID, order_id: UUID) -> TrustedOrder:
        """Return the trusted order, or raise.

        The tenant is part of the query, not a check afterwards, so another
        tenant's order is simply not found — the response cannot distinguish
        "someone else's order" from "no such order", which is the point.
        """
        row = txn.scalars(
            select(OrmOrder).where(
                OrmOrder.id == order_id, OrmOrder.tenant_id == tenant_id
            )
        ).first()
        if row is None:
            raise OrderNotFoundError(order_id)
        return TrustedOrder(
            order_id=row.id,
            tenant_id=row.tenant_id,
            # Decimal straight from NUMERIC(19,2) — never via float.
            amount=Money(Decimal(row.amount), row.currency),
            customer_id=row.customer_id,
            status=row.status,
        ).assert_payable()
