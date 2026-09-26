"""Trusted order lookup for checkout security (§65, Task 17).

The Django half of the same contract the FastAPI gateway implements. The contract
itself — what a trusted order is, which states are payable, and the errors — lives
in :mod:`payment_core.contracts.checkout`; only the ORM query is here.
"""
from __future__ import annotations

from decimal import Decimal
from uuid import UUID

from payment_core.contracts.checkout import OrderNotFoundError, TrustedOrder
from payment_core.money import Money

from django_gateway.apps.payments.models import Order as OrmOrder

__all__ = ["DjangoOrderRepository"]


class DjangoOrderRepository:
    """Resolves an order to its server-side amount, scoped to one tenant."""

    def get_payable(self, txn, *, tenant_id: UUID, order_id: UUID) -> TrustedOrder:
        """Return the trusted order, or raise.

        The tenant is part of the query, not a check afterwards, so another
        tenant's order is simply not found.
        """
        row = (
            OrmOrder.objects.using(txn)
            .filter(id=order_id, tenant_id=tenant_id)
            .first()
        )
        if row is None:
            raise OrderNotFoundError(order_id)
        return TrustedOrder(
            order_id=row.id,
            tenant_id=row.tenant_id,
            # Decimal straight from NUMERIC(19,2) — never via float.
            amount=Money(Decimal(row.amount), row.currency_id),
            customer_id=row.customer_id,
            status=row.status,
        ).assert_payable()
