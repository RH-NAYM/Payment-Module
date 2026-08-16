"""Fees & margins — ``MoneyBreakdown`` (Section 63 extension point, interface).

This module exists so the money model does NOT need reshaping later when real
fee logic lands (per master spec Section 63). It defines the *stable interface*:
the decomposition of a collected amount into the components a payment gateway
eventually cares about::

    gross (charged to buyer)
      - discount
      - provider_fee   (raw PSP/interchange fee)
      - gateway_fee    (platform fee)
      - merchant_fee   (additional merchant-linked fee)
      - tax
      = net            (amount the merchant actually receives)

EXTREMELY IMPORTANT / NOT IMPLEMENTED
-------------------------------------
This is an **interface/sketch only**. The *calculation* of these components
(how provider_fee / gateway_fee / tax are derived from provider responses and
fee tables) is deliberately NOT implemented — ``compute_for(...)`` is the
future call site and raises ``NotImplementedError``. Do not treat this module
as a completed fee engine; the actual fee rules are a later task (see the
reconciliation / provider fee work in Tasks 13–14 and master spec Section 63).

All component values are plain ``Money``, so the existing
:exc:`CurrencyMismatchError` protection applies to any composition arithmetic:
you cannot silently combine fees in two different currencies in a breakdown.

No framework, HTTP, ORM, or provider SDK is imported here.
"""

from __future__ import annotations

from dataclasses import dataclass

from payment_core.money.currency import CurrencyMismatchError
from payment_core.money.money import Money


@dataclass(frozen=True)
class MoneyBreakdown:
    """Decomposition of a charged amount into gross + discrete components.

    All fields are ``Money`` in a single currency. ``net`` composes them via
    ``Money`` arithmetic. *Computing* the components themselves (fee inference)
    is a future task — see :meth:`compute_for`.

    Cross-currency composition raises :exc:`CurrencyMismatchError`.
    """

    gross: Money
    discount: Money
    provider_fee: Money
    gateway_fee: Money
    merchant_fee: Money
    tax: Money

    def __post_init__(self) -> None:
        currencies = {
            self.gross.currency,
            self.discount.currency,
            self.provider_fee.currency,
            self.gateway_fee.currency,
            self.merchant_fee.currency,
            self.tax.currency,
        }
        if len(currencies) != 1:
            ordered = sorted(currencies)
            raise CurrencyMismatchError(ordered[0], ordered[-1])

    # -- composition (pure, guarded arithmetic) ------------------------------
    def total_fees(self) -> Money:
        """Sum of all fee components (provider + gateway + merchant)."""
        return self.provider_fee + self.gateway_fee + self.merchant_fee

    def net(self) -> Money:
        """Net amount the merchant receives after discount, fees, and tax."""
        return (
            self.gross
            - self.discount
            - self.provider_fee
            - self.gateway_fee
            - self.merchant_fee
            - self.tax
        )

    # -- NOT IMPLEMENTED — fee-derivation extension point ---------------------
    @classmethod
    def compute_for(cls, gross: Money, **_: object) -> "MoneyBreakdown":
        """Derive a full breakdown from a gross amount (INTENTIONALLY STUBBED).

        .. warning::
            NOT IMPLEMENTED. This is the future entry point for the fee engine
            (master spec Section 63) — provider rate cards / tax rules are not
            part of this task. Calling it is a bug today.
        """
        raise NotImplementedError(
            "MoneyBreakdown.compute_for is a documented sketch (Section 63 "
            "extension point): provider fee tables / tax rules are NOT "
            "implemented in this task. See payment_core/money/breakdown.py."
        )


__all__ = ["MoneyBreakdown"]