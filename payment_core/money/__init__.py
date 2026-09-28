"""Payment core — Money package.

The centralized place for currency and monetary-value handling:
- ``Money`` — the real, immutable value object (Task 05).
- ``Currency`` / registry / precision rules (``currency.py``).
- ``MoneyBreakdown`` — the Section 63 fees/margins *extension point* (interface
  only; actual fee calculation is intentionally NOT implemented yet, see
  ``breakdown.py``).

Importing anything here must NOT pull in FastAPI, Django, an ORM, or a provider
SDK (see ``docs/DEPENDENCY_RULES.md``).
"""

from __future__ import annotations

from payment_core.money.breakdown import MoneyBreakdown
from payment_core.money.currency import (
    Currency,
    CurrencyError,
    CurrencyMismatchError,
    UnknownCurrencyError,
    currency_for,
    currency_precision,
    register_currency,
)
from payment_core.money.money import Money

__all__ = [
    "Currency",
    "CurrencyError",
    "CurrencyMismatchError",
    "Money",
    "MoneyBreakdown",
    "UnknownCurrencyError",
    "currency_for",
    "currency_precision",
    "register_currency",
]
