"""Real, centralized, safe monetary value object.

Replaces the Task 03 stub. This is the single place currency/precision/rounding
rules for a monetary amount are applied (master spec Section 10; fees compose
via ``MoneyBreakdown`` in ``payment_core/money/breakdown.py`` — see that module
for the Section 63 extension point).

Guarantees
----------
* ``amount`` is always a ``decimal.Decimal`` — **never** ``float``/``int``.
  A ``float`` is rejected outright; use ``Money.from_str(...)`` as the explicit
  conversion path when you genuinely have a string.
* Precision per currency comes from the central registry
  (``payment_core.money.currency``). At construction the amount is canonicalised
  (quantized) to that currency's precision using explicit
  ``decimal.ROUND_HALF_EVEN`` — never implicit float rounding and never a
  scattered magic number.
* Arithmetic (``+``, ``-``, comparisons) **raises** ``CurrencyMismatchError`` on
  mismatched currencies rather than silently coercing. Cross-currency math
  requires an explicit, audited conversion (out of scope here).
* Immutable (frozen dataclass) so a ``Money`` is safe to share across entities,
  threads, and request boundaries.

This module and the whole ``payment_core.money`` package import no framework,
no HTTP library, and no provider SDK.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import ROUND_HALF_EVEN, Decimal

from payment_core.money.currency import (
    CurrencyMismatchError,
    currency_for,
)


#: Numeric-equality across differently-scaled Decimals must hold (Decimal
#: guarantees this for hashing too), and since we always quantize to the
#: currency precision, equality is unambiguous.
@dataclass(frozen=True, eq=False)
class Money:
    """A monetary value of ``amount`` in ``currency``.

    ``currency`` is an ISO 4217 style code stored as a string (e.g. ``"BDT"``)
    so it serialises cleanly to JSON/DB. Validation and precision live in the
    central currency registry, not here.
    """

    amount: Decimal
    currency: str = "BDT"

    def __post_init__(self) -> None:
        self._validate_and_normalize()

    def _validate_and_normalize(self) -> None:
        # 1) Reject float/int/bool and any non-Decimal outright.
        if isinstance(self.amount, (int, float, bool)):
            raise TypeError(
                "Money.amount must be decimal.Decimal, never a bare number "
                f"(got {type(self.amount).__name__}). Use Money.from_str(...) "
                "for explicit string conversion."
            )
        if not isinstance(self.amount, Decimal):
            raise TypeError(
                f"Money.amount must be decimal.Decimal, got {type(self.amount).__name__}"
            )

        # 2) Centralized precision: validate the currency, then canonicalise.
        currency = currency_for(self.currency)
        quantum = currency.quantum()
        object.__setattr__(
            self,
            "amount",
            self.amount.quantize(quantum, rounding=ROUND_HALF_EVEN),
        )

    # -- explicit conversion paths -----------------------------------------
    @classmethod
    def from_str(cls, value: str, currency: str = "BDT") -> "Money":
        """Build a ``Money`` from a string, e.g. ``Money.from_str("100.50")``.

        This is the *intentional* conversion path for textual input. A string
        is turned into a ``Decimal`` (never a float), then canonicalised to the
        currency's precision.
        """
        if not isinstance(value, str):
            raise TypeError(
                f"Money.from_str expects a str, got {type(value).__name__}"
            )
        return cls(Decimal(value), currency)

    @classmethod
    def zero(cls, currency: str = "BDT") -> "Money":
        """Return a zero amount in the given currency."""
        return cls(Decimal("0.00"), currency)

    def _require_same_currency(self, other: "Money") -> None:
        if self.currency != other.currency:
            raise CurrencyMismatchError(self.currency, other.currency)

    # -- comparison operators (raise on mismatch) ----------------------------
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return self.amount == other.amount

    def __hash__(self) -> int:
        # Currency + amount; Decimal hashing is scale-insensitive so equal
        # amounts (even if differently quantized before normalization) match.
        return hash((self.currency, self.amount))

    def __lt__(self, other: "Money") -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return self.amount < other.amount

    def __le__(self, other: "Money") -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return self.amount <= other.amount

    def __gt__(self, other: "Money") -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return self.amount > other.amount

    def __ge__(self, other: "Money") -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return self.amount >= other.amount

    # -- arithmetic (add/subtract/scale) --------------------------------------
    def __add__(self, other: "Money") -> "Money":
        if not isinstance(other, Money):
            return NotImplemented
        # Result re-canonicalised to the shared currency's precision.
        self._require_same_currency(other)
        return Money(self.amount + other.amount, self.currency)

    def __radd__(self, other: object) -> "Money":
        # Enables sum([Money, Money, ...]).
        if other == 0:  # sum() starts at 0
            return self
        if isinstance(other, Money):
            return other + self
        return NotImplemented  # type: ignore[return-value]

    def __sub__(self, other: "Money") -> "Money":
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return Money(self.amount - other.amount, self.currency)

    def __neg__(self) -> "Money":
        return Money(-self.amount, self.currency)

    def __pos__(self) -> "Money":
        return Money(+self.amount, self.currency)

    def __abs__(self) -> "Money":
        return Money(abs(self.amount), self.currency)

    def __mul__(self, factor: Decimal | int) -> "Money":
        if isinstance(factor, float):
            raise TypeError(
                "Money __mul__ requires a Decimal or int factor, never float."
            )
        if not isinstance(factor, (Decimal, int, bool)):
            return NotImplemented  # type: ignore[return-value]
        if isinstance(factor, bool):
            raise TypeError("Money cannot be multiplied by a bool.")
        return Money(self.amount * Decimal(factor), self.currency)

    def __rmul__(self, factor: Decimal | int) -> "Money":
        return self.__mul__(factor)

    # -- predicates / representation ------------------------------------------
    def is_zero(self) -> bool:
        return self.amount == 0

    def __bool__(self) -> bool:
        return not self.is_zero()

    def __repr__(self) -> str:  # pragma: no cover - trivial
        return f"Money(amount={self.amount}, currency={self.currency!r})"

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.amount} {self.currency}"