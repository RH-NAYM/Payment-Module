"""Centralized currency registry and precision rules.

The single place in the entire codebase where currency → precision (and, later,
rounding/symbol/subunit) rules live. Nothing outside ``payment_core.money`` may
hard-code a precision — this module is the source of truth (Task 05, master spec
Section 10 / Section 63).

Design notes
------------
* ``currency_for(name)`` is the only sanctioned lookup. ``Money`` calls it at
  construction, so every amount is automatically canonicalised to the right
  precision via a centralized rule — never scattered magic numbers.
* Unknown / unregistered currencies raise ``UnknownCurrencyError`` rather than
  being silently guessed. Registering a new currency is an explicit, deliberate
  operation (``register_currency``), preserving the auditability a financial
  platform needs.
* ``BDT`` is fully seeded. ``USD``/``EUR``/``GBP`` are seeded with correct
  precision 2 and marked ``TODO`` for the extra metadata (symbols, subunit
  names, any provider-specific rounding conventions) that real adapters will
  need later. FX conversion is explicitly out of scope for this task.

This module imports no framework, no HTTP library, and no provider SDK.
"""

from __future__ import annotations

from decimal import Decimal


class CurrencyError(ValueError):
    """Base error for currency-domain problems."""


class UnknownCurrencyError(CurrencyError):
    """Raised when a currency code is not in the registry."""


class CurrencyMismatchError(CurrencyError):
    """Raised when a Money operation mixes two different currencies.

    Cross-currency arithmetic without an explicit, intentional conversion must
    fail loudly (master spec / GLOBAL_RULES): we never silently coerce or
    reinterpret one currency as another.
    """

    def __init__(self, left: str, right: str) -> None:
        self.left = left
        self.right = right
        super().__init__(
            f"Currency mismatch in money operation: {left!r} != {right!r}. "
            "Cross-currency arithmetic requires an explicit, audited "
            "conversion — this platform does not silently coerce currencies."
        )


class Currency:
    """A registered currency with its precision and optional metadata.

    Values are immutable and hashable so they can be used as mapping keys.
    """

    __slots__ = ("code", "precision", "subunit", "symbol")

    def __init__(
        self,
        code: str,
        precision: int,
        *,
        symbol: str | None = None,
        subunit: str | None = None,
    ) -> None:
        self.code = code
        self.precision = precision
        self.symbol = symbol
        self.subunit = subunit

    def quantum(self) -> Decimal:
        """The smallest representable unit for this currency (a ``Decimal``)."""
        return Decimal(1).scaleb(-self.precision)

    def __repr__(self) -> str:  # pragma: no cover - trivial
        return f"Currency(code={self.code!r}, precision={self.precision})"

    def __hash__(self) -> int:
        return hash(self.code)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Currency) and self.code == other.code


# ---------------------------------------------------------------------------
# The registry
# ---------------------------------------------------------------------------
# Seeded entries. ``BDT`` is launch-ready; USD/EUR/GBP are intentionally stubbed
# with correct precision and a TODO for the extended metadata a real adapter
# needs (symbol / subunit / rounding conventions).
_REGISTRY: dict[str, Currency] = {
    "BDT": Currency("BDT", precision=2, symbol="৳", subunit="paisa"),
    # TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION): extend with
    # symbol/subunit/rounding metadata when a real adapter for these currencies
    # is integrated (Task 18+). Precision (2) is already correct for arithmetic.
    "USD": Currency("USD", precision=2),
    "EUR": Currency("EUR", precision=2),
    "GBP": Currency("GBP", precision=2),
}


def currency_for(name: str) -> Currency:
    """Return the registered :class:`Currency` for an ISO 4217 code.

    :raises UnknownCurrencyError: if ``name`` is empty or not registered.
    :raises TypeError: if ``name`` is not a str.
    """
    if not isinstance(name, str):
        raise TypeError(f"currency must be a str ISO 4217 code, got {type(name).__name__}")
    code = name.strip().upper()
    try:
        return _REGISTRY[code]
    except KeyError:
        raise UnknownCurrencyError(
            f"Unknown currency {name!r}. Register it via register_currency() "
            "before use — amounts are never guessed."
        ) from None


def register_currency(
    code: str,
    precision: int,
    *,
    symbol: str | None = None,
    subunit: str | None = None,
    replace: bool = False,
) -> None:
    """Explicitly register (or update) a currency in the central registry.

    Precision must be a non-negative integer. By default re-registering an
    existing code raises ``CurrencyError`` so a typo can't silently change an
    established currency's rules; pass ``replace=True`` to intentionally update.
    """
    if not isinstance(precision, int) or isinstance(precision, bool) or precision < 0:
        raise ValueError(f"precision must be a non-negative int, got {precision!r}")
    code = code.strip().upper()
    if code in _REGISTRY and not replace:
        raise CurrencyError(
            f"Currency {code!r} is already registered; pass replace=True to update."
        )
    _REGISTRY[code] = Currency(code, precision, symbol=symbol, subunit=subunit)


def currency_precision(name: str) -> int:
    """Return the number of decimal places for a currency code.

    Convenience wrapper used by ``Money`` so a bare int precision is never
    hard-coded at call sites.
    """
    return currency_for(name).precision


__all__ = [
    "Currency",
    "CurrencyError",
    "CurrencyMismatchError",
    "UnknownCurrencyError",
    "currency_for",
    "currency_precision",
    "register_currency",
]
