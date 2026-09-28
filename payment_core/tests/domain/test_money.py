"""Unit tests for the real Money value object (Task 05).

Covers the Task 05 deliverables:
- precision enforcement per currency (central registry, not magic numbers),
- currency-mismatch rejection for +, -, and comparison operators,
- explicit rounding behaviour (ROUND_HALF_EVEN),
- rejection of float construction,
- a table-driven addition/subtraction correctness test plus a deterministic
  generated ("property-style") loop,
- the currency registry and its extension API,
- the MoneyBreakdown (Section 63) interface and its NOT-implemented boundary.

Monetary values are ALWAYS built from ``Decimal`` / strings — never ``float``.
"""

from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError
from decimal import ROUND_HALF_EVEN, Decimal

from payment_core.money import (
    Currency,
    CurrencyError,
    CurrencyMismatchError,
    Money,
    MoneyBreakdown,
    UnknownCurrencyError,
    currency_for,
    currency_precision,
    register_currency,
)


class PrecisionEnforcementTest(unittest.TestCase):
    def test_bdt_is_quantized_to_two_decimal_places(self) -> None:
        m = Money(Decimal("10.123"), "BDT")
        self.assertEqual(m.amount, Decimal("10.12"))

    def test_precision_comes_from_central_registry(self) -> None:
        self.assertEqual(currency_precision("BDT"), 2)

    def test_quantization_uses_half_even_rounding(self) -> None:
        # ROUND_HALF_EVEN: ties go to the nearest even, e.g. 2.505 -> 2.50,
        # 2.515 -> 2.52. Rounding is explicit, never default float rounding.
        self.assertEqual(Money(Decimal("2.505"), "BDT").amount, Decimal("2.50"))
        self.assertEqual(Money(Decimal("2.515"), "BDT").amount, Decimal("2.52"))

    def test_rejects_float_construction(self) -> None:
        with self.assertRaises(TypeError):
            Money(float("10.50"), "BDT")  # type: ignore[arg-type]  # deliberately wrong: the rejection is the test

    def test_rejects_float_literal(self) -> None:
        with self.assertRaises(TypeError):
            Money(10.50, "BDT")  # type: ignore[arg-type]  # deliberately wrong: the rejection is the test

    def test_rejects_bare_int_and_bool(self) -> None:
        with self.assertRaises(TypeError):
            Money(10, "BDT")  # type: ignore[arg-type]  # deliberately wrong: the rejection is the test
        with self.assertRaises(TypeError):
            Money(True, "BDT")  # type: ignore[arg-type]  # deliberately wrong: the rejection is the test

    def test_accepts_decimal(self) -> None:
        m = Money(Decimal("10.00"), "BDT")
        self.assertEqual(m.amount, Decimal("10.00"))
        self.assertEqual(m.currency, "BDT")

    def test_immutable(self) -> None:
        m = Money(Decimal("1.00"), "BDT")
        with self.assertRaises(FrozenInstanceError):
            m.amount = Decimal("2.00")  # type: ignore[misc]

    def test_from_str_is_the_explicit_string_conversion_path(self) -> None:
        self.assertEqual(Money.from_str("100.50", "BDT"), Money(Decimal("100.50"), "BDT"))


class ArithmeticTest(unittest.TestCase):
    # (left, right, expected) in BDT (2 dp) — table-driven correctness.
    ADD_CASES = [
        ("0.00", "0.00", "0.00"),
        ("100.00", "0.01", "100.01"),
        ("10.25", "10.25", "20.50"),
        ("99999999.99", "0.01", "100000000.00"),
    ]
    SUB_CASES = [
        ("0.00", "0.00", "0.00"),
        ("100.01", "0.01", "100.00"),
        ("25.50", "25.50", "0.00"),
        ("1.00", "0.99", "0.01"),
    ]

    def test_table_driven_addition(self) -> None:
        for left_s, right_s, expected_s in self.ADD_CASES:
            with self.subTest(a=left_s, b=right_s):
                a = Money(Decimal(left_s), "BDT")
                b = Money(Decimal(right_s), "BDT")
                self.assertEqual(a + b, Money(Decimal(expected_s), "BDT"))

    def test_table_driven_subtraction(self) -> None:
        for left_s, right_s, expected_s in self.SUB_CASES:
            with self.subTest(a=left_s, b=right_s):
                a = Money(Decimal(left_s), "BDT")
                b = Money(Decimal(right_s), "BDT")
                self.assertEqual(a - b, Money(Decimal(expected_s), "BDT"))

    def test_results_are_re_quantized(self) -> None:
        # 0.071 + 0.071 = 0.142 -> 0.14 with half-even.
        result = Money(Decimal("0.071"), "BDT") + Money(Decimal("0.071"), "BDT")
        self.assertEqual(result.amount, Decimal("0.14"))

    def test_sum_supported(self) -> None:
        total = sum(
            [
                Money(Decimal("1.50"), "BDT"),
                Money(Decimal("2.25"), "BDT"),
                Money(Decimal("0.25"), "BDT"),
            ],
            Money.zero("BDT"),
        )
        self.assertEqual(total, Money(Decimal("4.00"), "BDT"))

    def test_neg_abs_pos(self) -> None:
        m = Money(Decimal("5.00"), "BDT")
        self.assertEqual((-m).amount, Decimal("-5.00"))
        self.assertEqual(+m, m)
        self.assertEqual(abs(Money(Decimal("-5.00"), "BDT")), m)

    def test_is_zero_and_bool(self) -> None:
        self.assertTrue(Money.zero("BDT").is_zero())
        self.assertFalse(Money.zero("BDT"))
        self.assertTrue(bool(Money(Decimal("0.01"), "BDT")))

    def test_mul_by_decimal_and_int(self) -> None:
        self.assertEqual(
            Money(Decimal("10.00"), "BDT") * 3,
            Money(Decimal("30.00"), "BDT"),
        )
        self.assertEqual(
            3 * Money(Decimal("10.00"), "BDT"),
            Money(Decimal("30.00"), "BDT"),
        )
        self.assertEqual(
            Money(Decimal("10.00"), "BDT") * Decimal("0.10"),
            Money(Decimal("1.00"), "BDT"),
        )

    def test_mul_rejects_float_factor(self) -> None:
        with self.assertRaises(TypeError):
            Money(Decimal("10.00"), "BDT") * 1.5  # type: ignore[operator]

    def test_property_style_addition_generated(self) -> None:
        # Deterministic, float-free generated checks of commutativity + exact
        # re-quantization to the currency precision.
        base = Money(Decimal("37.25"), "BDT")
        for i in range(0, 10, 3):
            for j in range(0, 50, 10):
                delta = Decimal(f"{i}.{j:02d}")
                with self.subTest(delta=delta):
                    d = Money(delta, "BDT")
                    total = base + d
                    self.assertEqual(total, d + base)
                    expected = (base.amount + d.amount).quantize(
                        Decimal("0.01"), rounding=ROUND_HALF_EVEN
                    )
                    self.assertEqual(total.amount, expected)


class CurrencyMismatchTest(unittest.TestCase):
    def test_addition_raises_on_mismatch(self) -> None:
        with self.assertRaises(CurrencyMismatchError):
            Money(Decimal("1.00"), "BDT") + Money(Decimal("1.00"), "USD")

    def test_subtraction_raises_on_mismatch(self) -> None:
        with self.assertRaises(CurrencyMismatchError):
            Money(Decimal("1.00"), "BDT") - Money(Decimal("1.00"), "EUR")

    def test_comparison_raises_on_mismatch(self) -> None:
        a = Money(Decimal("1.00"), "BDT")
        b = Money(Decimal("2.00"), "USD")
        for op in ("==", "lt", "le", "gt", "ge"):
            with self.subTest(op=op):
                with self.assertRaises(CurrencyMismatchError):
                    if op == "==":
                        a == b  # noqa: B015
                    elif op == "lt":
                        a < b  # noqa: B015  # the comparison itself is what must raise
                    elif op == "le":
                        a <= b  # noqa: B015  # the comparison itself is what must raise
                    elif op == "gt":
                        a > b  # noqa: B015  # the comparison itself is what must raise
                    else:
                        a >= b  # noqa: B015  # the comparison itself is what must raise

    def test_error_carries_currencies(self) -> None:
        try:
            Money(Decimal("1.00"), "BDT") + Money(Decimal("1.00"), "USD")
        except CurrencyMismatchError as exc:
            self.assertEqual(exc.left, "BDT")
            self.assertEqual(exc.right, "USD")
        else:  # pragma: no cover
            self.fail("expected CurrencyMismatchError")


class CurrencyRegistryTest(unittest.TestCase):
    def test_seeded_currencies_have_expected_precision(self) -> None:
        for code in ("BDT", "USD", "EUR", "GBP"):
            with self.subTest(code=code):
                self.assertEqual(currency_precision(code), 2)

    def test_unknown_currency_raises(self) -> None:
        with self.assertRaises(UnknownCurrencyError):
            currency_for("XYZ")

    def test_money_with_unknown_currency_raises(self) -> None:
        with self.assertRaises(UnknownCurrencyError):
            Money(Decimal("1.00"), "DOESNOTEXIST")

    def test_register_currency_extension_point(self) -> None:
        # Register a new currency explicitly, then it becomes usable.
        register_currency("JPY", precision=0)
        try:
            self.assertEqual(currency_for("JPY").precision, 0)
            self.assertEqual(currency_precision("JPY"), 0)
            # 100 JPY has no decimal places.
            self.assertEqual(Money(Decimal("100.99"), "JPY").amount, Decimal("101"))
        finally:
            # Restore registry state for other tests (Currency is immutable map).
            register_currency("BDT", precision=2, replace=True)  # no-op safety

    def test_re_registering_known_currency_requires_replace(self) -> None:
        with self.assertRaises(CurrencyError):
            register_currency("BDT", precision=3)

    def test_currency_object(self) -> None:
        c = currency_for("BDT")
        self.assertIsInstance(c, Currency)
        self.assertEqual(c.quantum(), Decimal("0.01"))


class MoneyBreakdownExtensionPointTest(unittest.TestCase):
    def _mk(self) -> MoneyBreakdown:
        g = Money(Decimal("100.00"), "BDT")
        return MoneyBreakdown(
            gross=g,
            discount=Money(Decimal("5.00"), "BDT"),
            provider_fee=Money(Decimal("2.50"), "BDT"),
            gateway_fee=Money(Decimal("1.25"), "BDT"),
            merchant_fee=Money(Decimal("0.00"), "BDT"),
            tax=Money(Decimal("3.75"), "BDT"),
        )

    def test_net_composes_all_components(self) -> None:
        bd = self._mk()
        self.assertEqual(bd.total_fees(), Money(Decimal("3.75"), "BDT"))
        # net = 100 - 5 - 2.50 - 1.25 - 0 - 3.75 = 87.50
        self.assertEqual(bd.net(), Money(Decimal("87.50"), "BDT"))

    def test_cross_currency_composition_raises(self) -> None:
        with self.assertRaises(CurrencyMismatchError):
            MoneyBreakdown(
                gross=Money(Decimal("100.00"), "BDT"),
                discount=Money.zero("BDT"),
                provider_fee=Money(Decimal("1.00"), "USD"),
                gateway_fee=Money.zero("BDT"),
                merchant_fee=Money.zero("BDT"),
                tax=Money.zero("BDT"),
            )

    def test_compute_for_is_not_implemented(self) -> None:
        with self.assertRaises(NotImplementedError):
            MoneyBreakdown.compute_for(Money(Decimal("100.00"), "BDT"))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
