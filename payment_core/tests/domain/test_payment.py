"""Tests for the Payment aggregate (Task 03)."""

from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError
from decimal import Decimal
from uuid import uuid4

from payment_core.domain import Payment
from payment_core.domain.enums import PaymentStatus
from payment_core.money import Money


class PaymentTest(unittest.TestCase):
    def _make(self) -> Payment:
        return Payment(
            payment_id=uuid4(),
            merchant_id=uuid4(),
            amount=Money(Decimal("25.50"), "BDT"),
            status=PaymentStatus.PENDING,
        )

    def test_construction(self) -> None:
        p = self._make()
        self.assertIsInstance(p.amount, Money)
        self.assertEqual(p.status, PaymentStatus.PENDING)
        self.assertIsInstance(p.payment_id.__class__.__name__, str)
        self.assertIsNone(p.provider_payment_id)

    def test_immutable(self) -> None:
        p = self._make()
        with self.assertRaises(FrozenInstanceError):
            p.status = PaymentStatus.COMPLETED  # type: ignore[misc]

    def test_amount_must_be_money_not_bare_number(self) -> None:
        with self.assertRaises(TypeError):
            Payment(
                payment_id=uuid4(),
                merchant_id=uuid4(),
                amount=Decimal("5.00"),  # type: ignore[arg-type]  # deliberately wrong: the rejection is the test
                status=PaymentStatus.PENDING,
            )

    def test_amount_must_be_positive(self) -> None:
        with self.assertRaises(ValueError):
            Payment(
                payment_id=uuid4(),
                merchant_id=uuid4(),
                amount=Money(Decimal("0.00"), "BDT"),
                status=PaymentStatus.PENDING,
            )
