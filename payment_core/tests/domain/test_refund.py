"""Tests for the Refund entity (Task 03)."""

from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError
from decimal import Decimal
from uuid import uuid4

from payment_core.domain import Refund
from payment_core.domain.enums import RefundStatus
from payment_core.money import Money


class RefundTest(unittest.TestCase):
    def _make(self) -> Refund:
        return Refund(
            refund_id=uuid4(),
            payment_id=uuid4(),
            merchant_id=uuid4(),
            amount=Money(Decimal("10.00"), "BDT"),
        )

    def test_construction(self) -> None:
        r = self._make()
        self.assertEqual(r.status, RefundStatus.PENDING)
        self.assertIsInstance(r.amount, Money)

    def test_immutable(self) -> None:
        r = self._make()
        with self.assertRaises(FrozenInstanceError):
            r.status = RefundStatus.COMPLETED  # type: ignore[misc]

    def test_amount_must_be_positive(self) -> None:
        with self.assertRaises(ValueError):
            Refund(
                refund_id=uuid4(),
                payment_id=uuid4(),
                merchant_id=uuid4(),
                amount=Money(Decimal("0.00"), "BDT"),
            )

    def test_amount_rejects_bare_number(self) -> None:
        with self.assertRaises(TypeError):
            Refund(
                refund_id=uuid4(),
                payment_id=uuid4(),
                merchant_id=uuid4(),
                amount=Decimal("1.00"),  # type: ignore[arg-type]  # deliberately wrong: the rejection is the test
            )
