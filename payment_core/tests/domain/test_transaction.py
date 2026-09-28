"""Tests for the append-only Transaction record (Task 03)."""

from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError
from decimal import Decimal
from uuid import uuid4

from payment_core.domain import Transaction
from payment_core.domain.enums import TransactionStatusCode, TransactionType
from payment_core.money import Money


class TransactionTest(unittest.TestCase):
    def _make(self) -> Transaction:
        return Transaction(
            transaction_id=uuid4(),
            payment_id=uuid4(),
            merchant_id=uuid4(),
            type=TransactionType.CAPTURE,
            status=TransactionStatusCode.APPROVED,
            amount=Money(Decimal("100.00"), "BDT"),
        )

    def test_construction(self) -> None:
        t = self._make()
        self.assertEqual(t.type, TransactionType.CAPTURE)
        self.assertIsInstance(t.amount, Money)
        self.assertEqual(t.status, TransactionStatusCode.APPROVED)

    def test_immutable(self) -> None:
        # Transactions are append-only: never mutated in place.
        t = self._make()
        with self.assertRaises(FrozenInstanceError):
            t.status = TransactionStatusCode.DECLINED  # type: ignore[misc]

    def test_amount_rejects_bare_number(self) -> None:
        with self.assertRaises(TypeError):
            Transaction(
                transaction_id=uuid4(),
                payment_id=uuid4(),
                merchant_id=uuid4(),
                type=TransactionType.CAPTURE,
                status=TransactionStatusCode.PENDING,
                amount=100,  # type: ignore[arg-type]  # deliberately wrong: the rejection is the test
            )
