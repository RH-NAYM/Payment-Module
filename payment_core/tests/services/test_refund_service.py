"""Task 14 — refund system tests (master spec §17).

Proves the acceptance criteria:

* full refund, single partial refund, and multiple partials summing exactly to
  the captured amount all succeed;
* over-refund is rejected in a single request **and** in a concurrent race;
* idempotency-key reuse returns the original refund, never a duplicate;
* the §57 ``scenario_partial_refund()`` and ``scenario_failed_refund()`` fixtures
  are exercised;
* refund reconciliation finds a stuck ``REFUND_PENDING`` payment.
"""
from __future__ import annotations

import threading
import unittest
from datetime import timedelta
from decimal import Decimal
from uuid import uuid4

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import (
    AuditAction,
    PaymentStatus,
    RefundStatus,
    TransactionType,
)
from payment_core.money import Money
from payment_core.providers.mock import (
    MockCreatePaymentRequest,
    MockProvider,
    MockProviderError,
    SimulationMode,
)
from payment_core.ports.payment_provider import Capability, NotSupportedError
from payment_core.services.reconciliation import (
    DEFAULT_SCAN_STATUSES,
    ReconciliationConfig,
    ReconciliationEngine,
)
from payment_core.services.refund_service import (
    MissingIdempotencyKeyError,
    NON_CONSUMING_REFUND_STATUSES,
    RefundCeilingExceeded,
    RefundNotAllowedError,
    RefundService,
    refund_headroom,
    refunded_total,
)
from payment_core.services.repository_workflows import PaymentNotFoundError
from payment_core.tests.fakes import (
    FakeStore,
    FakeUnitOfWork,
    InMemoryIdempotencyService,
)
from payment_core.tests.providers.mock.scenarios import (
    make_payment,
    scenario_failed_refund,
    scenario_partial_refund,
)

CAPTURED = Money(Decimal("100.00"), "BDT")


def money(value: str) -> Money:
    return Money(Decimal(value), "BDT")


class _Harness:
    def __init__(
        self,
        *,
        mode: SimulationMode = SimulationMode.SUCCESS,
        local_status: PaymentStatus = PaymentStatus.COMPLETED,
        amount: Money = CAPTURED,
    ) -> None:
        self.provider = MockProvider(default_mode=mode)
        self.tenant_id = uuid4()
        create = self.provider.create_payment(
            MockCreatePaymentRequest(
                amount=amount,
                merchant_id=self.tenant_id,
                idempotency_key="refund-harness",
                mode=SimulationMode.SUCCESS,
            )
        )
        self.provider.default_mode = mode
        self.store = FakeStore()
        self.payment = self.store.seed_payment(
            make_payment(
                merchant_id=self.tenant_id,
                amount=amount,
                provider_payment_id=create.provider_payment_id,
                status=local_status,
            )
        )
        self.idempotency = InMemoryIdempotencyService()
        self.service = RefundService(
            uow_factory=lambda: FakeUnitOfWork(self.store),
            provider=self.provider,
            idempotency=self.idempotency,
        )

    def local(self):
        return self.store.payments[self.payment.payment_id]

    def refunds(self):
        return self.store.refunds_for(self.payment.payment_id)

    def refund(self, amount: str, key: str, **kw):
        return self.service.create_refund(
            payment_id=self.payment.payment_id,
            amount=money(amount),
            idempotency_key=key,
            **kw,
        )


class HeadroomTests(unittest.TestCase):
    def test_failed_and_reversed_refunds_do_not_consume_headroom(self):
        self.assertEqual(
            NON_CONSUMING_REFUND_STATUSES,
            frozenset({RefundStatus.FAILED, RefundStatus.REVERSED}),
        )
        refunds = [
            _refund(money("30.00"), RefundStatus.COMPLETED),
            _refund(money("50.00"), RefundStatus.FAILED),
            _refund(money("10.00"), RefundStatus.REVERSED),
        ]
        self.assertEqual(refunded_total(refunds, "BDT"), money("30.00"))
        self.assertEqual(refund_headroom(CAPTURED, refunds), money("70.00"))

    def test_headroom_of_an_unrefunded_payment_is_the_full_capture(self):
        self.assertEqual(refund_headroom(CAPTURED, []), CAPTURED)

    def test_totals_are_decimal_exact(self):
        refunds = [
            _refund(money("0.10"), RefundStatus.PARTIAL),
            _refund(money("0.20"), RefundStatus.PARTIAL),
        ]
        self.assertEqual(refunded_total(refunds, "BDT"), money("0.30"))


def _refund(amount, status):
    from payment_core.domain.refund import Refund

    return Refund(
        refund_id=uuid4(),
        payment_id=uuid4(),
        merchant_id=uuid4(),
        amount=amount,
        status=status,
    )


class ValidationTests(unittest.TestCase):
    def test_refund_requires_an_idempotency_key(self):
        harness = _Harness()
        with self.assertRaises(MissingIdempotencyKeyError):
            harness.refund("10.00", "")

    def test_uncaptured_payment_cannot_be_refunded(self):
        for status in (
            PaymentStatus.CREATED,
            PaymentStatus.INITIATED,
            PaymentStatus.PENDING,
            PaymentStatus.AUTHORIZED,
        ):
            with self.subTest(status=status):
                harness = _Harness(local_status=status)
                with self.assertRaises(RefundNotAllowedError):
                    harness.refund("10.00", f"key-{status.value}")

    def test_non_positive_amount_is_rejected(self):
        harness = _Harness()
        with self.assertRaises(ValueError):
            harness.service.validate_refundable(harness.payment, money("0.00"), [])

    def test_currency_mismatch_is_rejected(self):
        harness = _Harness()
        with self.assertRaises(ValueError):
            harness.service.validate_refundable(
                harness.payment, Money(Decimal("10.00"), "USD"), []
            )

    def test_missing_payment_is_reported(self):
        harness = _Harness()
        harness.store.payments.clear()
        with self.assertRaises(PaymentNotFoundError):
            harness.refund("10.00", "key-missing")

    def test_provider_without_refund_capability_is_refused_not_faked(self):
        harness = _Harness()
        harness.provider.SUPPORTED_CAPABILITIES = frozenset(
            c for c in Capability if c is not Capability.REFUND
        )
        with self.assertRaises(NotSupportedError):
            harness.refund("10.00", "key-nocap")
        self.assertEqual(harness.refunds(), [])


class FullAndPartialRefundTests(unittest.TestCase):
    def test_full_refund_moves_the_payment_to_refunded(self):
        harness = _Harness()
        outcome = harness.refund("100.00", "full-1")
        self.assertEqual(outcome.refund.amount, CAPTURED)
        self.assertEqual(outcome.refund.status, RefundStatus.COMPLETED)
        self.assertEqual(harness.local().status, PaymentStatus.REFUNDED)
        self.assertTrue(outcome.is_full_refund)
        self.assertEqual(
            outcome.transition, (PaymentStatus.REFUND_PENDING, PaymentStatus.REFUNDED)
        )

    def test_single_partial_refund_moves_to_partially_refunded(self):
        harness = _Harness()
        outcome = harness.refund("30.00", "partial-1")
        self.assertEqual(outcome.refund.status, RefundStatus.PARTIAL)
        self.assertEqual(harness.local().status, PaymentStatus.PARTIALLY_REFUNDED)
        self.assertFalse(outcome.is_full_refund)

    def test_multiple_partials_summing_exactly_to_captured_complete_the_refund(self):
        harness = _Harness()
        harness.refund("30.00", "p-1")
        self.assertEqual(harness.local().status, PaymentStatus.PARTIALLY_REFUNDED)
        harness.refund("45.00", "p-2")
        self.assertEqual(harness.local().status, PaymentStatus.PARTIALLY_REFUNDED)
        last = harness.refund("25.00", "p-3")

        self.assertEqual(harness.local().status, PaymentStatus.REFUNDED)
        self.assertTrue(last.is_full_refund)
        self.assertEqual(
            refunded_total(harness.refunds(), "BDT"),
            CAPTURED,
            "the three partials must sum to exactly the captured amount",
        )
        self.assertEqual(len(harness.refunds()), 3)

    def test_each_refund_appends_its_own_ledger_transaction(self):
        harness = _Harness()
        harness.refund("30.00", "led-1")
        harness.refund("70.00", "led-2")
        types = [t.type for t in harness.store.transactions]
        self.assertEqual(
            types, [TransactionType.PARTIAL_REFUND, TransactionType.REFUND]
        )
        self.assertEqual(
            sum(t.amount.amount for t in harness.store.transactions), Decimal("100.00")
        )

    def test_each_refund_produces_its_own_audit_trail(self):
        harness = _Harness()
        harness.refund("30.00", "aud-1")
        harness.refund("20.00", "aud-2")
        refund_audits = [
            a for a in harness.store.audit_events if a.action is AuditAction.REFUNDED
        ]
        self.assertEqual(len(refund_audits), 2)
        self.assertEqual(
            [dict(a.details)["amount"] for a in refund_audits],
            [str(money("30.00")), str(money("20.00"))],
        )
        self.assertEqual(
            dict(refund_audits[1].details)["refunded_total"],
            str(money("50.00")),
            "the second audit records the running total, not just its own amount",
        )

    def test_state_changes_only_via_the_state_machine(self):
        harness = _Harness()
        harness.refund("100.00", "sm-1")
        transitions = [
            (a.previous_state, a.current_state)
            for a in harness.store.audit_events
            if a.action is AuditAction.STATE_TRANSITION
        ]
        self.assertEqual(
            transitions,
            [
                (PaymentStatus.COMPLETED.value, PaymentStatus.REFUND_PENDING.value),
                (PaymentStatus.REFUND_PENDING.value, PaymentStatus.REFUNDED.value),
            ],
            "the payment must pass through REFUND_PENDING, never jump",
        )


class OverRefundTests(unittest.TestCase):
    def test_single_request_over_refund_is_rejected(self):
        harness = _Harness()
        with self.assertRaises(RefundCeilingExceeded) as caught:
            harness.refund("100.01", "over-1")
        self.assertEqual(caught.exception.captured, CAPTURED)
        self.assertEqual(caught.exception.headroom, CAPTURED)
        self.assertEqual(harness.refunds(), [], "nothing persisted")
        self.assertEqual(harness.local().status, PaymentStatus.COMPLETED)

    def test_over_refund_after_a_partial_is_rejected(self):
        harness = _Harness()
        harness.refund("60.00", "ok-1")
        with self.assertRaises(RefundCeilingExceeded) as caught:
            harness.refund("50.00", "over-2")
        self.assertEqual(caught.exception.already_refunded, money("60.00"))
        self.assertEqual(caught.exception.headroom, money("40.00"))
        self.assertEqual(len(harness.refunds()), 1)

    def test_a_failed_refund_does_not_permanently_block_headroom(self):
        harness = _Harness()
        harness.refund("40.00", "ok-2")
        # Mark it failed, as a provider rejection would.
        stored = harness.refunds()[0]
        from dataclasses import replace

        harness.store.refunds[stored.refund_id] = replace(
            stored, status=RefundStatus.FAILED
        )
        # The full amount is refundable again.
        self.assertEqual(refund_headroom(CAPTURED, harness.refunds()), CAPTURED)

    def test_exact_ceiling_is_allowed(self):
        harness = _Harness()
        harness.refund("99.99", "edge-1")
        outcome = harness.refund("0.01", "edge-2")
        self.assertTrue(outcome.is_full_refund)
        self.assertEqual(refunded_total(harness.refunds(), "BDT"), CAPTURED)

    def test_concurrent_partial_refunds_can_never_over_refund(self):
        """Two concurrent 60.00 refunds against a 100.00 capture."""
        harness = _Harness()
        results: list = []
        errors: list = []
        barrier = threading.Barrier(2)

        def attempt(key: str):
            barrier.wait()
            try:
                results.append(harness.refund("60.00", key))
            except Exception as exc:  # noqa: BLE001 - asserted below
                errors.append(exc)

        threads = [
            threading.Thread(target=attempt, args=("race-a",)),
            threading.Thread(target=attempt, args=("race-b",)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)

        self.assertEqual(len(results), 1, "exactly one refund may succeed")
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], RefundCeilingExceeded)
        self.assertEqual(
            refunded_total(harness.refunds(), "BDT"),
            money("60.00"),
            "the total refunded must never exceed the captured amount",
        )
        self.assertLessEqual(refunded_total(harness.refunds(), "BDT"), CAPTURED)

    def test_many_concurrent_refunds_never_exceed_the_capture(self):
        harness = _Harness()
        barrier = threading.Barrier(5)
        errors: list = []

        def attempt(n: int):
            barrier.wait()
            try:
                harness.refund("30.00", f"many-{n}")
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=attempt, args=(n,)) for n in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)

        total = refunded_total(harness.refunds(), "BDT")
        self.assertLessEqual(total, CAPTURED, f"over-refunded: {total}")
        self.assertEqual(total, money("90.00"), "three 30.00 refunds fit; two do not")
        self.assertEqual(len(errors), 2)


class IdempotencyTests(unittest.TestCase):
    def test_key_reuse_returns_the_original_refund(self):
        harness = _Harness()
        first = harness.refund("30.00", "idem-1")
        second = harness.refund("30.00", "idem-1")
        self.assertTrue(second.replayed)
        self.assertEqual(second.refund.refund_id, first.refund.refund_id)
        self.assertEqual(len(harness.refunds()), 1, "no duplicate refund row")

    def test_key_reuse_does_not_call_the_provider_again(self):
        harness = _Harness()
        harness.refund("30.00", "idem-2")
        calls = {"n": 0}
        original = harness.provider.refund

        def counted(payment, amount):
            calls["n"] += 1
            return original(payment, amount)

        harness.provider.refund = counted
        harness.refund("30.00", "idem-2")
        self.assertEqual(calls["n"], 0)

    def test_key_reuse_does_not_move_state_again(self):
        harness = _Harness()
        harness.refund("30.00", "idem-3")
        status_after_first = harness.local().status
        harness.refund("30.00", "idem-3")
        self.assertEqual(harness.local().status, status_after_first)
        transitions = [
            a
            for a in harness.store.audit_events
            if a.action is AuditAction.STATE_TRANSITION
        ]
        self.assertEqual(len(transitions), 2, "one REFUND_PENDING + one settle")

    def test_different_keys_create_different_refunds(self):
        harness = _Harness()
        first = harness.refund("30.00", "idem-4a")
        second = harness.refund("30.00", "idem-4b")
        self.assertNotEqual(first.refund.refund_id, second.refund.refund_id)
        self.assertEqual(len(harness.refunds()), 2)


class ProviderFailureTests(unittest.TestCase):
    def test_provider_failure_leaves_no_refund_and_no_state_change(self):
        harness = _Harness(mode=SimulationMode.PROVIDER_ERROR)
        with self.assertRaises(MockProviderError):
            harness.refund("30.00", "fail-1")
        self.assertEqual(harness.refunds(), [])
        self.assertEqual(
            harness.local().status,
            PaymentStatus.COMPLETED,
            "a failed provider call must not leave the payment in REFUND_PENDING",
        )

    def test_scenario_failed_refund_reports_the_provider_error(self):
        result = scenario_failed_refund()
        self.assertEqual(result.error_code, "INTERNAL")
        self.assertEqual(result.status, PaymentStatus.COMPLETED)

    def test_scenario_partial_refund_is_partially_refunded_at_the_provider(self):
        result = scenario_partial_refund()
        self.assertEqual(len(result.refunds), 1)
        self.assertEqual(result.refunds[0].amount, money("30.00"))


class RefundReconciliationTests(unittest.TestCase):
    """Task 14 §6: reconciliation scanning includes stuck REFUND_PENDING."""

    def test_refund_pending_is_in_the_reconciliation_scan_set(self):
        self.assertIn(PaymentStatus.REFUND_PENDING, DEFAULT_SCAN_STATUSES)

    def test_a_stuck_refund_pending_payment_is_found_and_reconciled(self):
        harness = _Harness()
        # Simulate a crash after REFUND_PENDING but before the provider answered.
        from dataclasses import replace

        stuck = replace(
            harness.local(),
            status=PaymentStatus.REFUND_PENDING,
            previous_status=PaymentStatus.COMPLETED,
            updated_at=utcnow() - timedelta(hours=2),
        )
        harness.store.payments[stuck.payment_id] = stuck

        # The provider did perform the refund, so it reports REFUNDED.
        harness.provider.refund(stuck, CAPTURED)

        engine = ReconciliationEngine(
            uow_factory=lambda: FakeUnitOfWork(harness.store),
            provider=harness.provider,
            config=ReconciliationConfig(stale_after=timedelta(minutes=15)),
        )
        candidates = engine.scan()
        self.assertEqual([p.payment_id for p in candidates], [stuck.payment_id])

        outcome = engine.reconcile_payment(candidates[0])
        self.assertTrue(outcome.repaired)
        self.assertEqual(harness.local().status, PaymentStatus.REFUNDED)


if __name__ == "__main__":
    unittest.main()
