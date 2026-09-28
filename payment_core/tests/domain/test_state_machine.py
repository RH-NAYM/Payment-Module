"""Tests for the payment state machine (Task 04).

Covers the acceptance criteria:
- every explicitly valid transition succeeds,
- a representative (and exhaustive) set of invalid transitions raise,
- terminal states reject further transitions,
- no way exists in the state machine module to set status without
  ``transition(...)``.
"""

from __future__ import annotations

import dataclasses
import unittest
from dataclasses import FrozenInstanceError
from decimal import Decimal
from uuid import uuid4

from payment_core.domain import (
    ALL_STATES,
    TRANSITIONS,
    InvalidStateTransitionError,
    Payment,
    PaymentStateMachine,
    PaymentStatus,
)
from payment_core.domain.enums import AuditAction
from payment_core.money import Money


def make_payment(status: PaymentStatus) -> Payment:
    """Build a minimal valid immutable Payment in the given state."""
    return Payment(
        payment_id=uuid4(),
        merchant_id=uuid4(),
        amount=Money(Decimal("25.50"), "BDT"),
        status=status,
    )


class StatePresenceTest(unittest.TestCase):
    REQUIRED_13 = {
        "CREATED",
        "INITIATED",
        "PENDING",
        "AUTHORIZED",
        "CAPTURED",
        "COMPLETED",
        "FAILED",
        "CANCELLED",
        "EXPIRED",
        "REFUND_PENDING",
        "PARTIALLY_REFUNDED",
        "REFUNDED",
        "DISPUTED",
    }

    def test_all_13_states_are_represented(self) -> None:
        actual = {s.value for s in PaymentStatus}
        self.assertEqual(actual, self.REQUIRED_13)


class TransitionTableConsistencyTest(unittest.TestCase):
    def test_table_covers_exactly_all_states(self) -> None:
        # Every state has exactly one row and no undocumented states exist.
        self.assertEqual(set(TRANSITIONS.keys()), set(PaymentStatus))
        self.assertEqual(set(TRANSITIONS.keys()), set(ALL_STATES))

    def test_targets_are_known_and_never_self(self) -> None:
        for _src, targets in TRANSITIONS.items():
            self.assertIsInstance(targets, frozenset)
            for t in targets:
                self.assertIn(t, PaymentStatus)
            self.assertNotIn(_src, targets)

    def test_values_are_immutable_frozensets(self) -> None:
        for src, targets in TRANSITIONS.items():
            self.assertIsInstance(targets, frozenset, src)


class ValidTransitionTest(unittest.TestCase):
    """Every explicitly valid transition must succeed."""

    def test_every_explicitly_valid_transition_succeeds(self) -> None:
        sm = PaymentStateMachine()
        for source, targets in TRANSITIONS.items():
            for target in targets:
                with self.subTest(source=source, target=target):
                    self.assertTrue(sm.can_transition(source, target))
                    p = make_payment(source)
                    result = sm.transition(p, target, reason="derived", actor="tester")
                    self.assertEqual(result.status, target)
                    self.assertEqual(result.previous_status, source)
                    self.assertEqual(result.payment_id, p.payment_id)


class InvalidTransitionTest(unittest.TestCase):
    """Every transition NOT in the explicit table must raise."""

    def test_every_invalid_transition_raises(self) -> None:
        sm = PaymentStateMachine()
        for source in PaymentStatus:
            allowed = TRANSITIONS[source]
            illegal_targets = set(PaymentStatus) - allowed - {source}
            for target in illegal_targets:
                with self.subTest(source=source, target=target):
                    self.assertFalse(sm.can_transition(source, target))
                    with self.assertRaises(InvalidStateTransitionError):
                        sm.transition(make_payment(source), target)

    def test_terminal_states_reject_further_transitions(self) -> None:
        sm = PaymentStateMachine()
        for terminal in (
            PaymentStatus.REFUNDED,
            PaymentStatus.CANCELLED,
            PaymentStatus.EXPIRED,
            PaymentStatus.FAILED,
        ):
            self.assertTrue(sm.is_terminal(terminal))
            self.assertEqual(TRANSITIONS[terminal], frozenset())
            p = make_payment(terminal)
            for target in set(PaymentStatus) - {terminal}:
                with self.assertRaises(InvalidStateTransitionError, msg=f"{terminal} -> {target}"):
                    sm.transition(p, target)

    def test_representative_invalid_transitions(self) -> None:
        sm = PaymentStateMachine()
        cases = [
            (PaymentStatus.CREATED, PaymentStatus.COMPLETED),
            (PaymentStatus.PENDING, PaymentStatus.REFUNDED),
            (PaymentStatus.AUTHORIZED, PaymentStatus.PARTIALLY_REFUNDED),
            (PaymentStatus.COMPLETED, PaymentStatus.CAPTURED),
            (PaymentStatus.REFUNDED, PaymentStatus.COMPLETED),
            (PaymentStatus.CANCELLED, PaymentStatus.EXPIRED),
        ]
        for current, target in cases:
            with self.subTest(current=current, target=target):
                with self.assertRaises(InvalidStateTransitionError):
                    sm.transition(make_payment(current), target)


class TransitionSemanticsTest(unittest.TestCase):
    def test_transition_does_not_mutate_original(self) -> None:
        sm = PaymentStateMachine()
        p = make_payment(PaymentStatus.CREATED)
        before_id = p.payment_id
        sm.transition(p, PaymentStatus.INITIATED)
        self.assertEqual(p.status, PaymentStatus.CREATED)
        self.assertEqual(p.payment_id, before_id)

    def test_transition_appends_audit_event(self) -> None:
        sm = PaymentStateMachine()
        p = make_payment(PaymentStatus.COMPLETED)
        result = sm.transition(
            p, PaymentStatus.REFUND_PENDING, reason="customer refund", actor="ops"
        )
        self.assertEqual(len(result.audit_events), len(p.audit_events) + 1)
        evt = result.audit_events[-1]
        self.assertEqual(evt.action, AuditAction.STATE_TRANSITION)
        self.assertEqual(evt.entity_type, "Payment")
        self.assertEqual(evt.entity_id, p.payment_id)
        self.assertEqual(evt.previous_state, PaymentStatus.COMPLETED.value)
        self.assertEqual(evt.current_state, PaymentStatus.REFUND_PENDING.value)
        self.assertEqual(evt.actor_id, "ops")
        self.assertEqual(evt.details.get("reason"), "customer refund")

    def test_transition_stamps_updated_at(self) -> None:
        sm = PaymentStateMachine()
        p = make_payment(PaymentStatus.PENDING)
        result = sm.transition(p, PaymentStatus.AUTHORIZED)
        self.assertIsNotNone(result.updated_at)

    def test_transition_rejects_non_enum_target(self) -> None:
        sm = PaymentStateMachine()
        with self.assertRaises(TypeError):
            sm.transition(make_payment(PaymentStatus.CREATED), "COMPLETED")  # type: ignore[arg-type]

    def test_transition_rejects_non_enum_current(self) -> None:
        sm = PaymentStateMachine()
        bad = dataclasses.replace(
            make_payment(PaymentStatus.CREATED),
            status="COMPLETED",  # type: ignore[arg-type]
        )
        with self.assertRaises(TypeError):
            sm.transition(bad, PaymentStatus.COMPLETED)

    def test_can_transition_returns_false_for_non_enum(self) -> None:
        sm = PaymentStateMachine()
        self.assertFalse(sm.can_transition("CREATED", PaymentStatus.INITIATED))  # type: ignore[arg-type]  # deliberately wrong: the rejection is the test
        self.assertFalse(sm.can_transition(PaymentStatus.CREATED, "INITIATED"))  # type: ignore[arg-type]  # deliberately wrong: the rejection is the test

    def test_no_status_setter_exists(self) -> None:
        # The state machine is the ONLY way to change status: the entity exposes
        # no public setter and is frozen, so direct mutation is impossible.
        self.assertFalse(hasattr(Payment, "set_status"))
        p = make_payment(PaymentStatus.PENDING)
        with self.assertRaises(FrozenInstanceError):
            p.status = PaymentStatus.COMPLETED  # type: ignore[misc]

    def test_transition_rejects_self_transition(self) -> None:
        sm = PaymentStateMachine()
        with self.assertRaises(InvalidStateTransitionError):
            sm.transition(make_payment(PaymentStatus.PENDING), PaymentStatus.PENDING)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
