"""Task 13 — reconciliation engine tests (master spec §16, §12).

Proves the acceptance criteria:

* the §57 ``scenario_reconciliation_repair()`` fixture is used and passes;
* a clean match is recorded and changes nothing;
* a resolvable mismatch (local behind the provider) is auto-repaired through the
  state machine, with both a ``ReconciliationRecord`` and an ``AuditEvent``;
* an amount mismatch is **flagged for manual review, never auto-resolved**;
* reconciliation racing a live webhook produces neither a lost nor a duplicated
  state transition;
* the module has no Celery/ARQ/HTTP dependency.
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
    ReconciliationStatus,
    WebhookEventStatus,
)
from payment_core.money import Money
from payment_core.providers.mock import (
    MockCreatePaymentRequest,
    MockProvider,
    MockProviderError,
    MockProviderTimeoutError,
    SimulationMode,
)
from payment_core.services.reconciliation import (
    DEFAULT_SCAN_STATUSES,
    MismatchKind,
    ProviderView,
    ReconciliationConfig,
    ReconciliationEngine,
    run_reconciliation_batch,
)
from payment_core.services.replay_protection import ReplayProtection
from payment_core.services.webhook_pipeline import WebhookPipeline, WebhookRequest
from payment_core.tests.fakes import FakeStore, FakeUnitOfWork
from payment_core.tests.providers.mock.scenarios import (
    make_payment,
    scenario_reconciliation_repair,
)

AMOUNT = Money(Decimal("100.00"), "BDT")
LONG_AGO = utcnow() - timedelta(days=1)


class _Harness:
    """A provider-backed payment plus a local store that may be out of date."""

    def __init__(
        self,
        *,
        mode: SimulationMode = SimulationMode.SUCCESS,
        local_status: PaymentStatus = PaymentStatus.PENDING,
        local_amount: Money = AMOUNT,
        config: ReconciliationConfig | None = None,
    ) -> None:
        self.provider = MockProvider(default_mode=mode)
        self.tenant_id = uuid4()
        create = self.provider.create_payment(
            MockCreatePaymentRequest(
                amount=AMOUNT,
                merchant_id=self.tenant_id,
                idempotency_key="recon-1",
                mode=mode,
            )
        )
        self.provider_payment_id = create.provider_payment_id
        self.store = FakeStore()
        payment = make_payment(
            merchant_id=self.tenant_id,
            amount=local_amount,
            provider_payment_id=create.provider_payment_id,
            status=local_status,
        )
        # Age the row so it is inside the stale window.
        object.__setattr__(payment, "created_at", LONG_AGO)
        object.__setattr__(payment, "updated_at", LONG_AGO)
        self.payment = self.store.seed_payment(payment)
        self.engine = ReconciliationEngine(
            uow_factory=lambda: FakeUnitOfWork(self.store),
            provider=self.provider,
            config=config or ReconciliationConfig(stale_after=timedelta(minutes=15)),
        )

    def local(self):
        return self.store.payments[self.payment.payment_id]

    def records(self):
        return list(self.store.reconciliations.values())

    def recon_audits(self):
        return [
            a
            for a in self.store.audit_events
            if "reconciliation_status" in dict(a.details)
        ]


class ScenarioTests(unittest.TestCase):
    def test_task_11_reconciliation_repair_scenario_passes(self):
        result = scenario_reconciliation_repair()
        self.assertTrue(result.repaired, "the §57 fixture must detect the mismatch")
        self.assertIsNotNone(result.provider_transaction_id)


class ConfigTests(unittest.TestCase):
    def test_only_non_terminal_states_are_scanned(self):
        terminal = {
            PaymentStatus.REFUNDED,
            PaymentStatus.CANCELLED,
            PaymentStatus.EXPIRED,
            PaymentStatus.FAILED,
        }
        self.assertFalse(terminal & set(DEFAULT_SCAN_STATUSES))

    def test_refund_pending_is_scanned_task_14_extension(self):
        self.assertIn(PaymentStatus.REFUND_PENDING, DEFAULT_SCAN_STATUSES)

    def test_config_is_validated(self):
        for kwargs in (
            {"stale_after": timedelta(seconds=-1)},
            {"batch_limit": 0},
            {"scan_statuses": ()},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises((ValueError, TypeError)):
                    ReconciliationConfig(**kwargs)

    def test_module_has_no_worker_or_http_dependency(self):
        import payment_core.services.reconciliation as module

        source = open(module.__file__, encoding="utf-8").read()
        for forbidden in ("import celery", "import arq", "import requests", "import httpx", "sqlalchemy", "django"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)


class ScanTests(unittest.TestCase):
    def test_stale_non_terminal_payment_is_a_candidate(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        self.assertEqual(
            [p.payment_id for p in harness.engine.scan()], [harness.payment.payment_id]
        )

    def test_fresh_payment_is_not_a_candidate(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        fresh = harness.store.payments[harness.payment.payment_id]
        object.__setattr__(fresh, "updated_at", utcnow())
        self.assertEqual(harness.engine.scan(), [])

    def test_terminal_payment_is_never_a_candidate(self):
        harness = _Harness(local_status=PaymentStatus.CANCELLED)
        self.assertEqual(harness.engine.scan(), [])

    def test_batch_limit_bounds_the_scan(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        for _ in range(5):
            extra = make_payment(
                merchant_id=harness.tenant_id, amount=AMOUNT, status=PaymentStatus.PENDING
            )
            object.__setattr__(extra, "updated_at", LONG_AGO)
            harness.store.seed_payment(extra)
        harness.engine.config = ReconciliationConfig(
            stale_after=timedelta(minutes=15), batch_limit=3
        )
        self.assertEqual(len(harness.engine.scan()), 3)


class ProviderVerificationTests(unittest.TestCase):
    def test_capability_discovery_chooses_the_provider_call(self):
        harness = _Harness()
        view = harness.engine.fetch_provider_view(harness.payment)
        self.assertEqual(view.status, PaymentStatus.COMPLETED)
        self.assertEqual(view.amount, AMOUNT)

    def test_provider_without_reconciliation_capability_still_works(self):
        harness = _Harness()
        harness.provider.SUPPORTED_CAPABILITIES = frozenset(
            c for c in harness.provider.SUPPORTED_CAPABILITIES if c.value != "RECONCILIATION"
        )
        view = harness.engine.fetch_provider_view(harness.payment)
        self.assertEqual(view.status, PaymentStatus.COMPLETED)

    def test_provider_with_neither_capability_is_reported_not_guessed(self):
        harness = _Harness()
        harness.provider.SUPPORTED_CAPABILITIES = frozenset()
        with self.assertRaises(NotImplementedError):
            harness.engine.fetch_provider_view(harness.payment)


class ClassificationTests(unittest.TestCase):
    def setUp(self):
        self.harness = _Harness(local_status=PaymentStatus.PENDING)
        self.payment = self.harness.payment

    def test_equal_states_are_a_match(self):
        kind, _ = self.harness.engine.classify(
            self.payment, ProviderView(status=PaymentStatus.PENDING, amount=AMOUNT)
        )
        self.assertIs(kind, MismatchKind.MATCH)

    def test_local_behind_is_resolvable(self):
        kind, _ = self.harness.engine.classify(
            self.payment, ProviderView(status=PaymentStatus.COMPLETED, amount=AMOUNT)
        )
        self.assertIs(kind, MismatchKind.LOCAL_BEHIND)
        self.assertFalse(kind.requires_manual_review)

    def test_amount_mismatch_outranks_the_status_comparison(self):
        kind, reason = self.harness.engine.classify(
            self.payment,
            ProviderView(status=PaymentStatus.COMPLETED, amount=Money(Decimal("99.00"), "BDT")),
        )
        self.assertIs(kind, MismatchKind.AMOUNT_MISMATCH)
        self.assertTrue(kind.requires_manual_review)
        self.assertIn("human review", reason)

    def test_unreachable_provider_state_requires_review(self):
        terminal = make_payment(
            merchant_id=self.harness.tenant_id, amount=AMOUNT, status=PaymentStatus.CANCELLED
        )
        kind, _ = self.harness.engine.classify(
            terminal, ProviderView(status=PaymentStatus.COMPLETED, amount=AMOUNT)
        )
        self.assertIs(kind, MismatchKind.ILLEGAL_TRANSITION)
        self.assertTrue(kind.requires_manual_review)

    def test_unknown_provider_record_requires_review(self):
        kind, _ = self.harness.engine.classify(self.payment, ProviderView(status=None, raw=None))
        self.assertIs(kind, MismatchKind.PROVIDER_UNKNOWN)

    def test_unmappable_provider_status_requires_review(self):
        kind, _ = self.harness.engine.classify(
            self.payment, ProviderView(status=None, raw=object())
        )
        self.assertIs(kind, MismatchKind.UNMAPPABLE)


class RepairTests(unittest.TestCase):
    def test_clean_match_records_a_verdict_and_changes_nothing(self):
        harness = _Harness(mode=SimulationMode.PENDING, local_status=PaymentStatus.PENDING)
        before = harness.local()
        outcome = harness.engine.reconcile_payment(harness.payment)
        self.assertIs(outcome.kind, MismatchKind.MATCH)
        self.assertFalse(outcome.repaired)
        self.assertEqual(harness.local().status, before.status)
        self.assertEqual(outcome.record.status, ReconciliationStatus.MATCHED)

    def test_resolvable_mismatch_is_repaired_through_the_state_machine(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        outcome = harness.engine.reconcile_payment(harness.payment)
        self.assertIs(outcome.kind, MismatchKind.LOCAL_BEHIND)
        self.assertTrue(outcome.repaired)
        self.assertEqual(harness.local().status, PaymentStatus.COMPLETED)
        # The transition went through the state machine, so it left its own
        # STATE_TRANSITION audit row alongside the reconciliation one.
        self.assertEqual(outcome.payment.previous_status, PaymentStatus.PENDING)

    def test_every_repair_writes_both_a_record_and_an_audit_event(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        outcome = harness.engine.reconcile_payment(harness.payment)
        self.assertIsNotNone(outcome.record)
        self.assertIsNotNone(outcome.audit)
        self.assertEqual(outcome.record.status, ReconciliationStatus.AUTO_RESOLVED)
        self.assertEqual(len(harness.records()), 1)
        self.assertEqual(len(harness.recon_audits()), 1)
        self.assertEqual(
            dict(outcome.audit.details)["to"], PaymentStatus.COMPLETED.value
        )

    def test_amount_mismatch_is_flagged_and_never_auto_resolved(self):
        harness = _Harness(
            local_status=PaymentStatus.PENDING, local_amount=Money(Decimal("42.00"), "BDT")
        )
        outcome = harness.engine.reconcile_payment(harness.payment)
        self.assertIs(outcome.kind, MismatchKind.AMOUNT_MISMATCH)
        self.assertFalse(outcome.repaired)
        self.assertTrue(outcome.flagged_for_review)
        self.assertEqual(outcome.record.status, ReconciliationStatus.UNRESOLVABLE)
        self.assertIsNone(outcome.record.resolved_at, "left open for a human")
        self.assertEqual(
            harness.local().status,
            PaymentStatus.PENDING,
            "an amount mismatch must not move financial state",
        )

    def test_unresolvable_record_is_listed_for_human_review(self):
        harness = _Harness(
            local_status=PaymentStatus.PENDING, local_amount=Money(Decimal("42.00"), "BDT")
        )
        harness.engine.reconcile_payment(harness.payment)
        with FakeUnitOfWork(harness.store) as uow:
            pending = uow.reconciliations.list_unresolved(uow.txn)
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0].status, ReconciliationStatus.UNRESOLVABLE)

    def test_unverified_candidate_is_left_alone_when_provider_is_unreachable(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)

        def boom(_):
            raise MockProviderTimeoutError()

        harness.provider.get_payment = boom
        harness.provider.reconcile_transaction = boom
        outcome = harness.engine.reconcile_payment(harness.payment)
        self.assertIs(outcome.kind, MismatchKind.PROVIDER_UNREACHABLE)
        self.assertFalse(outcome.repaired)
        self.assertEqual(harness.local().status, PaymentStatus.PENDING)
        self.assertEqual(harness.records(), [], "no verdict without verification")

    def test_provider_not_found_is_flagged_not_repaired(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)

        def missing(_):
            raise MockProviderError("gone", code="NOT_FOUND", http_status=404)

        harness.provider.get_payment = missing
        harness.provider.reconcile_transaction = missing
        outcome = harness.engine.reconcile_payment(harness.payment)
        self.assertIs(outcome.kind, MismatchKind.PROVIDER_UNKNOWN)
        self.assertTrue(outcome.flagged_for_review)


class BatchTests(unittest.TestCase):
    def test_batch_reports_each_category(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        report = harness.engine.run_batch()
        self.assertEqual(report.scanned, 1)
        self.assertEqual(len(report.repaired), 1)
        self.assertEqual(report.needs_review, ())

    def test_one_bad_candidate_does_not_abort_the_batch(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        # A second, orphaned payment the provider has never heard of.
        orphan = make_payment(
            merchant_id=harness.tenant_id, amount=AMOUNT, status=PaymentStatus.PENDING
        )
        object.__setattr__(orphan, "updated_at", LONG_AGO)
        harness.store.seed_payment(orphan)

        report = harness.engine.run_batch()
        self.assertEqual(report.scanned, 2)
        self.assertEqual(len(report.outcomes), 2)
        self.assertEqual(len(report.repaired), 1)

    def test_module_level_entry_point_is_a_plain_callable(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        report = run_reconciliation_batch(
            uow_factory=lambda: FakeUnitOfWork(harness.store),
            provider=harness.provider,
            config=ReconciliationConfig(stale_after=timedelta(minutes=15)),
        )
        self.assertEqual(len(report.repaired), 1)
        self.assertEqual(harness.local().status, PaymentStatus.COMPLETED)


class ConcurrencyTests(unittest.TestCase):
    """§12: reconciliation running while a webhook for the same payment arrives."""

    def _webhook_pipeline(self, harness):
        return WebhookPipeline(
            uow_factory=lambda: FakeUnitOfWork(harness.store),
            provider=harness.provider,
            replay=ReplayProtection(max_age_seconds=10**9),
        )

    def _webhook_request(self, harness):
        webhook = harness.provider.emit_webhook(harness.provider_payment_id)
        return WebhookRequest(
            provider_name=harness.provider.NAME,
            tenant_id=harness.tenant_id,
            payload=webhook,
            signature=webhook.signature,
            timestamp=webhook.timestamp,
        )

    def test_repair_racing_a_live_webhook_transitions_exactly_once(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        pipeline = self._webhook_pipeline(harness)
        request = self._webhook_request(harness)

        results: dict[str, object] = {}
        barrier = threading.Barrier(2)

        def reconcile():
            barrier.wait()
            results["recon"] = harness.engine.reconcile_payment(harness.payment)

        def webhook():
            barrier.wait()
            results["hook"] = pipeline.process(request)

        threads = [threading.Thread(target=reconcile), threading.Thread(target=webhook)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)

        # Exactly one PENDING -> COMPLETED *state transition* exists in the
        # audit trail. Filtering on the action matters: a repair also writes a
        # RECONCILED row carrying the same from/to pair as provenance.
        transitions = [
            a
            for a in harness.store.audit_events
            if a.action is AuditAction.STATE_TRANSITION
            and a.entity_type == "Payment"
            and a.current_state == PaymentStatus.COMPLETED.value
            and a.previous_state == PaymentStatus.PENDING.value
        ]
        self.assertEqual(
            len(transitions), 1, "neither a lost nor a duplicated state transition"
        )
        self.assertEqual(harness.local().status, PaymentStatus.COMPLETED)

        # Both paths reported success; the loser recorded a match, not a repair.
        hook = results["hook"]
        recon = results["recon"]
        self.assertIn(
            hook.status, (WebhookEventStatus.APPLIED, WebhookEventStatus.REJECTED)
        )
        self.assertIn(recon.kind, (MismatchKind.LOCAL_BEHIND, MismatchKind.MATCH))
        if recon.kind is MismatchKind.MATCH:
            self.assertFalse(recon.repaired)
            self.assertEqual(recon.record.status, ReconciliationStatus.MATCHED)

    def test_webhook_first_then_reconciliation_records_a_match(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        pipeline = self._webhook_pipeline(harness)
        applied = pipeline.process(self._webhook_request(harness))
        self.assertEqual(applied.status, WebhookEventStatus.APPLIED)

        outcome = harness.engine.reconcile_payment(harness.payment)
        self.assertIs(outcome.kind, MismatchKind.MATCH)
        self.assertFalse(outcome.repaired)
        self.assertEqual(harness.local().status, PaymentStatus.COMPLETED)

    def test_reconciliation_first_then_webhook_applies_nothing_new(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        outcome = harness.engine.reconcile_payment(harness.payment)
        self.assertTrue(outcome.repaired)

        pipeline = self._webhook_pipeline(harness)
        hook = pipeline.process(self._webhook_request(harness))
        self.assertEqual(hook.status, WebhookEventStatus.APPLIED)
        self.assertIsNone(hook.applied_transition, "already in the target state")


if __name__ == "__main__":
    unittest.main()
