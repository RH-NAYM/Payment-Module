"""Task 12 — webhook pipeline tests (master spec §13/§14).

Driven by the Task 11 ``MockProvider`` and its §57 scenarios, these prove the
acceptance criteria:

* every §13 stage exists as a distinct, independently callable step;
* replay protection rejects a resent webhook (same event id) and a stale one;
* a webhook never transitions state on its own authority — the provider is asked;
* the duplicate delivery ends as ``DUPLICATE_IGNORED`` with no second transition;
* genuine faults route into retry / dead-letter rather than being swallowed.
"""
from __future__ import annotations

import unittest
from dataclasses import replace
from datetime import timedelta
from decimal import Decimal
from uuid import uuid4

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import AuditAction, PaymentStatus, WebhookEventStatus
from payment_core.money import Money
from payment_core.providers.mock import (
    MockCreatePaymentRequest,
    MockProvider,
    MockProviderTimeoutError,
    ProviderStatus,
    SimulationMode,
)
from payment_core.services.replay_protection import (
    ReplayProtection,
    StaleWebhookError,
    WebhookSignatureError,
)
from payment_core.services.retry_engine import ErrorClass, RetryEngine, RetryPolicy
from payment_core.services.webhook_pipeline import (
    SENSITIVE_PAYLOAD_KEYS,
    WebhookIntent,
    WebhookPipeline,
    WebhookRejection,
    WebhookRequest,
    payload_hash,
    redact_payload,
)
from payment_core.tests.fakes import (
    FakeStore,
    FakeUnitOfWork,
    InMemoryIdempotencyService,
)
from payment_core.tests.providers.mock.scenarios import (
    make_payment,
    scenario_delayed_webhook,
    scenario_duplicate_webhook,
    scenario_provider_success_webhook_lost,
)

AMOUNT = Money(Decimal("100.00"), "BDT")


def _now_iso(offset_seconds: int = 0) -> str:
    return (utcnow() + timedelta(seconds=offset_seconds)).isoformat().replace(
        "+00:00", "Z"
    )


class _Harness:
    """A provider + local store wired to a pipeline, as an endpoint would be."""

    def __init__(
        self,
        *,
        mode: SimulationMode = SimulationMode.SUCCESS,
        local_status: PaymentStatus = PaymentStatus.PENDING,
        queue=None,
        retry_engine: RetryEngine | None = None,
        idempotency: InMemoryIdempotencyService | None = None,
    ) -> None:
        self.provider = MockProvider(default_mode=mode)
        self.tenant_id = uuid4()
        create = self.provider.create_payment(
            MockCreatePaymentRequest(
                amount=AMOUNT,
                merchant_id=self.tenant_id,
                idempotency_key="harness-1",
                mode=mode,
            )
        )
        self.provider_payment_id = create.provider_payment_id
        self.store = FakeStore()
        self.payment = self.store.seed_payment(
            make_payment(
                merchant_id=self.tenant_id,
                amount=AMOUNT,
                provider_payment_id=create.provider_payment_id,
                status=local_status,
            )
        )
        # Freshness is checked against the webhook's own timestamp; the mock
        # signs a fixed timestamp, so the window is widened for the test clock.
        self.pipeline = WebhookPipeline(
            uow_factory=lambda: FakeUnitOfWork(self.store),
            provider=self.provider,
            idempotency=idempotency,
            replay=ReplayProtection(max_age_seconds=10**9),
            retry_engine=retry_engine,
            queue=queue,
        )

    def deliver(self, event_type: str = "payment.completed") -> WebhookRequest:
        webhook = self.provider.emit_webhook(self.provider_payment_id, event_type)
        self.last_webhook = webhook
        return WebhookRequest(
            provider_name=self.provider.NAME,
            tenant_id=self.tenant_id,
            payload=webhook,
            signature=webhook.signature,
            timestamp=webhook.timestamp,
            provider_id=uuid4(),
        )

    def local(self):
        return self.store.payments[self.payment.payment_id]


class PayloadSafetyTests(unittest.TestCase):
    def test_sensitive_keys_are_redacted_and_never_persisted(self):
        payload = {
            "provider_payment_id": "p_1",
            "cvv": "123",
            "card_number": "4111111111111111",
            "nested": {"api_key": "sk_live_x", "amount": "100.00"},
            "items": [{"pan": "5555444433332222"}],
        }
        redacted = redact_payload(payload)
        self.assertEqual(redacted["cvv"], "[REDACTED]")
        self.assertEqual(redacted["card_number"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["api_key"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["amount"], "100.00")
        self.assertEqual(redacted["items"][0]["pan"], "[REDACTED]")
        self.assertNotIn("4111111111111111", str(redacted))
        self.assertNotIn("sk_live_x", str(redacted))

    def test_card_and_credential_keys_are_on_the_default_deny_list(self):
        for key in ("cvv", "pan", "card_number", "track2", "api_key", "access_token"):
            with self.subTest(key=key):
                self.assertIn(key, SENSITIVE_PAYLOAD_KEYS)

    def test_non_mapping_payload_is_hashed_but_not_retained(self):
        self.assertIsNone(redact_payload("raw=body&cvv=123"))
        self.assertEqual(len(payload_hash("raw=body")), 64)

    def test_payload_hash_is_stable_and_order_independent(self):
        self.assertEqual(payload_hash({"a": 1, "b": 2}), payload_hash({"b": 2, "a": 1}))


class StageTests(unittest.TestCase):
    """Every §13 stage is a distinct, independently testable step."""

    def setUp(self):
        self.harness = _Harness()
        self.pipeline = self.harness.pipeline

    def test_validate_request_rejects_missing_signature(self):
        request = replace(self.harness.deliver(), signature=None)
        with self.assertRaises(WebhookRejection) as caught:
            self.pipeline.validate_request(request)
        self.assertEqual(caught.exception.status, WebhookEventStatus.REJECTED)
        self.assertIn("signature", str(caught.exception))

    def test_validate_request_rejects_missing_timestamp(self):
        request = replace(self.harness.deliver(), timestamp=None)
        with self.assertRaises(WebhookRejection):
            self.pipeline.validate_request(request)

    def test_validate_request_rejects_empty_body(self):
        request = replace(self.harness.deliver(), payload=None)
        with self.assertRaises(WebhookRejection):
            self.pipeline.validate_request(request)

    def test_validate_request_parses_via_the_provider(self):
        parsed = self.pipeline.validate_request(self.harness.deliver())
        self.assertEqual(parsed.provider_payment_id, self.harness.provider_payment_id)
        self.assertTrue(parsed.event_id)

    def test_validate_signature_accepts_a_genuine_signature(self):
        self.pipeline.validate_signature(self.harness.deliver())  # no raise

    def test_validate_signature_rejects_a_tampered_signature(self):
        request = replace(self.harness.deliver(), signature="deadbeef")
        with self.assertRaises(WebhookRejection):
            self.pipeline.validate_signature(request)

    def test_validate_timestamp_rejects_a_stale_webhook(self):
        pipeline = WebhookPipeline(
            uow_factory=lambda: FakeUnitOfWork(self.harness.store),
            provider=self.harness.provider,
            replay=ReplayProtection(max_age_seconds=60),
        )
        request = replace(self.harness.deliver(), timestamp=_now_iso(-3600))
        with self.assertRaises(WebhookRejection) as caught:
            pipeline.validate_timestamp(request)
        self.assertIn("freshness", str(caught.exception))

    def test_validate_timestamp_rejects_future_clock_skew(self):
        pipeline = WebhookPipeline(
            uow_factory=lambda: FakeUnitOfWork(self.harness.store),
            provider=self.harness.provider,
            replay=ReplayProtection(max_age_seconds=60),
        )
        request = replace(self.harness.deliver(), timestamp=_now_iso(3600))
        with self.assertRaises(WebhookRejection):
            pipeline.validate_timestamp(request)

    def test_validate_timestamp_rejects_an_unparseable_value(self):
        request = replace(self.harness.deliver(), timestamp="not-a-date")
        with self.assertRaises(WebhookRejection):
            self.pipeline.validate_timestamp(request)

    def test_check_replay_requires_an_event_id(self):
        with FakeUnitOfWork(self.harness.store) as uow:
            with self.assertRaises(WebhookRejection):
                self.pipeline.check_replay(uow, None)

    def test_persist_raw_event_stores_hash_and_redacted_copy_only(self):
        request = self.harness.deliver()
        parsed = self.pipeline.validate_request(request)
        with FakeUnitOfWork(self.harness.store) as uow:
            event = self.pipeline.persist_raw_event(
                uow, request, parsed, status=WebhookEventStatus.VALIDATED
            )
            uow.commit()
        stored = self.harness.store.webhook_events[event.event_id]
        self.assertEqual(stored.payload_hash, payload_hash(request.payload))
        self.assertIsNone(stored.signature, "the signature itself is not retained")
        self.assertEqual(stored.status, WebhookEventStatus.VALIDATED)

    def test_verify_with_provider_returns_provider_truth(self):
        verified = self.pipeline.verify_with_provider(self.harness.provider_payment_id)
        self.assertEqual(verified.status, ProviderStatus.COMPLETED)

    def test_queue_processing_is_a_no_op_without_a_queue(self):
        with FakeUnitOfWork(self.harness.store) as uow:
            event = self.pipeline.persist_raw_event(
                uow,
                self.harness.deliver(),
                None,
                status=WebhookEventStatus.RECEIVED,
            )
        self.assertFalse(self.pipeline.queue_processing(event))


class ProviderAuthorityTests(unittest.TestCase):
    """A webhook never causes a transition on the strength of its own body."""

    def test_happy_path_applies_the_provider_verified_transition(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        outcome = harness.pipeline.process(harness.deliver())
        self.assertEqual(outcome.status, WebhookEventStatus.APPLIED)
        self.assertEqual(
            outcome.applied_transition, (PaymentStatus.PENDING, PaymentStatus.COMPLETED)
        )
        self.assertEqual(harness.local().status, PaymentStatus.COMPLETED)
        self.assertTrue(outcome.acknowledged)

    def test_lying_webhook_body_cannot_drive_the_transition(self):
        # The body claims COMPLETED while the provider still says PENDING; the
        # provider's answer wins and the payment is NOT completed.
        harness = _Harness(mode=SimulationMode.PENDING, local_status=PaymentStatus.INITIATED)
        webhook = harness.provider.emit_webhook(harness.provider_payment_id)
        lying = replace(webhook, payload={**dict(webhook.payload), "status": "COMPLETED"})
        request = WebhookRequest(
            provider_name=harness.provider.NAME,
            tenant_id=harness.tenant_id,
            payload=lying,
            signature=webhook.signature,  # signed over the ORIGINAL body
            timestamp=webhook.timestamp,
        )
        outcome = harness.pipeline.process(request)
        self.assertEqual(
            outcome.status,
            WebhookEventStatus.REJECTED,
            "a body that does not match its signature must be rejected",
        )
        self.assertEqual(harness.local().status, PaymentStatus.INITIATED)

    def test_provider_verification_is_what_moves_state(self):
        harness = _Harness(mode=SimulationMode.PENDING, local_status=PaymentStatus.INITIATED)
        first = harness.pipeline.process(harness.deliver("payment.pending"))
        self.assertEqual(first.status, WebhookEventStatus.APPLIED)
        self.assertEqual(harness.local().status, PaymentStatus.PENDING)

        # The provider later settles; a new delivery now carries it to COMPLETED.
        harness.provider.settle(harness.provider_payment_id)
        second = harness.pipeline.process(harness.deliver("payment.completed"))
        self.assertEqual(second.status, WebhookEventStatus.APPLIED)
        self.assertEqual(harness.local().status, PaymentStatus.COMPLETED)

    def test_illegal_target_state_is_rejected_not_forced(self):
        # Local is already a terminal CANCELLED; the provider says COMPLETED.
        harness = _Harness(local_status=PaymentStatus.CANCELLED)
        outcome = harness.pipeline.process(harness.deliver())
        self.assertEqual(outcome.status, WebhookEventStatus.REJECTED)
        self.assertIn("not a legal", outcome.reason)
        self.assertEqual(harness.local().status, PaymentStatus.CANCELLED)

    def test_unknown_provider_payment_is_rejected(self):
        harness = _Harness()
        harness.store.payments.clear()
        outcome = harness.pipeline.process(harness.deliver())
        self.assertEqual(outcome.status, WebhookEventStatus.REJECTED)
        self.assertIn("no local payment", outcome.reason)

    def test_already_in_target_state_is_applied_without_a_transition(self):
        harness = _Harness(local_status=PaymentStatus.COMPLETED)
        outcome = harness.pipeline.process(harness.deliver())
        self.assertEqual(outcome.status, WebhookEventStatus.APPLIED)
        self.assertIsNone(outcome.applied_transition)
        self.assertEqual(harness.local().status, PaymentStatus.COMPLETED)


class ReplayAndDuplicateTests(unittest.TestCase):
    """§57 duplicate-webhook scenario: same event id twice, one transition."""

    def test_scenario_duplicate_webhook_emits_a_stable_event_id(self):
        result = scenario_duplicate_webhook()
        self.assertTrue(result.replayed)
        self.assertEqual(result.webhooks[0].event_id, result.webhooks[1].event_id)

    def test_resent_webhook_is_duplicate_ignored_with_no_second_transition(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        first = harness.pipeline.process(harness.deliver())
        self.assertEqual(first.status, WebhookEventStatus.APPLIED)
        after_first = harness.local()

        second = harness.pipeline.process(harness.deliver())  # same event id
        self.assertEqual(second.status, WebhookEventStatus.DUPLICATE_IGNORED)
        self.assertIsNone(second.applied_transition)
        self.assertEqual(harness.local().status, after_first.status)
        self.assertEqual(
            harness.local().updated_at,
            after_first.updated_at,
            "the duplicate must not touch the payment at all",
        )

    def test_duplicate_does_not_add_a_second_state_transition_audit_row(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)
        harness.pipeline.process(harness.deliver())
        def completions():
            return [
                a
                for a in harness.store.audit_events
                if a.action is AuditAction.STATE_TRANSITION
                and a.entity_type == "Payment"
                and a.current_state == "COMPLETED"
            ]

        transitions = completions()
        harness.pipeline.process(harness.deliver())
        still = completions()
        self.assertEqual(len(transitions), 1)
        self.assertEqual(len(still), 1)

    def test_stale_resend_is_rejected_by_the_freshness_window(self):
        # The mock signs a FIXED timestamp, so a genuinely-signed delivery is
        # already far outside a 60s window — exactly the replay shape §14 blocks.
        # (Re-stamping the timestamp instead would fail at the signature stage,
        # which runs first, and would prove nothing about freshness.)
        harness = _Harness()
        harness.pipeline.replay = ReplayProtection(max_age_seconds=60)
        outcome = harness.pipeline.process(harness.deliver())
        self.assertEqual(outcome.status, WebhookEventStatus.REJECTED)
        self.assertIn("freshness", outcome.reason)

    def test_idempotency_gate_short_circuits_a_concurrent_second_worker(self):
        idem = InMemoryIdempotencyService()
        harness = _Harness(local_status=PaymentStatus.PENDING, idempotency=idem)
        parsed = harness.pipeline.validate_request(harness.deliver())
        # Another worker claimed the event id first.
        self.assertTrue(harness.pipeline.idempotency_check(parsed.event_id))
        self.assertFalse(harness.pipeline.idempotency_check(parsed.event_id))

    def test_rejection_is_always_persisted_for_audit(self):
        harness = _Harness()
        request = replace(harness.deliver(), signature="tampered")
        outcome = harness.pipeline.process(request)
        self.assertEqual(outcome.status, WebhookEventStatus.REJECTED)
        stored = harness.store.webhook_events[outcome.event.event_id]
        self.assertFalse(stored.signature_verified)
        self.assertIn("signature", stored.error)
        self.assertTrue(harness.store.audits_for(outcome.event.event_id))


class QueueAndFaultTests(unittest.TestCase):
    def test_queue_hand_off_stops_at_processing_and_resumes_later(self):
        queued: list = []
        harness = _Harness(local_status=PaymentStatus.PENDING, queue=queued.append)
        request = harness.deliver()
        outcome = harness.pipeline.process(request)
        self.assertEqual(outcome.status, WebhookEventStatus.PROCESSING)
        self.assertEqual(len(queued), 1)
        self.assertEqual(harness.local().status, PaymentStatus.PENDING)

        parsed = harness.provider.parse_webhook(request.payload)
        resumed = harness.pipeline.process_queued(request, queued[0], parsed)
        self.assertEqual(resumed.status, WebhookEventStatus.APPLIED)
        self.assertEqual(harness.local().status, PaymentStatus.COMPLETED)

    def test_transient_provider_fault_is_classified_as_retrying(self):
        harness = _Harness(
            local_status=PaymentStatus.PENDING,
            retry_engine=RetryEngine(
                policy=RetryPolicy(max_attempts=3, jitter_ratio=0.0)
            ),
        )

        def boom(_provider_payment_id):
            raise MockProviderTimeoutError()

        harness.pipeline.verify_with_provider = boom
        outcome = harness.pipeline.process(harness.deliver())
        self.assertEqual(outcome.status, WebhookEventStatus.RETRYING)
        self.assertEqual(outcome.error_class, ErrorClass.TRANSIENT)
        self.assertEqual(harness.local().status, PaymentStatus.PENDING)

    def test_exhausted_attempts_reach_the_dead_letter_status(self):
        harness = _Harness(
            local_status=PaymentStatus.PENDING,
            retry_engine=RetryEngine(
                policy=RetryPolicy(max_attempts=3, jitter_ratio=0.0)
            ),
        )

        def boom(_provider_payment_id):
            raise MockProviderTimeoutError()

        harness.pipeline.verify_with_provider = boom
        outcome = harness.pipeline.process(harness.deliver(), attempt=3)
        self.assertEqual(outcome.status, WebhookEventStatus.DEAD_LETTERED)
        self.assertTrue(outcome.retry.exhausted)

    def test_unclassifiable_fault_is_failed_not_retried(self):
        harness = _Harness(local_status=PaymentStatus.PENDING)

        def boom(_provider_payment_id):
            raise Exception("something we have never seen")

        harness.pipeline.verify_with_provider = boom
        outcome = harness.pipeline.process(harness.deliver())
        self.assertEqual(outcome.status, WebhookEventStatus.FAILED)
        self.assertEqual(outcome.error_class, ErrorClass.UNKNOWN)

    def test_every_pipeline_status_from_section_13_is_representable(self):
        for name in (
            "RECEIVED",
            "VALIDATED",
            "PROCESSING",
            "APPLIED",
            "REJECTED",
            "DUPLICATE_IGNORED",
            "FAILED",
            "RETRYING",
            "DEAD_LETTERED",
        ):
            with self.subTest(status=name):
                self.assertTrue(hasattr(WebhookEventStatus, name))


class DelayedAndLostWebhookTests(unittest.TestCase):
    """§57 delayed-webhook and provider-success-webhook-lost scenarios."""

    def test_delayed_webhook_still_resolves_the_payment(self):
        result = scenario_delayed_webhook()
        self.assertEqual(result.status, PaymentStatus.COMPLETED)

    def test_delayed_delivery_through_the_pipeline_applies_once(self):
        harness = _Harness(local_status=PaymentStatus.INITIATED)
        outcome = harness.pipeline.process(harness.deliver())
        self.assertEqual(outcome.status, WebhookEventStatus.APPLIED)
        self.assertEqual(
            outcome.applied_transition,
            (PaymentStatus.INITIATED, PaymentStatus.COMPLETED),
        )

    def test_webhook_lost_leaves_local_behind_until_reconciliation(self):
        # Task 13 repairs this; here we only assert the pipeline is not the cure —
        # the scenario recovers by POLLING the provider, not by a webhook.
        result = scenario_provider_success_webhook_lost()
        self.assertEqual(result.status, PaymentStatus.COMPLETED)

    def test_intent_is_resolved_from_the_event_type_without_provider_branching(self):
        harness = _Harness()
        self.assertIs(
            harness.pipeline.intent_resolver("payment.completed"), WebhookIntent.PAYMENT
        )
        self.assertIs(
            harness.pipeline.intent_resolver("refund.succeeded"), WebhookIntent.REFUND
        )
        self.assertIs(harness.pipeline.intent_resolver("account.updated"), WebhookIntent.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
