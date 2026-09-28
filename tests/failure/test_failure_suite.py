"""Failure-mode test suite (Task 20, §45 failure category).

One class per failure the §45 list names: provider timeout, provider 500,
provider unavailable, Redis unavailable, database failure, worker crash, duplicate
webhook, and partial transaction failure.

The question each test asks is the same, and it is the only question that matters
when something breaks in a payment system: **after the failure, is the ledger still
telling the truth?** Not "did it raise" — a system that loses a payment quietly is
far worse than one that errors loudly. So these tests assert on what was persisted
and on what the local state became, never merely that an exception surfaced.

Driven against ``payment_core`` with the Task 11 ``MockProvider`` and the Task 12
in-memory Unit of Work, because a failure has to be *caused* to be tested and the
mock can be told to time out or return a 500 on demand. The real database
guarantees behind the same flows are proven against PostgreSQL in
``tests/concurrency``.
"""

from __future__ import annotations

import unittest
from datetime import timedelta
from decimal import Decimal
from uuid import uuid4

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import PaymentStatus, WebhookEventStatus
from payment_core.exceptions import ProviderTimeoutError
from payment_core.money import Money
from payment_core.providers.mock import (
    MockCreatePaymentRequest,
    MockProvider,
    MockProviderError,
    MockProviderTimeoutError,
    SimulationMode,
)
from payment_core.services.reconciliation import ReconciliationConfig, ReconciliationEngine
from payment_core.services.replay_protection import ReplayProtection
from payment_core.services.retry_engine import ErrorClass, RetryEngine, RetryPolicy, classify_error
from payment_core.services.webhook_pipeline import WebhookPipeline, WebhookRequest
from payment_core.tests.fakes import FakeStore, FakeUnitOfWork, InMemoryIdempotencyService
from payment_core.tests.providers.mock.scenarios import make_payment

AMOUNT = Money(Decimal("100.00"), "BDT")


class _Fixture:
    """A provider plus a local store, wired as an endpoint or worker would wire them."""

    def __init__(
        self,
        *,
        mode: SimulationMode = SimulationMode.SUCCESS,
        local_status: PaymentStatus = PaymentStatus.PENDING,
        retry_engine: RetryEngine | None = None,
        idempotency: InMemoryIdempotencyService | None = None,
        queue: object = None,
    ) -> None:
        self.provider = MockProvider(default_mode=mode)
        self.tenant_id = uuid4()
        create = self.provider.create_payment(
            MockCreatePaymentRequest(
                amount=AMOUNT,
                merchant_id=self.tenant_id,
                idempotency_key="failure-fixture",
                mode=SimulationMode.SUCCESS,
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
        self.pipeline = WebhookPipeline(
            uow_factory=lambda: FakeUnitOfWork(self.store),
            provider=self.provider,
            idempotency=idempotency,
            # The mock signs a fixed timestamp, so freshness is widened here; staleness
            # itself has dedicated coverage in the Task 12 suite.
            replay=ReplayProtection(max_age_seconds=10**9),
            retry_engine=retry_engine,
            queue=queue,  # type: ignore[arg-type]  # a plain callable sink is enough
        )

    def deliver(self, event_type: str = "payment.completed") -> WebhookRequest:
        webhook = self.provider.emit_webhook(self.provider_payment_id, event_type)
        return WebhookRequest(
            provider_name=self.provider.NAME,
            tenant_id=self.tenant_id,
            payload=webhook,
            signature=webhook.signature,
            timestamp=webhook.timestamp,
            provider_id=uuid4(),
        )

    def break_provider(self, error: BaseException) -> None:
        """Make the provider fail at the point the pipeline actually calls it.

        The pipeline never trusts a webhook body; it re-queries the provider via
        ``verify_with_provider``. Flipping the mock's simulation mode after the
        payment already exists would not affect that read, so the fault is injected
        where the call happens.
        """

        def boom(_provider_payment_id: str) -> None:
            raise error

        self.pipeline.verify_with_provider = boom  # type: ignore[method-assign]

    def local(self):
        return self.store.payments[self.payment.payment_id]


# ===========================================================================
# Provider timeout
# ===========================================================================
class ProviderTimeoutTests(unittest.TestCase):
    """A timeout is the genuinely ambiguous failure: the provider may have taken
    the money anyway. Nothing may be concluded from it."""

    def test_a_timeout_never_becomes_a_failed_payment(self):
        fixture = _Fixture(local_status=PaymentStatus.PENDING)
        request = fixture.deliver()
        fixture.break_provider(MockProviderTimeoutError())

        outcome = fixture.pipeline.process(request)

        # The payment must stay exactly where it was. Marking it FAILED would be a
        # guess, and the guess is wrong every time the provider did charge the card.
        self.assertEqual(fixture.local().status, PaymentStatus.PENDING)
        self.assertNotEqual(outcome.status, WebhookEventStatus.APPLIED)

    def test_a_timeout_is_classified_retryable(self):
        # The §15 taxonomy decides retryability; a timeout must be retryable or a
        # recoverable payment is abandoned.
        self.assertIn(
            classify_error(MockProviderTimeoutError()),
            {ErrorClass.TRANSIENT, ErrorClass.PROVIDER_UNAVAILABLE},
        )
        self.assertIn(
            classify_error(ProviderTimeoutError("bkash create_payment timed out after 30s")),
            {ErrorClass.TRANSIENT, ErrorClass.PROVIDER_UNAVAILABLE},
        )

    def test_a_timed_out_webhook_is_not_acknowledged_so_the_provider_resends(self):
        fixture = _Fixture(
            local_status=PaymentStatus.PENDING,
            retry_engine=RetryEngine(policy=RetryPolicy(max_attempts=3)),
        )
        request = fixture.deliver()
        fixture.break_provider(MockProviderTimeoutError())

        outcome = fixture.pipeline.process(request)

        # Not acknowledging is how the payment gets a second chance: the provider
        # redelivers, or reconciliation picks it up.
        self.assertFalse(outcome.acknowledged)


# ===========================================================================
# Provider 500
# ===========================================================================
class ProviderServerErrorTests(unittest.TestCase):
    """A provider 5xx is the provider's problem, not a verdict on the payment."""

    def test_a_provider_500_leaves_local_state_untouched(self):
        fixture = _Fixture(local_status=PaymentStatus.PENDING)
        request = fixture.deliver()
        fixture.break_provider(MockProviderError("boom", code="INTERNAL", http_status=500))

        fixture.pipeline.process(request)

        self.assertEqual(fixture.local().status, PaymentStatus.PENDING)

    def test_a_provider_500_is_retryable_but_a_400_is_not(self):
        server = MockProviderError("boom", code="INTERNAL", http_status=500)
        client = MockProviderError("bad request", code="VALIDATION", http_status=400)

        self.assertIn(
            classify_error(server),
            {ErrorClass.TRANSIENT, ErrorClass.PROVIDER_UNAVAILABLE},
        )
        # Retrying our own malformed request just repeats the mistake.
        self.assertNotIn(
            classify_error(client),
            {ErrorClass.TRANSIENT, ErrorClass.PROVIDER_UNAVAILABLE},
        )

    def test_a_failing_provider_does_not_persist_a_half_applied_payment(self):
        fixture = _Fixture(local_status=PaymentStatus.PENDING)
        request = fixture.deliver()
        fixture.break_provider(MockProviderError("boom", code="INTERNAL", http_status=500))

        before = len(fixture.store.transactions)
        fixture.pipeline.process(request)

        # No ledger row for money that was never confirmed to move.
        self.assertEqual(len(fixture.store.transactions), before)


# ===========================================================================
# Provider unavailable (circuit breaker)
# ===========================================================================
class ProviderUnavailableTests(unittest.TestCase):
    """When a provider is down, failing fast beats queueing timeouts — but the
    breaker must not trip on our own bad requests."""

    def setUp(self):
        from fastapi_gateway.app.infrastructure.http.client import (
            CircuitBreaker,
            CircuitBreakerOpen,
            CircuitState,
        )

        self.CircuitBreaker = CircuitBreaker
        self.CircuitBreakerOpen = CircuitBreakerOpen
        self.CircuitState = CircuitState

    def test_repeated_unavailability_opens_the_breaker_and_fails_fast(self):
        clock = [0.0]
        breaker = self.CircuitBreaker(
            failure_threshold=3, reset_timeout_seconds=30.0, time_fn=lambda: clock[0]
        )
        for _ in range(3):
            breaker.record_failure("provider.example", MockProviderTimeoutError())

        self.assertEqual(breaker.state("provider.example"), self.CircuitState.OPEN)
        with self.assertRaises(self.CircuitBreakerOpen):
            breaker.before_request("provider.example")

    def test_the_breaker_recovers_through_half_open(self):
        clock = [0.0]
        breaker = self.CircuitBreaker(
            failure_threshold=2, reset_timeout_seconds=30.0, time_fn=lambda: clock[0]
        )
        breaker.record_failure("h", MockProviderTimeoutError())
        breaker.record_failure("h", MockProviderTimeoutError())
        clock[0] = 31.0

        self.assertEqual(breaker.state("h"), self.CircuitState.HALF_OPEN)
        breaker.before_request("h")  # one probe is allowed through
        breaker.record_success("h")
        self.assertEqual(breaker.state("h"), self.CircuitState.CLOSED)

    def test_a_validation_rejection_never_trips_the_breaker(self):
        breaker = self.CircuitBreaker(failure_threshold=2)
        rejection = MockProviderError("bad", code="VALIDATION", http_status=400)

        breaker.record_failure("h", rejection)
        breaker.record_failure("h", rejection)
        breaker.record_failure("h", rejection)

        # Taking a provider offline because we sent it a bad payload would turn our
        # own bug into an outage for every merchant on that provider.
        self.assertEqual(breaker.state("h"), self.CircuitState.CLOSED)


# ===========================================================================
# Redis unavailable
# ===========================================================================
class RedisUnavailableTests(unittest.TestCase):
    """Redis is a cache and a rate-limit counter. It is never the source of truth,
    so losing it must not lose money or admit a duplicate payment."""

    def test_idempotency_does_not_depend_on_redis(self):
        # The authoritative claim is a PostgreSQL unique constraint. The in-memory
        # service models exactly that, and payment_core imports no Redis client at
        # all — proven structurally by scripts/check_dependency_rules.py.
        service = InMemoryIdempotencyService()
        from payment_core.services.idempotent_operations import IdempotentOperation

        first = service.check_or_create(
            key="k-redis",
            scope="payments",
            request_fingerprint="fp",
            operation=IdempotentOperation.CREATE_PAYMENT,
        )
        second = service.check_or_create(
            key="k-redis",
            scope="payments",
            request_fingerprint="fp",
            operation=IdempotentOperation.CREATE_PAYMENT,
        )

        self.assertEqual(first.kind, "new")
        self.assertNotEqual(second.kind, "new")

    def test_the_core_imports_no_cache_client(self):
        import subprocess
        import sys

        # A fresh interpreter, so an already-imported module cannot mask the answer.
        probe = (
            "import payment_core, payment_core.services.webhook_pipeline, "
            "payment_core.services.refund_service, payment_core.security.rate_limit, sys; "
            "bad=[m for m in sys.modules if m.split('.')[0] in ('redis','aioredis','valkey')]; "
            "print('OK' if not bad else 'BAD:'+','.join(bad))"
        )
        proc = subprocess.run(  # noqa: S603  (fixed argv, no untrusted input)
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), "OK")

    def test_an_unreachable_counter_store_allows_the_request_instead_of_500ing(self):
        """The limiter fails OPEN when its backend is gone.

        A Redis outage must degrade rate limiting, not take the payment API down
        with it: failing closed turns a cache incident into a total outage for every
        merchant. The trade-off is that limits are not enforced while the store is
        down, which is why the decision is flagged rather than silent.
        """
        from payment_core.security.rate_limit import (
            EndpointCategory,
            RateLimitBackend,
            RateLimitConfig,
            RateLimiter,
            RequestIdentity,
        )

        class DeadBackend(RateLimitBackend):
            def incr(self, key: str, window_seconds: int) -> tuple[int, int]:
                raise ConnectionError("Redis is unreachable")

        limiter = RateLimiter(backend=DeadBackend(), config=RateLimitConfig())
        decision = limiter.check(
            EndpointCategory.PAYMENT_CREATE,
            RequestIdentity(ip="203.0.113.7", tenant_id=uuid4()),
        )

        self.assertTrue(decision.allowed)
        # Flagged, so an operator can see that limits are currently not applied.
        self.assertTrue(decision.backend_unavailable)

    def test_an_unreachable_counter_store_is_logged_as_a_warning(self):
        import logging

        from payment_core.security.rate_limit import (
            EndpointCategory,
            RateLimitBackend,
            RateLimitConfig,
            RateLimiter,
            RequestIdentity,
        )

        class DeadBackend(RateLimitBackend):
            def incr(self, key: str, window_seconds: int) -> tuple[int, int]:
                raise ConnectionError("Redis is unreachable")

        limiter = RateLimiter(backend=DeadBackend(), config=RateLimitConfig())
        with self.assertLogs("payment_core.security.rate_limit", level=logging.WARNING) as logs:
            limiter.check(
                EndpointCategory.PAYMENT_CREATE,
                RequestIdentity(ip="203.0.113.7", tenant_id=uuid4()),
            )

        # Silence here would mean nobody learns that throttling stopped.
        self.assertTrue(any("rate_limit_backend_unavailable" in line for line in logs.output))

    def test_enforce_does_not_raise_when_the_counter_store_is_down(self):
        """The middleware path: enforce() must not turn an outage into a 429 or a 500."""
        from payment_core.security.rate_limit import (
            EndpointCategory,
            RateLimitBackend,
            RateLimitConfig,
            RateLimiter,
            RequestIdentity,
        )

        class DeadBackend(RateLimitBackend):
            def incr(self, key: str, window_seconds: int) -> tuple[int, int]:
                raise ConnectionError("Redis is unreachable")

        limiter = RateLimiter(backend=DeadBackend(), config=RateLimitConfig())
        decision = limiter.enforce(
            EndpointCategory.PAYMENT_CREATE,
            RequestIdentity(ip="203.0.113.7", tenant_id=uuid4()),
        )
        self.assertTrue(decision.allowed)


# ===========================================================================
# Database failure
# ===========================================================================
class DatabaseFailureTests(unittest.TestCase):
    """A failed commit must leave nothing behind. Half-written financial state is
    the one outcome with no safe interpretation."""

    def test_a_commit_failure_persists_nothing(self):
        store = FakeStore()
        payment = store.seed_payment(
            make_payment(merchant_id=uuid4(), amount=AMOUNT, status=PaymentStatus.PENDING)
        )

        class ExplodingUnitOfWork(FakeUnitOfWork):
            def commit(self) -> None:
                raise RuntimeError("connection reset by peer")

        uow = ExplodingUnitOfWork(store)
        with self.assertRaises(RuntimeError), uow:
            uow.payments.save(
                uow.txn,
                payment.__class__(
                    **{**payment.__dict__, "status": PaymentStatus.COMPLETED},
                ),
            )
            uow.commit()

        # The staged write never reached the store.
        self.assertEqual(store.payments[payment.payment_id].status, PaymentStatus.PENDING)

    def test_a_rollback_discards_every_staged_write_together(self):
        store = FakeStore()
        payment = store.seed_payment(
            make_payment(merchant_id=uuid4(), amount=AMOUNT, status=PaymentStatus.PENDING)
        )
        transactions_before = len(store.transactions)
        audits_before = len(store.audit_events)

        with FakeUnitOfWork(store) as uow:
            uow.payments.save(
                uow.txn,
                payment.__class__(**{**payment.__dict__, "status": PaymentStatus.COMPLETED}),
            )
            uow.rollback()

        # All-or-nothing: the status, the ledger row and the audit event share one
        # transaction, so a rollback cannot leave an audit trail for a change that
        # did not happen.
        self.assertEqual(store.payments[payment.payment_id].status, PaymentStatus.PENDING)
        self.assertEqual(len(store.transactions), transactions_before)
        self.assertEqual(len(store.audit_events), audits_before)

    def test_a_database_failure_mid_webhook_leaves_the_event_unapplied(self):
        fixture = _Fixture(local_status=PaymentStatus.PENDING)
        request = fixture.deliver()

        class ExplodingUnitOfWork(FakeUnitOfWork):
            def commit(self) -> None:
                raise RuntimeError("disk full")

        fixture.pipeline._uow_factory = lambda: ExplodingUnitOfWork(fixture.store)

        try:
            outcome = fixture.pipeline.process(request)
        except RuntimeError:
            outcome = None  # surfacing loudly is an acceptable outcome; silence is not

        self.assertEqual(fixture.local().status, PaymentStatus.PENDING)
        if outcome is not None:
            self.assertNotEqual(outcome.status, WebhookEventStatus.APPLIED)


# ===========================================================================
# Worker crash
# ===========================================================================
class WorkerCrashTests(unittest.TestCase):
    """A worker that dies mid-job must leave the work recoverable by another
    worker, not marked done and not lost."""

    def test_a_queued_event_that_is_never_processed_stays_visible_to_recovery(self):
        queued: list[object] = []
        fixture = _Fixture(local_status=PaymentStatus.PENDING, queue=queued.append)
        request = fixture.deliver()

        fixture.pipeline.process(request)

        # The durable row is what makes a crash survivable: the queue entry is only a
        # nudge, so it must not be the only record that the event arrived.
        self.assertTrue(
            fixture.store.webhook_events,
            "a processed webhook must leave a durable row behind, not only a queue entry",
        )

    def test_a_stuck_payment_is_recovered_by_reconciliation_not_by_the_worker(self):
        """The real answer to a crashed worker: the provider is re-queried."""
        fixture = _Fixture(local_status=PaymentStatus.PENDING)
        # Age the payment past the staleness threshold, as a crash would.
        stale = fixture.payment.__class__(
            **{
                **fixture.payment.__dict__,
                "updated_at": utcnow() - timedelta(hours=2),
                "created_at": utcnow() - timedelta(hours=2),
                "initiated_at": utcnow() - timedelta(hours=2),
            }
        )
        fixture.store.payments[stale.payment_id] = stale

        engine = ReconciliationEngine(
            uow_factory=lambda: FakeUnitOfWork(fixture.store),
            provider=fixture.provider,
            config=ReconciliationConfig(stale_after=timedelta(minutes=30)),
        )
        report = engine.run_batch(tenant_id=fixture.tenant_id)

        # The provider's ledger says COMPLETED, so the repair applies it. This is the
        # recovery path that makes a worker crash survivable rather than terminal.
        self.assertGreaterEqual(len(report.outcomes), 1)
        self.assertEqual(fixture.store.payments[stale.payment_id].status, PaymentStatus.COMPLETED)


# ===========================================================================
# Duplicate webhook
# ===========================================================================
class DuplicateWebhookTests(unittest.TestCase):
    """The same notification twice must apply once. Providers redeliver by design,
    so this is an expected event, not an error."""

    def test_the_same_event_id_is_applied_once_and_then_ignored(self):
        fixture = _Fixture(local_status=PaymentStatus.PENDING)
        request = fixture.deliver()

        first = fixture.pipeline.process(request)
        second = fixture.pipeline.process(request)

        self.assertEqual(first.status, WebhookEventStatus.APPLIED)
        self.assertEqual(second.status, WebhookEventStatus.DUPLICATE_IGNORED)

    def test_a_duplicate_applies_no_second_transition(self):
        fixture = _Fixture(local_status=PaymentStatus.PENDING)
        request = fixture.deliver()

        fixture.pipeline.process(request)
        after_first = fixture.local().status
        second = fixture.pipeline.process(request)

        self.assertEqual(fixture.local().status, after_first)
        self.assertIsNone(second.applied_transition)

    def test_a_duplicate_is_acknowledged_so_the_provider_stops_resending(self):
        fixture = _Fixture(local_status=PaymentStatus.PENDING)
        request = fixture.deliver()
        fixture.pipeline.process(request)

        self.assertTrue(fixture.pipeline.process(request).acknowledged)

    def test_a_duplicate_writes_no_second_ledger_row(self):
        fixture = _Fixture(local_status=PaymentStatus.PENDING)
        request = fixture.deliver()
        fixture.pipeline.process(request)
        after_first = len(fixture.store.transactions)

        fixture.pipeline.process(request)

        # Double-counting money is the whole risk a duplicate carries.
        self.assertEqual(len(fixture.store.transactions), after_first)


# ===========================================================================
# Partial transaction failure
# ===========================================================================
class PartialTransactionFailureTests(unittest.TestCase):
    """A flow that fails part-way must not leave a payment in a state its ledger
    and audit trail disagree with."""

    def test_a_failure_after_the_provider_call_does_not_lose_the_provider_truth(self):
        """The §57 local-DB-failure scenario, as a recovery assertion.

        The provider succeeded and our write failed. The payment is recovered by
        re-reading the provider's ledger — not by assuming the outcome.
        """
        from payment_core.tests.providers.mock.scenarios import (
            scenario_provider_success_local_db_failure,
        )

        result = scenario_provider_success_local_db_failure()

        self.assertEqual(result.status, PaymentStatus.COMPLETED)
        self.assertTrue(result.repaired)

    def test_a_lost_webhook_is_recovered_by_polling_the_provider(self):
        from payment_core.tests.providers.mock.scenarios import (
            scenario_provider_success_webhook_lost,
        )

        result = scenario_provider_success_webhook_lost()

        # The recovered status comes from the provider, so a lost webhook costs
        # latency rather than correctness.
        self.assertEqual(result.status, PaymentStatus.COMPLETED)

    def test_an_amount_mismatch_is_never_auto_resolved(self):
        """The one disagreement software must not settle by itself."""
        fixture = _Fixture(local_status=PaymentStatus.PENDING)
        mismatched = fixture.payment.__class__(
            **{
                **fixture.payment.__dict__,
                "amount": Money(Decimal("250.00"), "BDT"),
                "updated_at": utcnow() - timedelta(hours=2),
                "created_at": utcnow() - timedelta(hours=2),
                "initiated_at": utcnow() - timedelta(hours=2),
            }
        )
        fixture.store.payments[mismatched.payment_id] = mismatched

        engine = ReconciliationEngine(
            uow_factory=lambda: FakeUnitOfWork(fixture.store),
            provider=fixture.provider,
            config=ReconciliationConfig(stale_after=timedelta(minutes=30)),
        )
        engine.run_batch(tenant_id=fixture.tenant_id)

        # The local amount disagrees with the provider's, so the payment must NOT be
        # quietly moved to COMPLETED at either amount — it is flagged for a human.
        self.assertNotEqual(
            fixture.store.payments[mismatched.payment_id].status,
            PaymentStatus.COMPLETED,
        )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
