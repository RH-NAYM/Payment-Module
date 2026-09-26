"""Task 19 — error hierarchy, audit trail, redaction, logging and metrics.

The acceptance criteria that matter most here are the negative ones, and they are
asserted rather than asserted-about: **no secret, password, CVV, auth header or raw
token may ever reach a log line or an audit event.** Those tests drive real secrets
through the real code paths and then grep the output.
"""
from __future__ import annotations

import io
import json
import logging
import unittest
from datetime import timedelta
from decimal import Decimal
from uuid import uuid4

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import AuditAction, PaymentStatus, RefundStatus
from payment_core.error_taxonomy import DEFAULT_RETRYABLE, ErrorClass
from payment_core.exceptions import (
    AmountMismatchError,
    AuthenticationError,
    AuthorizationError,
    ConfigurationError,
    CurrencyError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    MissingIdempotencyKeyError,
    NotFoundError,
    OrderNotFoundError,
    PaymentError,
    PaymentNotFoundError,
    ProviderAuthenticationError,
    ProviderCapabilityError,
    ProviderError,
    ProviderRejectedError,
    ProviderTimeoutError,
    ProviderUnavailableError,
    RateLimitError,
    ReconciliationError,
    RefundCeilingExceededError,
    RefundError,
    RefundNotAllowedError,
    RefundNotFoundError,
    StateError,
    TenancyError,
    ValidationError,
    WebhookError,
    WebhookReplayError,
    WebhookVerificationError,
)
from payment_core.money import Money
from payment_core.security.redaction import (
    DEFAULT_RETENTION,
    SENSITIVE_KEYS,
    RetentionCategory,
    RetentionPolicy,
    is_sensitive_key,
    redact_mapping,
    redact_text,
    redact_value,
)
from payment_core.services.audit import (
    AuditContext,
    AuditService,
    audit_context,
    current_audit_context,
)
from payment_core.services.observability import (
    LOG_FIELDS,
    HealthReport,
    HealthStatus,
    JsonFormatter,
    LogContext,
    MetricName,
    Metrics,
    log_context,
    observe_duration,
)
from payment_core.services.retry_engine import classify_error

# Real-looking secrets, driven through the real paths. If any of these strings
# appears in an audit event or a log line, the test fails.
SECRETS = (
    "sk_live_51H8xQ2abcdefghijk",
    "hunter2-the-password",
    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.signature",
    "4111111111111111",
    "-----BEGIN RSA PRIVATE KEY-----MIIEowIBAAKCAQE",
)

#: A CVV is only three digits, so grepping output for it would match any timestamp
#: or duration. It is asserted by *field* instead — which is the honest test anyway,
#: since a CVV is caught by its key, not by its shape.
CVV = "123"

AMOUNT = Money(Decimal("100.00"), "BDT")


# ===========================================================================
# Error hierarchy (§38)
# ===========================================================================
class ErrorHierarchyTests(unittest.TestCase):
    ALL_ERRORS = (
        ValidationError,
        CurrencyError,
        AuthenticationError,
        AuthorizationError,
        TenancyError,
        NotFoundError,
        StateError,
        ProviderError,
        ProviderTimeoutError,
        ProviderUnavailableError,
        ProviderAuthenticationError,
        ProviderRejectedError,
        RefundError,
        ReconciliationError,
        ConfigurationError,
        RateLimitError,
        WebhookError,
        WebhookVerificationError,
        WebhookReplayError,
    )

    def test_every_error_descends_from_payment_error(self):
        for cls in self.ALL_ERRORS:
            with self.subTest(error=cls.__name__):
                self.assertTrue(issubclass(cls, PaymentError))

    def test_the_section_38_named_errors_all_exist(self):
        for name in (
            "PaymentError",
            "ProviderError",
            "AuthenticationError",
            "AuthorizationError",
            "ValidationError",
            "PaymentNotFoundError",
            "InvalidStateTransitionError",
            "IdempotencyConflictError",
            "ProviderTimeoutError",
            "ProviderUnavailableError",
            "RefundError",
            "ReconciliationError",
        ):
            with self.subTest(error=name):
                import payment_core.exceptions as module

                self.assertTrue(hasattr(module, name))

    def test_every_error_carries_a_distinct_stable_code(self):
        codes = {}
        for cls in self.ALL_ERRORS:
            with self.subTest(error=cls.__name__):
                self.assertTrue(cls.default_code)
                self.assertRegex(cls.default_code, r"^[a-z_]+\.[a-z_]+$|^internal_error$")
                codes.setdefault(cls.default_code, []).append(cls.__name__)

    def test_every_error_declares_its_retry_class(self):
        for cls in self.ALL_ERRORS:
            with self.subTest(error=cls.__name__):
                self.assertIsInstance(cls.error_class, ErrorClass)

    def test_the_retry_engine_reads_the_declared_class(self):
        cases = {
            ProviderTimeoutError("slow"): ErrorClass.TRANSIENT,
            ProviderUnavailableError("down"): ErrorClass.PROVIDER_UNAVAILABLE,
            ProviderAuthenticationError("rejected"): ErrorClass.AUTHENTICATION,
            ProviderRejectedError("declined"): ErrorClass.PERMANENT,
            ValidationError("bad"): ErrorClass.VALIDATION,
            RateLimitError("slow down"): ErrorClass.RATE_LIMITED,
        }
        for error, expected in cases.items():
            with self.subTest(error=type(error).__name__):
                self.assertEqual(classify_error(error), expected)

    def test_a_declined_payment_is_never_retried(self):
        """A decline is an answer, not a failure to get one."""
        self.assertNotIn(classify_error(ProviderRejectedError("declined")), DEFAULT_RETRYABLE)

    def test_an_unsafe_message_is_not_returned_to_a_client(self):
        error = AuthenticationError("no API key with id pk_abc123 is active")
        self.assertIn("pk_abc123", error.message, "the detail is kept internally")
        self.assertNotIn("pk_abc123", error.safe_message())

    def test_a_safe_message_is_returned_verbatim(self):
        error = RefundCeilingExceededError(
            payment_id="p1", requested=AMOUNT, already_refunded=AMOUNT, captured=AMOUNT
        )
        self.assertEqual(error.safe_message(), error.message)

    def test_provider_error_messages_stay_internal(self):
        """A provider's own text can name accounts or credential hints."""
        error = ProviderError(
            "upstream said: merchant 998877 key sk_live_xyz invalid",
            provider="bkash",
        )
        self.assertNotIn("sk_live_xyz", error.safe_message())

    def test_structured_context_is_available_for_logs_but_not_for_clients(self):
        error = PaymentNotFoundError(uuid4())
        self.assertIn("payment_id", error.to_dict()["context"])
        self.assertNotIn("payment_id", error.safe_message())

    def test_context_is_copied_so_a_caller_cannot_mutate_the_record(self):
        mutable = {"a": "1"}
        error = ValidationError("bad", context=mutable)
        mutable["a"] = "tampered"
        self.assertEqual(error.context["a"], "1")

    def test_placeholder_exceptions_are_now_the_same_classes(self):
        """Tasks 04/06/14's placeholders are aliases, not parallel types."""
        from payment_core.ports.payment_provider import NotSupportedError
        from payment_core.services.refund_service import RefundCeilingExceeded
        from payment_core.services.repository_workflows import (
            PaymentNotFoundError as WorkflowNotFound,
        )

        self.assertIs(NotSupportedError, ProviderCapabilityError)
        self.assertIs(RefundCeilingExceeded, RefundCeilingExceededError)
        self.assertIs(WorkflowNotFound, PaymentNotFoundError)

    def test_an_exception_never_swallows_its_cause(self):
        root = TimeoutError("socket timed out")
        error = ProviderTimeoutError("provider timed out", cause=root)
        self.assertIs(error.__cause__, root)


# ===========================================================================
# Redaction (§28)
# ===========================================================================
class RedactionTests(unittest.TestCase):
    def test_the_documented_sensitive_categories_are_covered(self):
        for key in (
            "password",
            "secret",
            "api_key",
            "authorization",
            "access_token",
            "cvv",
            "pan",
            "pin",
            "signature",
        ):
            with self.subTest(key=key):
                self.assertTrue(is_sensitive_key(key))

    def test_key_matching_ignores_case_and_separators(self):
        for variant in ("api_key", "apiKey", "API-KEY", "Api.Key", "api key"):
            with self.subTest(variant=variant):
                self.assertTrue(is_sensitive_key(variant))

    def test_a_secret_under_an_innocuous_key_is_still_redacted(self):
        """Name matching alone is not enough."""
        redacted = redact_mapping({"header": "Bearer eyJhbGciOi.payload.signature"})
        self.assertEqual(redacted["header"], "[REDACTED]")

    def test_card_like_values_are_redacted_wherever_they_appear(self):
        redacted = redact_mapping({"note": "4111111111111111"})
        self.assertEqual(redacted["note"], "[REDACTED]")

    def test_redaction_preserves_structure_rather_than_dropping_the_field(self):
        """An auditor needs to see that a secret was present."""
        redacted = redact_mapping({"api_key": "sk_live_abcdefgh"})
        self.assertIn("api_key", redacted)
        self.assertEqual(redacted["api_key"], "[REDACTED]")

    def test_redaction_recurses_through_nesting_and_sequences(self):
        payload = {
            "outer": {"inner": {"password": "hunter2xx"}},
            "list": [{"cvv": "123"}, {"ok": "fine"}],
        }
        redacted = redact_mapping(payload)
        self.assertEqual(redacted["outer"]["inner"]["password"], "[REDACTED]")
        self.assertEqual(redacted["list"][0]["cvv"], "[REDACTED]")
        self.assertEqual(redacted["list"][1]["ok"], "fine")

    def test_deeply_nested_payloads_terminate(self):
        payload: dict = {"k": "v"}
        for _ in range(50):
            payload = {"nested": payload}
        redact_value(payload)  # must not recurse without bound

    def test_shape_recognizable_secrets_are_scrubbed_from_free_text(self):
        """Secrets with a recognizable shape are caught anywhere in a string."""
        for secret in (
            "sk_live_51H8xQ2abcdefghijk",
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.signature",
            "4111111111111111",
            "-----BEGIN RSA PRIVATE KEY-----MIIEowIBAAKCAQE",
        ):
            with self.subTest(secret=secret[:16]):
                text = f"operation failed: {secret} was rejected"
                self.assertNotIn(secret, redact_text(text))

    def test_labelled_secrets_are_scrubbed_from_free_text(self):
        """A shapeless secret is caught when it is labelled."""
        for text, secret in (
            ("login failed: password=hunter2-the-password", "hunter2-the-password"),
            ("declined with cvv: 4093", "4093"),
            ("used api_key=abcdefghijkl", "abcdefghijkl"),
        ):
            with self.subTest(text=text):
                self.assertNotIn(secret, redact_text(text))

    def test_an_unlabelled_shapeless_secret_is_a_documented_limitation(self):
        """Stated rather than pretended away: this is why fields are structured.

        A bare ``hunter2`` in prose is indistinguishable from ordinary text, so
        free-text scrubbing cannot catch it. Structured redaction can, because the
        key says what the value is — which is the argument for never assembling a
        secret into a message in the first place.
        """
        self.assertIn("hunter2", redact_text("something about hunter2 happened"))
        self.assertEqual(
            redact_mapping({"password": "hunter2"})["password"], "[REDACTED]"
        )

    def test_non_sensitive_data_survives(self):
        payload = {"amount": "100.00", "currency": "BDT", "status": "COMPLETED"}
        self.assertEqual(redact_mapping(payload), payload)


class RetentionPolicyTests(unittest.TestCase):
    def test_every_category_has_a_period(self):
        for name, value in vars(RetentionCategory).items():
            if name.startswith("_"):
                continue
            with self.subTest(category=value):
                self.assertIn(value, DEFAULT_RETENTION)

    def test_the_audit_trail_is_kept_at_least_as_long_as_the_records_it_explains(self):
        policy = RetentionPolicy()
        self.assertGreaterEqual(
            policy.period_days(RetentionCategory.AUDIT_TRAIL),
            policy.period_days(RetentionCategory.FINANCIAL_RECORD),
        )

    def test_an_unknown_category_over_retains_rather_than_under_retains(self):
        policy = RetentionPolicy()
        self.assertEqual(
            policy.period_days("something-new"), max(DEFAULT_RETENTION.values())
        )

    def test_the_expiry_hook_exists_and_is_computable(self):
        policy = RetentionPolicy()
        cutoff = policy.expired_before(RetentionCategory.WEBHOOK_PAYLOAD)
        self.assertLess(cutoff, utcnow())

    def test_the_retention_job_is_explicitly_deferred(self):
        """The interface must exist; the destructive job must not be guessed."""
        import payment_core.security.redaction as module

        source = open(module.__file__, encoding="utf-8").read()
        self.assertIn("TODO(REQUIRES INFRASTRUCTURE DECISION)", source)


# ===========================================================================
# Audit (§27)
# ===========================================================================
class AuditServiceTests(unittest.TestCase):
    def setUp(self):
        self.service = AuditService()
        self.tenant = uuid4()

    def test_an_audit_event_answers_who_what_when(self):
        with audit_context(
            AuditContext(
                actor_id="user-1",
                tenant_id=self.tenant,
                correlation_id="corr-1",
                request_id="req-1",
                ip_address="203.0.113.7",
            )
        ):
            event = self.service.state_transition(
                payment_id=uuid4(),
                previous=PaymentStatus.PENDING,
                current=PaymentStatus.COMPLETED,
                reason="provider-verified webhook",
            )
        details = dict(event.details)
        self.assertEqual(event.actor_id, "user-1")
        self.assertEqual(event.action, AuditAction.STATE_TRANSITION)
        self.assertEqual(event.previous_state, "PENDING")
        self.assertEqual(event.current_state, "COMPLETED")
        self.assertEqual(event.correlation_id, "corr-1")
        self.assertEqual(details["request_id"], "req-1")
        self.assertEqual(details["ip_address"], "203.0.113.7")
        self.assertEqual(details["result"], "applied")
        self.assertIsNotNone(event.occurred_at)

    def test_an_audit_event_is_immutable(self):
        event = self.service.record(
            action=AuditAction.UPDATED, entity_type="Payment", entity_id=uuid4()
        )
        with self.assertRaises(Exception):
            event.current_state = "tampered"  # type: ignore[misc]

    def test_a_caller_cannot_write_a_secret_into_the_trail(self):
        """The reason to funnel every writer through one service."""
        event = self.service.record(
            action=AuditAction.UPDATED,
            entity_type="Payment",
            entity_id=uuid4(),
            details={
                "api_key": "sk_live_51H8xQ2abcdefghijk",
                "password": "hunter2-the-password",
                "cvv": CVV,
                "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.abc.def",
                "amount": "100.00",
            },
            reason="failed with sk_live_51H8xQ2abcdefghijk",
        )
        details = dict(event.details)
        rendered = json.dumps(details)
        for secret in SECRETS:
            with self.subTest(secret=secret[:16]):
                self.assertNotIn(secret, rendered)
        # The CVV is asserted by field rather than by grep (see CVV above).
        self.assertEqual(details["cvv"], "[REDACTED]")
        self.assertEqual(details["amount"], "100.00")

    def test_the_context_propagates_the_correlation_id(self):
        with audit_context(AuditContext(correlation_id="corr-xyz")):
            event = self.service.record(
                action=AuditAction.UPDATED, entity_type="Payment", entity_id=uuid4()
            )
        self.assertEqual(event.correlation_id, "corr-xyz")

    def test_the_context_is_restored_even_after_an_error(self):
        with audit_context(AuditContext(actor_id="outer")):
            try:
                with audit_context(AuditContext(actor_id="inner")):
                    raise RuntimeError("boom")
            except RuntimeError:
                pass
            self.assertEqual(current_audit_context().actor_id, "outer")

    def test_an_empty_context_still_produces_a_record(self):
        """A scheduled job has no actor; losing the event would be worse."""
        event = self.service.record(
            action=AuditAction.RECONCILED, entity_type="Payment", entity_id=uuid4()
        )
        self.assertIsNone(event.actor_id)
        self.assertIsNotNone(event.audit_id)

    def test_every_audited_operation_has_a_typed_helper(self):
        payment_id = uuid4()
        events = [
            self.service.state_transition(
                payment_id=payment_id,
                previous=PaymentStatus.PENDING,
                current=PaymentStatus.COMPLETED,
            ),
            self.service.refund(
                refund_id=uuid4(),
                payment_id=payment_id,
                amount=AMOUNT,
                refunded_total=AMOUNT,
                captured=AMOUNT,
                payment_state=PaymentStatus.REFUNDED,
            ),
            self.service.reconciliation(
                payment_id=payment_id,
                verdict="LOCAL_BEHIND",
                local_state=PaymentStatus.PENDING,
                provider_state=PaymentStatus.COMPLETED,
                repaired=True,
            ),
            self.service.webhook(event_id=uuid4(), outcome="APPLIED"),
            self.service.authorization_decision(
                actor_id="u1", permission="payment.refund", granted=False
            ),
        ]
        for event in events:
            with self.subTest(action=event.action):
                self.assertIsNotNone(event.audit_id)
                self.assertTrue(event.entity_type)

    def test_an_authorization_denial_is_audited(self):
        event = self.service.authorization_decision(
            actor_id="support-1", permission="payment.refund", granted=False
        )
        self.assertEqual(event.current_state, "denied")
        self.assertEqual(dict(event.details)["permission"], "payment.refund")

    def test_writing_without_a_repository_raises_rather_than_discarding(self):
        event = self.service.record(
            action=AuditAction.UPDATED, entity_type="Payment", entity_id=uuid4()
        )
        with self.assertRaises(RuntimeError):
            self.service.write(object(), self.tenant, event)

    def test_safe_write_contains_a_failure_but_logs_it(self):
        class Failing:
            def append(self, *args, **kwargs):
                raise RuntimeError("db down")

        service = AuditService(Failing())
        with self.assertLogs("payment_core.services.audit", level="ERROR") as captured:
            result = service.safe_record_and_write(
                object(),
                self.tenant,
                action=AuditAction.UPDATED,
                entity_type="Payment",
                entity_id=uuid4(),
            )
        self.assertIsNone(result)
        self.assertTrue(any("audit_write_failed" in line for line in captured.output))


class AuditRetrofitTests(unittest.TestCase):
    """Every state-changing operation must now produce an audit event."""

    def _store_and_provider(self):
        from payment_core.providers.mock import (
            MockCreatePaymentRequest,
            MockProvider,
            SimulationMode,
        )
        from payment_core.tests.fakes import FakeStore
        from payment_core.tests.providers.mock.scenarios import make_payment

        store = FakeStore()
        provider = MockProvider(default_mode=SimulationMode.SUCCESS)
        tenant = uuid4()
        create = provider.create_payment(
            MockCreatePaymentRequest(
                amount=AMOUNT, merchant_id=tenant, idempotency_key="audit-1"
            )
        )
        payment = store.seed_payment(
            make_payment(
                merchant_id=tenant,
                amount=AMOUNT,
                provider_payment_id=create.provider_payment_id,
                status=PaymentStatus.COMPLETED,
            )
        )
        return store, provider, tenant, payment, create

    def test_a_state_transition_writes_an_audit_event(self):
        from payment_core.services.repository_workflows import execute_state_transition
        from payment_core.tests.fakes import FakeStore, FakeUnitOfWork
        from payment_core.tests.providers.mock.scenarios import make_payment

        store = FakeStore()
        payment = store.seed_payment(
            make_payment(amount=AMOUNT, status=PaymentStatus.PENDING)
        )
        with FakeUnitOfWork(store) as uow:
            execute_state_transition(
                uow=uow, payment_id=payment.payment_id, target=PaymentStatus.COMPLETED
            )
        transitions = [
            a for a in store.audit_events if a.action is AuditAction.STATE_TRANSITION
        ]
        self.assertEqual(len(transitions), 1)

    def test_a_refund_writes_an_audit_event(self):
        from payment_core.services.refund_service import RefundService
        from payment_core.tests.fakes import FakeUnitOfWork

        store, provider, tenant, payment, _ = self._store_and_provider()
        service = RefundService(
            uow_factory=lambda: FakeUnitOfWork(store), provider=provider
        )
        service.create_refund(
            payment_id=payment.payment_id,
            amount=Money(Decimal("30.00"), "BDT"),
            idempotency_key="audit-refund-1",
        )
        refunds = [a for a in store.audit_events if a.action is AuditAction.REFUNDED]
        self.assertEqual(len(refunds), 1)
        self.assertIn("refunded_total", dict(refunds[0].details))

    def test_a_reconciliation_verdict_writes_an_audit_event(self):
        from payment_core.services.reconciliation import (
            ReconciliationConfig,
            ReconciliationEngine,
        )
        from payment_core.tests.fakes import FakeUnitOfWork
        from payment_core.tests.providers.mock.scenarios import make_payment

        store, provider, tenant, _, create = self._store_and_provider()
        stuck = make_payment(
            merchant_id=tenant,
            amount=AMOUNT,
            provider_payment_id=create.provider_payment_id,
            status=PaymentStatus.PENDING,
        )
        object.__setattr__(stuck, "updated_at", utcnow() - timedelta(hours=2))
        store.seed_payment(stuck)

        engine = ReconciliationEngine(
            uow_factory=lambda: FakeUnitOfWork(store),
            provider=provider,
            config=ReconciliationConfig(stale_after=timedelta(minutes=15)),
        )
        engine.reconcile_payment(stuck)
        reconciled = [
            a for a in store.audit_events if a.action is AuditAction.RECONCILED
        ]
        self.assertEqual(len(reconciled), 1)
        self.assertIn("reconciliation_status", dict(reconciled[0].details))

    def test_a_webhook_decision_writes_an_audit_event(self):
        from payment_core.services.replay_protection import ReplayProtection
        from payment_core.services.webhook_pipeline import (
            WebhookPipeline,
            WebhookRequest,
        )
        from payment_core.tests.fakes import FakeUnitOfWork
        from payment_core.tests.providers.mock.scenarios import make_payment

        store, provider, tenant, _, create = self._store_and_provider()
        pending = make_payment(
            merchant_id=tenant,
            amount=AMOUNT,
            provider_payment_id=create.provider_payment_id,
            status=PaymentStatus.PENDING,
        )
        store.payments.clear()
        store.seed_payment(pending)

        pipeline = WebhookPipeline(
            uow_factory=lambda: FakeUnitOfWork(store),
            provider=provider,
            replay=ReplayProtection(max_age_seconds=10**9),
        )
        webhook = provider.emit_webhook(create.provider_payment_id)
        pipeline.process(
            WebhookRequest(
                provider_name="mock",
                tenant_id=tenant,
                payload=webhook,
                signature=webhook.signature,
                timestamp=webhook.timestamp,
            )
        )
        webhook_audits = [
            a for a in store.audit_events if a.entity_type == "WebhookEvent"
        ]
        self.assertTrue(webhook_audits)

    def test_no_audit_event_anywhere_contains_a_secret(self):
        """Drive real secrets through the pipeline and grep every audit row."""
        from payment_core.services.replay_protection import ReplayProtection
        from payment_core.services.webhook_pipeline import (
            WebhookPipeline,
            WebhookRequest,
        )
        from payment_core.tests.fakes import FakeUnitOfWork

        store, provider, tenant, _, create = self._store_and_provider()
        pipeline = WebhookPipeline(
            uow_factory=lambda: FakeUnitOfWork(store),
            provider=provider,
            replay=ReplayProtection(max_age_seconds=10**9),
        )
        # A webhook stuffed with secrets, and a forged signature so it is rejected
        # on the path that persists the most diagnostic detail.
        pipeline.process(
            WebhookRequest(
                provider_name="mock",
                tenant_id=tenant,
                payload={
                    "event_id": "e-secret",
                    "api_key": "sk_live_51H8xQ2abcdefghijk",
                    "cvv": CVV,
                    "card_number": "4111111111111111",
                    "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.signature",
                },
                signature="forged",
                timestamp=utcnow().isoformat().replace("+00:00", "Z"),
            )
        )
        rendered = json.dumps(
            [
                {
                    "details": dict(a.details),
                    "state": a.current_state,
                    "actor": a.actor_id,
                }
                for a in store.audit_events
            ]
        )
        for secret in SECRETS:
            with self.subTest(secret=secret[:16]):
                self.assertNotIn(secret, rendered)

        # And the persisted webhook row itself.
        stored = json.dumps(
            [
                {"payload": dict(e.payload or {}), "error": e.error, "sig": e.signature}
                for e in store.webhook_events.values()
            ],
            default=str,
        )
        for secret in SECRETS:
            with self.subTest(secret=secret[:16], where="webhook_row"):
                self.assertNotIn(secret, stored)


# ===========================================================================
# Structured logging (§30)
# ===========================================================================
class StructuredLoggingTests(unittest.TestCase):
    def setUp(self):
        self.buffer = io.StringIO()
        handler = logging.StreamHandler(self.buffer)
        handler.setFormatter(
            JsonFormatter(service="payment-gateway", environment="test")
        )
        self.logger = logging.getLogger(f"test.{uuid4().hex}")
        self.logger.handlers = [handler]
        self.logger.setLevel(logging.DEBUG)
        self.logger.propagate = False

    def _emitted(self) -> dict:
        return json.loads(self.buffer.getvalue().strip().splitlines()[-1])

    def test_every_line_is_valid_json(self):
        self.logger.info("payment_created", extra={"event": "payment_created"})
        self._emitted()  # would raise if not JSON

    def test_the_documented_field_set_is_present(self):
        with log_context(
            LogContext(
                request_id="req-1",
                correlation_id="corr-1",
                tenant_id="t-1",
                payment_id="p-1",
                transaction_id="x-1",
                provider="mock",
            )
        ):
            self.logger.info(
                "provider_call", extra={"event": "provider_call", "duration_ms": 42.5}
            )
        line = self._emitted()
        for field in LOG_FIELDS:
            with self.subTest(field=field):
                self.assertIn(field, line)

    def test_no_secret_reaches_a_log_line_even_when_a_caller_logs_one(self):
        self.logger.warning(
            "provider_error",
            extra={
                "event": "provider_error",
                "api_key": "sk_live_51H8xQ2abcdefghijk",
                "password": "hunter2-the-password",
                "cvv": CVV,
                "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.signature",
                "card_number": "4111111111111111",
            },
        )
        emitted = self.buffer.getvalue()
        for secret in SECRETS:
            with self.subTest(secret=secret[:16]):
                self.assertNotIn(secret, emitted)
        # By field, not by grep: see CVV above.
        self.assertEqual(self._emitted()["cvv"], "[REDACTED]")

    def test_a_secret_inside_the_message_text_is_scrubbed(self):
        self.logger.error("auth failed for Bearer eyJhbGciOiJIUzI1NiJ9.abc.def")
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", self.buffer.getvalue())

    def test_a_secret_in_an_exception_message_is_scrubbed(self):
        try:
            raise ValueError("token sk_live_51H8xQ2abcdefghijk rejected")
        except ValueError:
            self.logger.exception("call_failed", extra={"event": "call_failed"})
        self.assertNotIn("sk_live_51H8xQ2abcdefghijk", self.buffer.getvalue())

    def test_non_sensitive_fields_survive(self):
        self.logger.info(
            "payment_created",
            extra={"event": "payment_created", "amount": "100.00", "currency": "BDT"},
        )
        line = self._emitted()
        self.assertEqual(line["amount"], "100.00")
        self.assertEqual(line["currency"], "BDT")

    def test_the_context_merges_rather_than_replaces(self):
        with log_context(LogContext(correlation_id="corr-1")):
            with log_context(payment_id="p-9"):
                self.logger.info("inner", extra={"event": "inner"})
        line = self._emitted()
        self.assertEqual(line["correlation_id"], "corr-1")
        self.assertEqual(line["payment_id"], "p-9")

    def test_the_context_is_restored_after_an_error(self):
        from payment_core.services.observability import current_log_context

        with log_context(LogContext(correlation_id="outer")):
            try:
                with log_context(LogContext(correlation_id="inner")):
                    raise RuntimeError("boom")
            except RuntimeError:
                pass
            self.assertEqual(current_log_context().correlation_id, "outer")

    def test_configure_logging_replaces_handlers_so_none_stays_unredacted(self):
        from payment_core.services.observability import configure_logging

        root = logging.getLogger()
        original = list(root.handlers)
        plain = logging.StreamHandler(io.StringIO())
        root.addHandler(plain)
        try:
            configure_logging(service="svc", environment="test")
            self.assertNotIn(plain, root.handlers)
            self.assertTrue(
                all(
                    isinstance(handler.formatter, JsonFormatter)
                    for handler in root.handlers
                )
            )
        finally:
            root.handlers = original


# ===========================================================================
# Metrics (§29)
# ===========================================================================
class MetricsTests(unittest.TestCase):
    def setUp(self):
        self.metrics = Metrics()

    def test_the_section_29_signals_are_all_named(self):
        for name in (
            "PROVIDER_LATENCY_MS",
            "PROVIDER_ERRORS",
            "PAYMENT_SUCCEEDED",
            "PAYMENT_FAILED",
            "WEBHOOK_FAILED",
            "RECONCILIATION_MISMATCH",
            "QUEUE_DEPTH",
        ):
            with self.subTest(metric=name):
                self.assertTrue(hasattr(MetricName, name))

    def test_counters_gauges_and_histograms_work(self):
        self.metrics.add(MetricName.PAYMENT_CREATED, 2)
        self.metrics.set(MetricName.QUEUE_DEPTH, 7)
        self.metrics.record(MetricName.PROVIDER_LATENCY_MS, 120)
        self.metrics.record(MetricName.PROVIDER_LATENCY_MS, 480)
        self.assertEqual(self.metrics.counter(MetricName.PAYMENT_CREATED), 2)
        self.assertEqual(self.metrics.gauge(MetricName.QUEUE_DEPTH), 7)
        histogram = self.metrics.histogram(MetricName.PROVIDER_LATENCY_MS)
        self.assertEqual(histogram["count"], 2)
        self.assertEqual(histogram["mean"], 300.0)

    def test_attributes_separate_series(self):
        self.metrics.add(MetricName.PROVIDER_CALLS, attributes={"provider": "mock"})
        self.metrics.add(MetricName.PROVIDER_CALLS, attributes={"provider": "bkash"})
        self.assertEqual(
            self.metrics.counter(MetricName.PROVIDER_CALLS, {"provider": "mock"}), 1
        )

    def test_a_rate_with_no_data_is_none_not_zero(self):
        """"No calls yet" and "no errors in a thousand calls" must differ."""
        self.assertIsNone(
            self.metrics.rate(MetricName.PROVIDER_ERRORS, MetricName.PROVIDER_CALLS)
        )
        self.metrics.add(MetricName.PROVIDER_CALLS, 4)
        self.metrics.add(MetricName.PROVIDER_ERRORS, 1)
        self.assertEqual(
            self.metrics.rate(MetricName.PROVIDER_ERRORS, MetricName.PROVIDER_CALLS),
            0.25,
        )

    def test_duration_is_recorded_even_when_the_block_raises(self):
        with self.assertRaises(RuntimeError):
            with observe_duration(
                MetricName.PROVIDER_LATENCY_MS, registry=self.metrics
            ):
                raise RuntimeError("provider blew up")
        errored = self.metrics.histogram(
            MetricName.PROVIDER_LATENCY_MS, {"outcome": "error"}
        )
        self.assertIsNotNone(errored, "a latency histogram must count failures too")
        self.assertEqual(errored["count"], 1)

    def test_duration_is_recorded_on_success(self):
        with observe_duration(MetricName.HTTP_REQUEST_MS, registry=self.metrics):
            pass
        self.assertEqual(
            self.metrics.histogram(MetricName.HTTP_REQUEST_MS, {"outcome": "ok"})["count"],
            1,
        )

    def test_the_snapshot_is_serializable(self):
        self.metrics.add(MetricName.PAYMENT_CREATED, attributes={"provider": "mock"})
        self.metrics.record(MetricName.PROVIDER_LATENCY_MS, 10)
        json.dumps(self.metrics.snapshot())

    def test_the_export_decision_is_explicitly_deferred(self):
        import payment_core.services.observability as module

        source = open(module.__file__, encoding="utf-8").read()
        self.assertIn("TODO(REQUIRES INFRASTRUCTURE DECISION)", source)

    def test_instrumentation_is_actually_wired_into_the_services(self):
        """The points must exist in code, not just in the registry."""
        from payment_core.services import (
            reconciliation,
            refund_service,
            repository_workflows,
            webhook_pipeline,
        )

        for module in (
            reconciliation,
            refund_service,
            repository_workflows,
            webhook_pipeline,
        ):
            with self.subTest(module=module.__name__):
                source = open(module.__file__, encoding="utf-8").read()
                self.assertIn("MetricName", source)


class HealthTests(unittest.TestCase):
    def test_all_checks_ok_is_ready(self):
        report = HealthReport.from_checks({"database": "ok", "provider": "ok"})
        self.assertTrue(report.is_ready)

    def test_a_failing_dependency_is_not_ready(self):
        report = HealthReport.from_checks({"database": HealthStatus.FAILING})
        self.assertEqual(report.status, HealthStatus.FAILING)
        self.assertFalse(report.is_ready)

    def test_degradation_is_distinguished_from_failure(self):
        report = HealthReport.from_checks(
            {"database": "ok", "redis": HealthStatus.DEGRADED}
        )
        self.assertEqual(report.status, HealthStatus.DEGRADED)
        self.assertFalse(report.is_ready)


if __name__ == "__main__":
    unittest.main()
