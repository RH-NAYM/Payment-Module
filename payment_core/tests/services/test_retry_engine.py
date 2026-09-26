"""Task 12 — retry engine tests (master spec §15).

Proves the acceptance criteria: the engine classifies failures onto the §15
taxonomy, retries only the safe-to-retry classes, refuses to repeat an
unprotected money-moving call, and reaches the dead-letter path once the attempt
budget is exhausted.
"""
from __future__ import annotations

import unittest

from payment_core.providers.mock import MockProviderError, MockProviderTimeoutError
from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.retry_engine import (
    DEFAULT_RETRYABLE,
    ErrorClass,
    RetryBudgetExhausted,
    RetryEngine,
    RetryPolicy,
    UnsafeRetryError,
    classify_error,
    register_error_rule,
    retryable_classes,
)

NO_JITTER = RetryPolicy(
    max_attempts=3, base_delay_seconds=1.0, max_delay_seconds=30.0, jitter_ratio=0.0
)


class ClassificationTests(unittest.TestCase):
    def test_every_taxonomy_member_from_section_15_exists(self):
        self.assertEqual(
            {c.value for c in ErrorClass},
            {
                "TRANSIENT",
                "PERMANENT",
                "AUTHENTICATION",
                "RATE_LIMITED",
                "PROVIDER_UNAVAILABLE",
                "VALIDATION",
                "UNKNOWN",
            },
        )

    def test_builtin_exception_types_classify(self):
        cases = {
            TimeoutError(): ErrorClass.TRANSIENT,
            ConnectionError(): ErrorClass.PROVIDER_UNAVAILABLE,
            ValueError("bad"): ErrorClass.VALIDATION,
            PermissionError(): ErrorClass.AUTHENTICATION,
        }
        for error, expected in cases.items():
            with self.subTest(error=type(error).__name__):
                self.assertEqual(classify_error(error), expected)

    def test_provider_error_classified_by_code_not_by_provider_name(self):
        # The engine learns from the error's own hints — never "if provider ==".
        self.assertEqual(classify_error(MockProviderTimeoutError()), ErrorClass.TRANSIENT)
        self.assertEqual(
            classify_error(MockProviderError("gone", code="NOT_FOUND", http_status=404)),
            ErrorClass.PERMANENT,
        )
        self.assertEqual(
            classify_error(MockProviderError("slow down", code="RATE_LIMITED", http_status=429)),
            ErrorClass.RATE_LIMITED,
        )

    def test_http_status_hint_is_used_when_no_code_rule_matches(self):
        error = MockProviderError("bad gateway", code="WEIRD", http_status=502)
        self.assertEqual(classify_error(error), ErrorClass.PROVIDER_UNAVAILABLE)

    def test_unclassifiable_error_is_unknown_and_not_retryable(self):
        self.assertEqual(classify_error(Exception("???")), ErrorClass.UNKNOWN)
        self.assertNotIn(ErrorClass.UNKNOWN, DEFAULT_RETRYABLE)

    def test_explicit_error_class_attribute_wins(self):
        class Tagged(Exception):
            error_class = ErrorClass.RATE_LIMITED
            http_status = 500

        self.assertEqual(classify_error(Tagged()), ErrorClass.RATE_LIMITED)

    def test_adapter_can_register_its_own_rule(self):
        class AdapterQuirk(Exception):
            pass

        self.assertEqual(classify_error(AdapterQuirk()), ErrorClass.UNKNOWN)
        register_error_rule(AdapterQuirk, ErrorClass.PROVIDER_UNAVAILABLE)
        self.assertEqual(classify_error(AdapterQuirk()), ErrorClass.PROVIDER_UNAVAILABLE)


class PolicyTests(unittest.TestCase):
    def test_only_safe_classes_are_retryable_by_default(self):
        self.assertEqual(
            DEFAULT_RETRYABLE,
            frozenset(
                {
                    ErrorClass.TRANSIENT,
                    ErrorClass.RATE_LIMITED,
                    ErrorClass.PROVIDER_UNAVAILABLE,
                }
            ),
        )
        for unsafe in (
            ErrorClass.PERMANENT,
            ErrorClass.VALIDATION,
            ErrorClass.AUTHENTICATION,
            ErrorClass.UNKNOWN,
        ):
            with self.subTest(unsafe=unsafe):
                self.assertNotIn(unsafe, DEFAULT_RETRYABLE)

    def test_policy_is_configurable_and_validated(self):
        for kwargs in (
            {"max_attempts": 0},
            {"base_delay_seconds": -1},
            {"max_delay_seconds": 0.0, "base_delay_seconds": 5.0},
            {"multiplier": 0.5},
            {"jitter_ratio": 2.0},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    RetryPolicy(**kwargs)

    def test_backoff_is_exponential_and_capped(self):
        engine = RetryEngine(
            policy=RetryPolicy(
                max_attempts=9,
                base_delay_seconds=1.0,
                max_delay_seconds=8.0,
                multiplier=2.0,
                jitter_ratio=0.0,
            )
        )
        delays = [engine.backoff_delay(n) for n in range(1, 7)]
        self.assertEqual(delays, [1.0, 2.0, 4.0, 8.0, 8.0, 8.0])

    def test_jitter_stays_within_the_configured_band(self):
        import random

        engine = RetryEngine(
            policy=RetryPolicy(base_delay_seconds=10.0, jitter_ratio=0.2, max_attempts=5),
            rng=random.Random(7),
        )
        for _ in range(50):
            delay = engine.backoff_delay(1)
            self.assertGreaterEqual(delay, 8.0)
            self.assertLessEqual(delay, 12.0)

    def test_retryable_classes_view_is_stable(self):
        self.assertEqual(
            list(retryable_classes(NO_JITTER)),
            [ErrorClass.TRANSIENT, ErrorClass.RATE_LIMITED, ErrorClass.PROVIDER_UNAVAILABLE],
        )


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.engine = RetryEngine(policy=NO_JITTER)

    def test_transient_failure_is_retried_with_backoff(self):
        decision = self.engine.decide(MockProviderTimeoutError(), attempt=1)
        self.assertTrue(decision.should_retry)
        self.assertEqual(decision.error_class, ErrorClass.TRANSIENT)
        self.assertEqual(decision.delay_seconds, 1.0)
        self.assertFalse(decision.dead_letter)

    def test_unsafe_classes_are_never_retried(self):
        for error, expected in (
            (ValueError("bad amount"), ErrorClass.VALIDATION),
            (PermissionError("bad key"), ErrorClass.AUTHENTICATION),
            (MockProviderError("gone", code="NOT_FOUND", http_status=404), ErrorClass.PERMANENT),
            (Exception("???"), ErrorClass.UNKNOWN),
        ):
            with self.subTest(expected=expected):
                decision = self.engine.decide(error, attempt=1)
                self.assertFalse(decision.should_retry)
                self.assertEqual(decision.error_class, expected)
                self.assertFalse(decision.dead_letter, "not-retryable is not dead-letter")

    def test_exhausted_budget_reaches_the_dead_letter_path(self):
        decision = self.engine.decide(MockProviderTimeoutError(), attempt=3)
        self.assertFalse(decision.should_retry)
        self.assertTrue(decision.dead_letter)
        self.assertTrue(decision.exhausted)

    def test_money_moving_operation_is_not_retried_without_an_idempotency_key(self):
        for operation in (
            IdempotentOperation.CREATE_PAYMENT,
            IdempotentOperation.CAPTURE,
            IdempotentOperation.REFUND,
            IdempotentOperation.CANCEL,
            IdempotentOperation.INITIATE_CHECKOUT,
        ):
            with self.subTest(operation=operation):
                with self.assertRaises(UnsafeRetryError):
                    self.engine.decide(
                        MockProviderTimeoutError(), attempt=1, operation=operation
                    )

    def test_money_moving_operation_is_retried_when_protected(self):
        decision = self.engine.decide(
            MockProviderTimeoutError(),
            attempt=1,
            operation=IdempotentOperation.REFUND,
            idempotency_key="refund-key-1",
        )
        self.assertTrue(decision.should_retry)

    def test_webhook_processing_is_deduped_by_event_id_so_needs_no_key(self):
        decision = self.engine.decide(
            MockProviderTimeoutError(),
            attempt=1,
            operation=IdempotentOperation.WEBHOOK_PROCESSING,
        )
        self.assertTrue(decision.should_retry)


class DriverTests(unittest.TestCase):
    def test_run_retries_then_succeeds(self):
        slept: list[float] = []
        attempts = {"n": 0}

        def flaky():
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise MockProviderTimeoutError()
            return "ok"

        engine = RetryEngine(policy=NO_JITTER, sleep=slept.append)
        self.assertEqual(engine.run(flaky), "ok")
        self.assertEqual(attempts["n"], 3)
        self.assertEqual(slept, [1.0, 2.0])

    def test_run_dead_letters_after_exhaustion_and_never_swallows(self):
        dead: list[dict] = []
        engine = RetryEngine(
            policy=NO_JITTER,
            sleep=lambda _: None,
            dead_letter_sink=lambda **kw: dead.append(kw),
        )

        def always_times_out():
            raise MockProviderTimeoutError()

        with self.assertRaises(RetryBudgetExhausted) as caught:
            engine.run(always_times_out)
        self.assertEqual(caught.exception.attempts, 3)
        self.assertEqual(caught.exception.error_class, ErrorClass.TRANSIENT)
        self.assertIsInstance(caught.exception.__cause__, MockProviderTimeoutError)
        self.assertEqual(len(dead), 1)

    def test_run_reraises_a_non_retryable_error_untouched(self):
        engine = RetryEngine(policy=NO_JITTER, sleep=lambda _: None)

        def invalid():
            raise ValueError("amount must be positive")

        with self.assertRaises(ValueError):
            engine.run(invalid)


if __name__ == "__main__":
    unittest.main()
