"""Payment core — Services.

Business use-case orchestration that stays framework-free. This package
currently exposes:

* the idempotency service contract and its PostgreSQL backend (Task 10),
* the idempotent-operation catalog (Task 07),
* the shared transactional repository workflows (Task 10, Section 32),
* the webhook pipeline, replay protection and retry engine (Task 12,
  Sections 13-15),
* the reconciliation engine (Task 13, Section 16),
* the refund service (Task 14, Section 17).
"""

from __future__ import annotations

from payment_core.services.idempotency import IdempotencyResult, IdempotencyService
from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.postgres_idempotency import PostgresIdempotencyService
from payment_core.services.reconciliation import (
    DEFAULT_SCAN_STATUSES,
    MismatchKind,
    ProviderView,
    ReconciliationBatchReport,
    ReconciliationConfig,
    ReconciliationEngine,
    ReconciliationOutcome,
    run_reconciliation_batch,
)
from payment_core.services.refund_service import (
    MissingIdempotencyKeyError,
    RefundCeilingExceeded,
    RefundError,
    RefundNotAllowedError,
    RefundNotFoundError,
    RefundOutcome,
    RefundService,
    refund_headroom,
    refunded_total,
)
from payment_core.services.replay_protection import (
    ReplayProtection,
    ReplayProtectionError,
    StaleWebhookError,
    WebhookSignatureError,
)
from payment_core.services.repository_workflows import (
    CreatePaymentOutcome,
    PaymentNotFoundError,
    TransitionOutcome,
    create_payment_idempotently,
    execute_state_transition,
)
from payment_core.services.retry_engine import (
    DEFAULT_POLICY,
    DEFAULT_RETRYABLE,
    ErrorClass,
    RetryBudgetExhausted,
    RetryDecision,
    RetryEngine,
    RetryPolicy,
    UnsafeRetryError,
    classify_error,
    register_error_rule,
)
from payment_core.services.webhook_pipeline import (
    WebhookIntent,
    WebhookOutcome,
    WebhookPipeline,
    WebhookRejection,
    WebhookRequest,
)

__all__ = [
    "IdempotencyResult",
    "IdempotencyService",
    "IdempotentOperation",
    "PostgresIdempotencyService",
    "CreatePaymentOutcome",
    "TransitionOutcome",
    "PaymentNotFoundError",
    "create_payment_idempotently",
    "execute_state_transition",
    # Task 12 — webhooks, replay protection, retry
    "ReplayProtection",
    "ReplayProtectionError",
    "StaleWebhookError",
    "WebhookSignatureError",
    "WebhookIntent",
    "WebhookOutcome",
    "WebhookPipeline",
    "WebhookRejection",
    "WebhookRequest",
    "ErrorClass",
    "RetryPolicy",
    "RetryDecision",
    "RetryEngine",
    "RetryBudgetExhausted",
    "UnsafeRetryError",
    "DEFAULT_POLICY",
    "DEFAULT_RETRYABLE",
    "classify_error",
    "register_error_rule",
    # Task 13 — reconciliation
    "MismatchKind",
    "ProviderView",
    "ReconciliationConfig",
    "ReconciliationEngine",
    "ReconciliationOutcome",
    "ReconciliationBatchReport",
    "run_reconciliation_batch",
    "DEFAULT_SCAN_STATUSES",
    # Task 14 — refunds
    "RefundService",
    "RefundOutcome",
    "RefundError",
    "RefundCeilingExceeded",
    "RefundNotAllowedError",
    "RefundNotFoundError",
    "MissingIdempotencyKeyError",
    "refunded_total",
    "refund_headroom",
]

