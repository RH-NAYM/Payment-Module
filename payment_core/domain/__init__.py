"""Payment core — Domain layer.

Public surface of the provider-agnostic domain. Importing any of these names
must NOT pull in FastAPI, Django, an ORM, or a provider SDK (see
``docs/DEPENDENCY_RULES.md``).
"""

from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.customer import Customer
from payment_core.domain.enums import (
    AuditAction,
    IdempotencyState,
    PaymentAttemptStatus,
    PaymentMethodType,
    PaymentStatus,
    ProviderStatus,
    ReconciliationStatus,
    RefundStatus,
    RiskLevel,
    SettlementStatus,
    TransactionStatusCode,
    TransactionType,
    WebhookEventStatus,
)
from payment_core.domain.idempotency_record import IdempotencyRecord
from payment_core.domain.merchant import Merchant
from payment_core.domain.payment import Payment
from payment_core.domain.payment_attempt import PaymentAttempt
from payment_core.domain.payment_method import PaymentMethod
from payment_core.domain.provider import Provider
from payment_core.domain.reconciliation_record import ReconciliationRecord
from payment_core.domain.refund import Refund
from payment_core.domain.risk_assessment import RiskAssessment
from payment_core.domain.settlement import Settlement
from payment_core.domain.state_machine import (
    ALL_STATES,
    PaymentStateMachine,
    TERMINAL_STATES,
    TRANSITIONS,
)
from payment_core.domain.transaction import Transaction
from payment_core.domain.webhook_event import WebhookEvent
from payment_core.exceptions import InvalidStateTransitionError

__all__ = [
    "AuditEvent",
    "Customer",
    "IdempotencyRecord",
    "Merchant",
    "Payment",
    "PaymentAttempt",
    "PaymentMethod",
    "Provider",
    "ReconciliationRecord",
    "Refund",
    "RiskAssessment",
    "Settlement",
    "Transaction",
    "WebhookEvent",
    "PaymentStateMachine",
    "InvalidStateTransitionError",
    "TERMINAL_STATES",
    "TRANSITIONS",
    "ALL_STATES",
    # enums
    "AuditAction",
    "IdempotencyState",
    "PaymentAttemptStatus",
    "PaymentMethodType",
    "PaymentStatus",
    "ProviderStatus",
    "ReconciliationStatus",
    "RefundStatus",
    "RiskLevel",
    "SettlementStatus",
    "TransactionStatusCode",
    "TransactionType",
    "WebhookEventStatus",
]
