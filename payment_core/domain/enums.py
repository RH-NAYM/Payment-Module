"""Shared domain enums for the payment platform.

These are plain stdlib ``enum`` types so the domain layer stays free of any
framework or provider dependency. They can be referenced by the state machine
(Task 04) and by every entity.

Values are strings so they serialise cleanly to JSON/DB without extra code, but
they are still strongly typed at runtime (``PaymentStatus.COMPLETED``, not a
bare string).
"""

from __future__ import annotations

from enum import Enum


class PaymentStatus(str, Enum):
    """Lifecycle status of a Payment.

    NOTE: status must NEVER be set directly by an API consumer or ad-hoc code.
    Every transition is performed by the state machine (Task 04) inside a
    database transaction and recorded as an AuditEvent.
    """

    # --- happy path --------------------------------------------------------
    CREATED = "CREATED"
    INITIATED = "INITIATED"
    PENDING = "PENDING"
    AUTHORIZED = "AUTHORIZED"
    CAPTURED = "CAPTURED"
    COMPLETED = "COMPLETED"
    # --- failure / terminal ------------------------------------------------
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    EXPIRED = "EXPIRED"
    # --- refund / dispute --------------------------------------------------
    REFUND_PENDING = "REFUND_PENDING"
    PARTIALLY_REFUNDED = "PARTIALLY_REFUNDED"
    REFUNDED = "REFUNDED"
    DISPUTED = "DISPUTED"


class TransactionType(str, Enum):
    """The kind of money movement a Transaction represents."""

    AUTHORIZATION = "AUTHORIZATION"
    CAPTURE = "CAPTURE"
    SETTLEMENT = "SETTLEMENT"
    REFUND = "REFUND"
    PARTIAL_REFUND = "PARTIAL_REFUND"
    DISBURSEMENT = "DISBURSEMENT"


class TransactionStatusCode(str, Enum):
    """Status of an individual Transaction record (append-only)."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DECLINED = "DECLINED"
    FAILED = "FAILED"
    REVERSED = "REVERSED"


class PaymentAttemptStatus(str, Enum):
    """Status of a single provider-call attempt."""

    PENDING = "PENDING"
    CREATED = "CREATED"
    AUTHORIZED = "AUTHORIZED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"


class PaymentMethodType(str, Enum):
    """Broad channel of a payment method. Never stores sensitive card data."""

    MOBILE_WALLET = "MOBILE_WALLET"
    CARD = "CARD"
    BANK_TRANSFER = "BANK_TRANSFER"
    CASH = "CASH"


class ProviderStatus(str, Enum):
    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"
    SUSPENDED = "SUSPENDED"


class RefundStatus(str, Enum):
    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    REVERSED = "REVERSED"


class WebhookEventStatus(str, Enum):
    """Lifecycle of an inbound webhook through the §13 pipeline.

    ``RECEIVED`` -> ``VALIDATED`` -> ``PROCESSING`` -> ``APPLIED`` (success),
    or ``RETRYING``/``DEAD_LETTERED`` (retry engine), or a terminal stop:
    ``REJECTED``, ``DUPLICATE_IGNORED``, ``FAILED``.
    """

    RECEIVED = "RECEIVED"
    VALIDATED = "VALIDATED"
    PROCESSING = "PROCESSING"
    APPLIED = "APPLIED"
    FAILED = "FAILED"
    REJECTED = "REJECTED"
    DUPLICATE_IGNORED = "DUPLICATE_IGNORED"
    RETRYING = "RETRYING"
    DEAD_LETTERED = "DEAD_LETTERED"


class SettlementStatus(str, Enum):
    """Settlement is deliberately SEPARATE from payment completion (see notes)."""

    SCHEDULED = "SCHEDULED"
    PROCESSING = "PROCESSING"
    SETTLED = "SETTLED"
    RECONCILED = "RECONCILED"
    DISPUTED = "DISPUTED"
    FAILED = "FAILED"


class ReconciliationStatus(str, Enum):
    PENDING = "PENDING"
    MATCHED = "MATCHED"
    MISMATCHED = "MISMATCHED"
    AUTO_RESOLVED = "AUTO_RESOLVED"
    UNRESOLVABLE = "UNRESOLVABLE"


class IdempotencyState(str, Enum):
    """State of an idempotency record for a submitted operation."""

    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class AuditAction(str, Enum):
    """A high-level verb recorded in the audit trail."""

    CREATED = "CREATED"
    UPDATED = "UPDATED"
    STATE_TRANSITION = "STATE_TRANSITION"
    VERIFIED = "VERIFIED"
    REFUNDED = "REFUNDED"
    RECONCILED = "RECONCILED"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    BLOCKED = "BLOCKED"
