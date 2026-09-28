"""Domain ↔ ORM mapping for the SQLAlchemy repositories (Task 10).

The repository layer is the ONLY place ORM model types appear; ``payment_core``
ports and services never see them (GLOBAL_RULES: no ORM type crosses the
``payment_core`` boundary). These helpers convert to/from the Task 03 domain
entities at the edge.

Money is always carried as ``payment_core.money.Money`` (a ``Decimal``);
columns are ``NUMERIC(19,2)`` per the Task 09 schema. Enum statuses are stored
as their string values in ``VARCHAR(32)`` and reconstructed as the typed domain
enums.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from fastapi_gateway.app.infrastructure.db.models import (
    AuditEvent as OrmAuditEvent,
)
from fastapi_gateway.app.infrastructure.db.models import (
    IdempotencyRecord as OrmIdempotencyRecord,
)
from fastapi_gateway.app.infrastructure.db.models import Payment as OrmPayment
from fastapi_gateway.app.infrastructure.db.models import (
    ReconciliationRecord as OrmReconciliationRecord,
)
from fastapi_gateway.app.infrastructure.db.models import Refund as OrmRefund
from fastapi_gateway.app.infrastructure.db.models import Transaction as OrmTransaction
from fastapi_gateway.app.infrastructure.db.models import WebhookEvent as OrmWebhookEvent
from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.enums import (
    IdempotencyState,
    PaymentStatus,
    ReconciliationStatus,
    RefundStatus,
    TransactionStatusCode,
    TransactionType,
    WebhookEventStatus,
)
from payment_core.domain.idempotency_record import IdempotencyRecord
from payment_core.domain.payment import Payment
from payment_core.domain.reconciliation_record import ReconciliationRecord
from payment_core.domain.refund import Refund
from payment_core.domain.transaction import Transaction
from payment_core.domain.webhook_event import WebhookEvent
from payment_core.money import Money


def _dt(value: datetime | None) -> datetime | None:
    """Pass a genuinely optional timestamp through (``updated_at``, ``resolved_at``)."""
    return value


def _required_uuid(value: UUID | None, *, field: str) -> UUID:
    """Return an identifier the domain requires, refusing NULL.

    Note a real schema/domain mismatch: ``reconciliation_records.provider_id`` is
    nullable in the migration (Alembic 0001) while
    :class:`~payment_core.domain.reconciliation_record.ReconciliationRecord` declares
    ``provider_id: UUID`` and rejects anything else in ``__post_init__``. Until the
    column is tightened to NOT NULL, a legacy NULL row is reported here by name
    rather than as a bare TypeError from the entity's validation.
    """
    if value is None:
        raise ValueError(
            f"{field} is NULL in the database but the domain entity requires it; "
            "the column is still nullable in the schema (see docs/05_ERD.md)"
        )
    return value


def _required_dt(value: datetime | None, *, field: str) -> datetime:
    """Return a timestamp the domain requires, refusing NULL.

    These columns are NOT NULL in the schema (docs/05_ERD.md) and the domain entity
    declares them non-optional. A NULL arriving here therefore means schema drift or
    a half-written row, and passing it into a financial entity would put a ``None``
    where every reader expects a time. Failing at the mapping boundary names the
    column instead of raising something obscure much later.
    """
    if value is None:
        raise ValueError(
            f"{field} is NULL in the database but is required by the domain entity; "
            "the row predates a migration or was written outside the repository layer"
        )
    return value


# --- Payment ---------------------------------------------------------------


def payment_to_orm(payment: Payment) -> OrmPayment:
    return OrmPayment(
        id=payment.payment_id,
        tenant_id=payment.merchant_id,
        order_id=payment.order_id,
        customer_id=payment.customer_id,
        provider_id=payment.provider_id,
        amount=payment.amount.amount,
        captured_amount=0,  # domain aggregate has no captured_amount yet (Task 14)
        currency=payment.amount.currency,
        status=payment.status.value,
        previous_status=payment.previous_status.value if payment.previous_status else None,
        provider_payment_id=payment.provider_payment_id,
        idempotency_key=payment.idempotency_key,
        initiated_at=payment.initiated_at,
        created_at=payment.created_at,
        updated_at=payment.updated_at,
    )


def orm_to_payment(row: OrmPayment) -> Payment:
    return Payment(
        payment_id=row.id,
        merchant_id=row.tenant_id,
        amount=Money(row.amount, row.currency),
        status=PaymentStatus(row.status),
        customer_id=row.customer_id,
        provider_id=row.provider_id,
        provider_payment_id=row.provider_payment_id,
        previous_status=PaymentStatus(row.previous_status) if row.previous_status else None,
        idempotency_key=row.idempotency_key,
        order_id=row.order_id,
        initiated_at=_required_dt(row.initiated_at, field="initiated_at"),
        created_at=_required_dt(row.created_at, field="created_at"),
        updated_at=_dt(row.updated_at),
    )


# --- Transaction -----------------------------------------------------------


def transaction_to_orm(tenant_id: UUID, transaction: Transaction) -> OrmTransaction:
    return OrmTransaction(
        id=transaction.transaction_id,
        tenant_id=tenant_id,
        payment_id=transaction.payment_id,
        txn_type=transaction.type.value,
        txn_status=transaction.status.value,
        amount=transaction.amount.amount,
        currency=transaction.amount.currency,
        provider_transaction_id=transaction.provider_transaction_id,
        created_at=transaction.created_at,
    )


def orm_to_transaction(row: OrmTransaction) -> Transaction:
    return Transaction(
        transaction_id=row.id,
        payment_id=row.payment_id,
        merchant_id=row.tenant_id,
        type=TransactionType(row.txn_type),
        status=TransactionStatusCode(row.txn_status),
        amount=Money(row.amount, row.currency),
        provider_transaction_id=row.provider_transaction_id,
        created_at=_required_dt(row.created_at, field="created_at"),
    )


# --- Refund ----------------------------------------------------------------


def refund_to_orm(refund: Refund) -> OrmRefund:
    return OrmRefund(
        id=refund.refund_id,
        tenant_id=refund.merchant_id,
        payment_id=refund.payment_id,
        amount=refund.amount.amount,
        currency=refund.amount.currency,
        status=refund.status.value,
        reason=refund.reason,
        provider_refund_id=refund.provider_refund_id,
        idempotency_key=refund.idempotency_key,
        created_at=refund.created_at,
        updated_at=refund.updated_at,
    )


def orm_to_refund(row: OrmRefund) -> Refund:
    return Refund(
        refund_id=row.id,
        payment_id=row.payment_id,
        merchant_id=row.tenant_id,
        amount=Money(row.amount, row.currency),
        status=RefundStatus(row.status),
        reason=row.reason,
        provider_refund_id=row.provider_refund_id,
        idempotency_key=row.idempotency_key,
        created_at=_required_dt(row.created_at, field="created_at"),
        updated_at=_dt(row.updated_at),
    )


# --- IdempotencyRecord ------------------------------------------------------


def idem_record_to_orm(tenant_id: UUID, record: IdempotencyRecord) -> OrmIdempotencyRecord:
    return OrmIdempotencyRecord(
        id=record.record_id,
        tenant_id=tenant_id,
        idem_key=record.idempotency_key,
        operation=record.operation,
        scope=record.result_ref or "",
        fingerprint=record.fingerprint,
        state=record.state.value,
        entity_type=record.entity_type,
        entity_id=record.entity_id,
        result_ref=record.result_ref,
        created_at=record.created_at,
        completed_at=record.completed_at,
    )


def orm_to_idem_record(row: OrmIdempotencyRecord) -> IdempotencyRecord:
    return IdempotencyRecord(
        record_id=row.id,
        idempotency_key=row.idem_key,
        operation=row.operation,
        state=IdempotencyState(row.state),
        entity_type=row.entity_type,
        entity_id=row.entity_id,
        fingerprint=row.fingerprint,
        result_ref=row.result_ref,
        created_at=_required_dt(row.created_at, field="created_at"),
        completed_at=_dt(row.completed_at),
    )


# --- AuditEvent (domain -> ORM only; audit is append-only) ------------------


def audit_to_orm(tenant_id: UUID, event: AuditEvent) -> OrmAuditEvent:
    return OrmAuditEvent(
        id=event.audit_id,
        tenant_id=tenant_id,
        entity_type=event.entity_type,
        entity_id=event.entity_id,
        action=event.action.value,
        actor_id=event.actor_id,
        previous_state=event.previous_state,
        current_state=event.current_state,
        details=dict(event.details),
        correlation_id=event.correlation_id,
        occurred_at=event.occurred_at,
    )


# --- WebhookEvent -----------------------------------------------------------


def webhook_to_orm(tenant_id: UUID, event: WebhookEvent) -> OrmWebhookEvent:
    return OrmWebhookEvent(
        id=event.event_id,
        tenant_id=tenant_id,
        provider_id=event.provider_id,
        provider_event_id=event.provider_event_id,
        event_type="WEBHOOK",
        status=event.status.value,
        received_at=event.received_at,
        processed_at=event.processed_at,
        created_at=event.received_at,
        # Task 12 retention: persist the redacted payload + signature (never the
        # raw, unredacted body). provider timestamp rides inside the payload.
        payload=dict(event.payload) if event.payload else None,
        payload_hash=event.payload_hash,
        signature=event.signature,
    )


def orm_to_webhook(row: OrmWebhookEvent) -> WebhookEvent:
    return WebhookEvent(
        event_id=row.id,
        provider_id=row.provider_id,
        provider_event_id=row.provider_event_id,
        status=WebhookEventStatus(row.status),
        received_at=_required_dt(row.received_at, field="received_at"),
        processed_at=_dt(row.processed_at),
        payload=dict(row.payload) if row.payload else None,
        payload_hash=row.payload_hash,
        signature=row.signature,
    )


# --- ReconciliationRecord ---------------------------------------------------


def reconciliation_to_orm(tenant_id: UUID, record: ReconciliationRecord) -> OrmReconciliationRecord:
    """Domain record → row.

    Column naming is the Task 09 schema's, which predates the Task 13 domain
    vocabulary: ``expected_amount`` is what *we* had (``internal_amount``) and
    ``actual_amount`` is what the *provider* reported (``provider_amount``).
    """
    internal = record.internal_amount or record.provider_amount
    return OrmReconciliationRecord(
        id=record.record_id,
        tenant_id=tenant_id,
        payment_id=record.payment_id,
        provider_id=record.provider_id,
        expected_amount=internal.amount,
        actual_amount=record.provider_amount.amount,
        currency=internal.currency,
        status=record.status.value,
        provider_transaction_id=record.provider_transaction_id,
        discrepancy=record.discrepancy,
        matched_at=record.resolved_at,
        resolved_at=record.resolved_at,
        created_at=record.checked_at,
    )


def orm_to_reconciliation(row: OrmReconciliationRecord) -> ReconciliationRecord:
    return ReconciliationRecord(
        record_id=row.id,
        provider_id=_required_uuid(row.provider_id, field="provider_id"),
        provider_amount=Money(
            row.actual_amount if row.actual_amount is not None else row.expected_amount,
            row.currency,
        ),
        internal_amount=Money(row.expected_amount, row.currency),
        status=ReconciliationStatus(row.status),
        payment_id=row.payment_id,
        provider_transaction_id=row.provider_transaction_id,
        discrepancy=row.discrepancy,
        checked_at=_required_dt(row.created_at, field="created_at"),
        resolved_at=_dt(row.resolved_at),
    )
