"""In-memory test doubles for the repository/Unit-of-Work ports.

These satisfy the Task 10 ``payment_core.ports.repositories`` protocols using
plain dicts, so the framework-free services (webhook pipeline, reconciliation,
refund service) can be unit-tested without PostgreSQL, Django or SQLAlchemy.

They are **test doubles, not a persistence layer**: the real guarantees
(``SELECT ... FOR UPDATE``, unique constraints, check constraints) are proven
against real PostgreSQL by the ``tests/concurrency`` suite. What these fakes do
model faithfully:

* **Transaction semantics.** Writes land in a staging buffer and only reach the
  shared store on ``commit()``; ``rollback()`` discards them. So a test can
  prove "nothing was persisted when the flow failed".
* **Row locking.** ``get_for_update`` takes a real :class:`threading.Lock` per
  payment id held until commit/rollback, so the concurrency tests exercise the
  same serialize-or-wait behaviour the database provides.
* **Unique constraints.** The idempotency and webhook-event stores raise on a
  duplicate key exactly where PostgreSQL would.
"""
from __future__ import annotations

import threading
from dataclasses import replace
from datetime import datetime
from uuid import UUID

from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.clock import utcnow
from payment_core.domain.enums import IdempotencyState, WebhookEventStatus
from payment_core.domain.idempotency_record import IdempotencyRecord
from payment_core.domain.payment import Payment
from payment_core.domain.reconciliation_record import ReconciliationRecord
from payment_core.domain.refund import Refund
from payment_core.domain.transaction import Transaction
from payment_core.domain.webhook_event import WebhookEvent
from payment_core.exceptions import IdempotencyConflictError
from payment_core.services.idempotency import IdempotencyResult, IdempotencyService
from payment_core.services.idempotent_operations import IdempotentOperation

__all__ = [
    "FakeStore",
    "FakeUnitOfWork",
    "InMemoryIdempotencyService",
    "DuplicateWebhookEventError",
]


class DuplicateWebhookEventError(Exception):
    """Stands in for the ``webhook_events.provider_event_id`` unique constraint."""


class FakeStore:
    """The shared "database" behind every :class:`FakeUnitOfWork`."""

    def __init__(self) -> None:
        self.payments: dict[UUID, Payment] = {}
        self.transactions: list[Transaction] = []
        self.refunds: dict[UUID, Refund] = {}
        self.idempotency: dict[tuple[UUID, str, str], IdempotencyRecord] = {}
        self.webhook_events: dict[UUID, WebhookEvent] = {}
        self.audit_events: list[AuditEvent] = []
        self.reconciliations: dict[UUID, ReconciliationRecord] = {}
        # One lock per payment row, modelling SELECT ... FOR UPDATE.
        self._row_locks: dict[UUID, threading.Lock] = {}
        self._locks_guard = threading.Lock()
        self.commits = 0
        self.rollbacks = 0

    def row_lock(self, payment_id: UUID) -> threading.Lock:
        with self._locks_guard:
            return self._row_locks.setdefault(payment_id, threading.Lock())

    # -- convenience for tests -------------------------------------------
    def seed_payment(self, payment: Payment) -> Payment:
        self.payments[payment.payment_id] = payment
        return payment

    def refunds_for(self, payment_id: UUID) -> list[Refund]:
        return [r for r in self.refunds.values() if r.payment_id == payment_id]

    def audits_for(self, entity_id: UUID) -> list[AuditEvent]:
        return [a for a in self.audit_events if a.entity_id == entity_id]


class _Payments:
    def __init__(self, uow: "FakeUnitOfWork") -> None:
        self._uow = uow

    def _visible(self) -> dict[UUID, Payment]:
        merged = dict(self._uow.store.payments)
        merged.update(self._uow._staged_payments)
        return merged

    def get(self, txn, payment_id: UUID) -> Payment | None:
        return self._visible().get(payment_id)

    def get_for_update(self, txn, payment_id: UUID) -> Payment | None:
        self._uow._acquire(payment_id)
        return self._visible().get(payment_id)

    def get_by_idempotency_key(
        self, txn, tenant_id: UUID, idempotency_key: str
    ) -> Payment | None:
        for payment in self._visible().values():
            if (
                payment.merchant_id == tenant_id
                and payment.idempotency_key == idempotency_key
            ):
                return payment
        return None

    def get_by_provider_payment_id(self, txn, provider_payment_id: str) -> Payment | None:
        for payment in self._visible().values():
            if payment.provider_payment_id == provider_payment_id:
                return payment
        return None

    def create(self, txn, payment: Payment) -> Payment:
        self._uow._staged_payments[payment.payment_id] = payment
        return payment

    def save(self, txn, payment: Payment) -> Payment:
        self._uow._staged_payments[payment.payment_id] = payment
        return payment

    def find_stale(
        self,
        txn,
        statuses,
        older_than: datetime,
        *,
        tenant_id: UUID | None = None,
        limit: int = 100,
    ) -> list[Payment]:
        wanted = set(statuses)
        found = [
            p
            for p in self._visible().values()
            if p.status in wanted
            and (p.updated_at or p.created_at) <= older_than
            and (tenant_id is None or p.merchant_id == tenant_id)
        ]
        found.sort(key=lambda p: (p.updated_at or p.created_at))
        return found[:limit]


class _Transactions:
    def __init__(self, uow: "FakeUnitOfWork") -> None:
        self._uow = uow

    def append(self, txn, tenant_id: UUID, transaction: Transaction) -> Transaction:
        self._uow._staged_transactions.append(transaction)
        return transaction


class _Refunds:
    def __init__(self, uow: "FakeUnitOfWork") -> None:
        self._uow = uow

    def _visible(self) -> dict[UUID, Refund]:
        merged = dict(self._uow.store.refunds)
        merged.update(self._uow._staged_refunds)
        return merged

    def get(self, txn, refund_id: UUID) -> Refund | None:
        return self._visible().get(refund_id)

    def create(self, txn, refund: Refund) -> Refund:
        self._uow._staged_refunds[refund.refund_id] = refund
        return refund

    def save(self, txn, refund: Refund) -> Refund:
        self._uow._staged_refunds[refund.refund_id] = refund
        return refund

    def list_for_payment(self, txn, payment_id: UUID) -> list[Refund]:
        return [r for r in self._visible().values() if r.payment_id == payment_id]

    def get_by_idempotency_key(
        self, txn, tenant_id: UUID, idempotency_key: str
    ) -> Refund | None:
        for refund in self._visible().values():
            if (
                refund.merchant_id == tenant_id
                and refund.idempotency_key == idempotency_key
            ):
                return refund
        return None


class _Idempotency:
    def __init__(self, uow: "FakeUnitOfWork") -> None:
        self._uow = uow

    def get(self, txn, tenant_id, key, operation) -> IdempotencyRecord | None:
        return self._uow.store.idempotency.get((tenant_id, key, _op(operation)))

    def create(self, txn, tenant_id, record: IdempotencyRecord) -> IdempotencyRecord:
        slot = (tenant_id, record.idempotency_key, _op(record.operation))
        if slot in self._uow.store.idempotency:
            raise IdempotencyConflictError(
                tenant_id, record.idempotency_key, _op(record.operation)
            )
        self._uow.store.idempotency[slot] = record
        return record

    def mark_completed(self, txn, tenant_id, key, operation, result_ref: str) -> None:
        slot = (tenant_id, key, _op(operation))
        existing = self._uow.store.idempotency.get(slot)
        if existing is not None:
            self._uow.store.idempotency[slot] = replace(
                existing,
                result_ref=result_ref,
                state=IdempotencyState.COMPLETED,
                completed_at=utcnow(),
            )


class _WebhookEvents:
    def __init__(self, uow: "FakeUnitOfWork") -> None:
        self._uow = uow

    def _visible(self) -> dict[UUID, WebhookEvent]:
        merged = dict(self._uow.store.webhook_events)
        merged.update(self._uow._staged_webhooks)
        return merged

    def append(self, txn, tenant_id: UUID, event: WebhookEvent) -> WebhookEvent:
        if event.provider_event_id:
            for existing in self._visible().values():
                if existing.provider_event_id == event.provider_event_id:
                    raise DuplicateWebhookEventError(
                        f"provider_event_id {event.provider_event_id!r} already stored"
                    )
        self._uow._staged_webhooks[event.event_id] = event
        return event

    def get_by_provider_event_id(self, txn, provider_event_id: str) -> WebhookEvent | None:
        for event in self._visible().values():
            if event.provider_event_id == provider_event_id:
                return event
        return None

    def update_status(
        self,
        txn,
        event_id: UUID,
        status: WebhookEventStatus,
        *,
        processed_at: datetime | None = None,
    ) -> None:
        existing = self._visible().get(event_id)
        if existing is None:
            return
        self._uow._staged_webhooks[event_id] = replace(
            existing, status=status, processed_at=processed_at or existing.processed_at
        )

    def find_stuck(self, txn, statuses, older_than: datetime, *, limit: int = 100):
        wanted = set(statuses)
        return [
            e
            for e in self._visible().values()
            if e.status in wanted and e.received_at <= older_than
        ][:limit]


class _AuditEvents:
    def __init__(self, uow: "FakeUnitOfWork") -> None:
        self._uow = uow

    def append(self, txn, tenant_id: UUID, event: AuditEvent) -> AuditEvent:
        self._uow._staged_audits.append(event)
        return event


class _Reconciliations:
    def __init__(self, uow: "FakeUnitOfWork") -> None:
        self._uow = uow

    def append(self, txn, tenant_id: UUID, record: ReconciliationRecord) -> ReconciliationRecord:
        self._uow._staged_reconciliations[record.record_id] = record
        return record

    def get(self, txn, record_id: UUID) -> ReconciliationRecord | None:
        merged = dict(self._uow.store.reconciliations)
        merged.update(self._uow._staged_reconciliations)
        return merged.get(record_id)

    def list_unresolved(self, txn, *, limit: int = 100):
        merged = dict(self._uow.store.reconciliations)
        merged.update(self._uow._staged_reconciliations)
        return [r for r in merged.values() if r.resolved_at is None][:limit]


class FakeUnitOfWork:
    """A :class:`~payment_core.ports.repositories.UnitOfWork` over :class:`FakeStore`."""

    def __init__(self, store: FakeStore) -> None:
        self.store = store
        self.txn = object()  # opaque handle, exactly like the real ports expect
        self.payments = _Payments(self)
        self.transactions = _Transactions(self)
        self.refunds = _Refunds(self)
        self.idempotency = _Idempotency(self)
        self.webhook_events = _WebhookEvents(self)
        self.audit_events = _AuditEvents(self)
        self.reconciliations = _Reconciliations(self)
        self._reset_staging()
        self._held_locks: list[tuple[UUID, threading.Lock]] = []
        self.committed = False

    # -- staging ---------------------------------------------------------
    def _reset_staging(self) -> None:
        self._staged_payments: dict[UUID, Payment] = {}
        self._staged_refunds: dict[UUID, Refund] = {}
        self._staged_webhooks: dict[UUID, WebhookEvent] = {}
        self._staged_transactions: list[Transaction] = []
        self._staged_audits: list[AuditEvent] = []
        self._staged_reconciliations: dict[UUID, ReconciliationRecord] = {}

    def _acquire(self, payment_id: UUID) -> None:
        if any(pid == payment_id for pid, _ in self._held_locks):
            return
        lock = self.store.row_lock(payment_id)
        lock.acquire()
        self._held_locks.append((payment_id, lock))

    def _release_locks(self) -> None:
        while self._held_locks:
            _, lock = self._held_locks.pop()
            if lock.locked():
                lock.release()

    # -- UnitOfWork protocol ---------------------------------------------
    def __enter__(self) -> "FakeUnitOfWork":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if exc_type is not None and not self.committed:
            self.rollback()
        else:
            self._release_locks()
        return None  # never swallow

    def commit(self) -> None:
        self.store.payments.update(self._staged_payments)
        self.store.refunds.update(self._staged_refunds)
        self.store.webhook_events.update(self._staged_webhooks)
        self.store.transactions.extend(self._staged_transactions)
        self.store.audit_events.extend(self._staged_audits)
        self.store.reconciliations.update(self._staged_reconciliations)
        self._reset_staging()
        self.store.commits += 1
        self.committed = True
        self._release_locks()

    def rollback(self) -> None:
        self._reset_staging()
        self.store.rollbacks += 1
        self._release_locks()


class InMemoryIdempotencyService(IdempotencyService):
    """Thread-safe in-memory idempotency service (PostgreSQL semantics, no DB)."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], dict[str, object]] = {}
        self._guard = threading.Lock()

    def check_or_create(
        self, *, key: str, scope: str, request_fingerprint: str, operation
    ) -> IdempotencyResult:
        slot = (key, _op(operation))
        with self._guard:
            existing = self._records.get(slot)
            if existing is None:
                self._records[slot] = {
                    "state": "in_flight",
                    "fingerprint": request_fingerprint,
                    "result_ref": None,
                }
                return IdempotencyResult(kind="new")
            if existing["state"] == "completed":
                return IdempotencyResult(
                    kind="completed", result_ref=existing["result_ref"]  # type: ignore[arg-type]
                )
            return IdempotencyResult(kind="in_flight")

    def complete(self, *, key: str, operation, result_ref: str) -> None:
        with self._guard:
            record = self._records.get((key, _op(operation)))
            if record is not None:
                record["state"] = "completed"
                record["result_ref"] = result_ref

    def check_existing(self, *, key: str, operation) -> str | None:
        with self._guard:
            record = self._records.get((key, _op(operation)))
            if record is not None and record["state"] == "completed":
                return record["result_ref"]  # type: ignore[return-value]
            return None


def _op(operation) -> str:
    """Normalize an operation (enum or string) to its stored key."""
    if isinstance(operation, IdempotentOperation):
        return operation.value
    return str(getattr(operation, "value", operation))
