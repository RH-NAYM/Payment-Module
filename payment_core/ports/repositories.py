"""Payment core — Repository & Unit-of-Work ports (Task 10).

These are the strict contracts every persistence implementation (SQLAlchemy on
the FastAPI side, Django ORM on the Django side) must satisfy. The rules:

* **Domain-only signatures.** Every method deals in ``payment_core`` domain
  entities and plain ``UUID``/``str`` values — never an ORM model type. The
  concrete implementations convert to/from their own ORM models at the edge
  (``ports`` → domain, and domain → ORM), so no ORM type ever crosses this
  boundary.
* **Framework-free.** This module imports no ORM, no web framework, and no
  provider SDK. The ``txn`` first argument is deliberately untyped
  (duck-typed): it is the framework's transaction/session handle
  (SQLAlchemy ``Session`` / Django ``transaction.atomic`` block) and is passed
  straight through to the concrete implementation.
* **Row locking is the repository's job.** State-changing flows must call
  ``get_for_update`` (a ``SELECT ... FOR UPDATE``) so Section 32's
  lock → validate → apply → audit → commit is honoured.

The ``UnitOfWork`` protocol ties the six repositories to one transaction and
exposes ``commit()`` / ``rollback()`` so the shared workflows in
``payment_core.services.repository_workflows`` run identically on both
frameworks (GLOBAL_RULES: no duplicated business logic).
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from types import TracebackType
from typing import TYPE_CHECKING, Any, Protocol, TypeAlias, runtime_checkable
from uuid import UUID

from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.enums import PaymentStatus, WebhookEventStatus
from payment_core.domain.idempotency_record import IdempotencyRecord
from payment_core.domain.payment import Payment
from payment_core.domain.reconciliation_record import ReconciliationRecord
from payment_core.domain.refund import Refund
from payment_core.domain.transaction import Transaction
from payment_core.domain.webhook_event import WebhookEvent

if TYPE_CHECKING:  # pragma: no cover - import-time only
    from payment_core.services.idempotent_operations import IdempotentOperation

#: The framework's transaction/session handle, threaded through every repository
#: call as the first argument.
#:
#: This is ``Any`` on purpose, and it is the one place in the core where that is
#: the correct type rather than a missing one. Naming it makes the intent explicit
#: to both readers and mypy: ``payment_core`` must not import SQLAlchemy's
#: ``Session`` or Django's connection wrapper (docs/DEPENDENCY_RULES.md), so it
#: cannot name the concrete type without breaking the framework-independence that
#: the whole architecture rests on. The handle is opaque here and is passed
#: straight back to the concrete implementation that created it, which does know
#: its real type.
Txn: TypeAlias = Any

__all__ = [
    "AuditEventRepository",
    "IdempotencyRepository",
    "PaymentRepository",
    "ReconciliationRecordRepository",
    "RefundRepository",
    "TransactionRepository",
    "Txn",
    "UnitOfWork",
    "WebhookEventRepository",
]


@runtime_checkable
class PaymentRepository(Protocol):
    """Persistence for the ``Payment`` aggregate (domain-only)."""

    def get(self, txn: Txn, payment_id: UUID) -> Payment | None: ...

    def get_for_update(self, txn: Txn, payment_id: UUID) -> Payment | None:
        """Fetch a payment AND acquire a row lock (``SELECT ... FOR UPDATE``).

        Must be used before any state-changing validation so concurrent
        transitions serialize instead of both "winning" (Section 32).
        """
        ...

    def get_by_idempotency_key(
        self, txn: Txn, tenant_id: UUID, idempotency_key: str
    ) -> Payment | None: ...

    def get_by_provider_payment_id(self, txn: Txn, provider_payment_id: str) -> Payment | None:
        """Fetch a payment by the provider's identifier.

        Used by the webhook pipeline (Task 12) to resolve which local payment a
        provider notification refers to before verifying/applying it.
        """
        ...

    def create(self, txn: Txn, payment: Payment) -> Payment:
        """Insert a new payment (typically in ``CREATED`` state)."""
        ...

    def save(self, txn: Txn, payment: Payment) -> Payment:
        """Persist a state-machine-produced payment (status/audit trail)."""
        ...

    def find_stale(
        self,
        txn: Txn,
        statuses: Iterable[PaymentStatus],
        older_than: datetime,
        *,
        tenant_id: UUID | None = None,
        limit: int = 100,
    ) -> list[Payment]:
        """Payments stuck in ``statuses`` since before ``older_than``.

        The reconciliation engine's scan step (Task 13): find non-terminal
        payments that have not moved for longer than the configured threshold,
        oldest first, capped at ``limit`` so a batch is bounded. Ordering by age
        matters — the longest-stuck payment is the most likely to be a lost
        webhook. This is a read; the repair path re-reads under
        ``get_for_update``.
        """
        ...


@runtime_checkable
class TransactionRepository(Protocol):
    """Append-only money-movement ledger for a payment."""

    def append(self, txn: Txn, tenant_id: UUID, transaction: Transaction) -> Transaction:
        """Insert a new immutable transaction record."""
        ...


@runtime_checkable
class RefundRepository(Protocol):
    """Persistence for refunds.

    The full set the Task 14 refund service actually calls. ``list_for_payment``
    and ``save`` are part of the contract, not conveniences: the refund ceiling is
    computed from every prior refund on the payment, so an adapter that omits
    ``list_for_payment`` cannot enforce it, and one that omits ``save`` cannot
    record the provider's answer to a refund it already created.
    """

    def get(self, txn: Txn, refund_id: UUID) -> Refund | None: ...

    def create(self, txn: Txn, refund: Refund) -> Refund: ...

    def save(self, txn: Txn, refund: Refund) -> Refund:
        """Persist a lifecycle change (status / provider refund id) on an existing
        refund. Must raise
        :class:`payment_core.exceptions.RefundNotFoundError` when the refund does
        not exist, rather than silently inserting one.
        """
        ...

    def list_for_payment(self, txn: Txn, payment_id: UUID) -> list[Refund]:
        """Every refund recorded against a payment — the refund ceiling's input set."""
        ...

    def get_by_idempotency_key(
        self, txn: Txn, tenant_id: UUID, idempotency_key: str
    ) -> Refund | None:
        """The refund a previous request with this key already created, if any."""
        ...


@runtime_checkable
class IdempotencyRepository(Protocol):
    """Row-level access to ``idempotency_records``.

    The atomic check-or-create orchestration lives in
    ``payment_core.services.postgres_idempotency.PostgresIdempotencyService``;
    this port is the lower-level row CRUD both the service and later tasks
    (Task 07 wiring) can rely on.
    """

    def get(
        self,
        txn: Txn,
        tenant_id: UUID,
        key: str,
        operation: IdempotentOperation,
    ) -> IdempotencyRecord | None: ...

    def create(
        self,
        txn: Txn,
        tenant_id: UUID,
        record: IdempotencyRecord,
    ) -> IdempotencyRecord:
        """Insert an in-flight idempotency record.

        Must raise :class:`payment_core.exceptions.IdempotencyConflictError`
        when the ``(tenant_id, idem_key, operation)`` unique constraint is
        violated (a concurrent identical request won the INSERT).
        """
        ...

    def mark_completed(
        self,
        txn: Txn,
        tenant_id: UUID,
        key: str,
        operation: IdempotentOperation,
        result_ref: str,
    ) -> None: ...


@runtime_checkable
class WebhookEventRepository(Protocol):
    """Append-only persistence for inbound provider webhook events."""

    def append(self, txn: Txn, tenant_id: UUID, event: WebhookEvent) -> WebhookEvent: ...

    def get_by_provider_event_id(self, txn: Txn, provider_event_id: str) -> WebhookEvent | None:
        """Used for replay/dedup checks (Task 12)."""
        ...

    def update_status(
        self,
        txn: Txn,
        event_id: UUID,
        status: WebhookEventStatus,
        *,
        processed_at: datetime | None = None,
    ) -> None:
        """Advance a webhook event's status through the §13 pipeline.

        Lets the pipeline expose ``received/validated/processing/applied/
        rejected/duplicate/failed/retrying/dead-lettered`` on the persisted row
        without re-appending (webhook rows are not soft-deleted).
        """
        ...


@runtime_checkable
class ReconciliationRecordRepository(Protocol):
    """Append-only persistence for reconciliation outcomes (Task 13).

    Every reconciliation verdict — matched, auto-repaired, or flagged for manual
    review — leaves a row here, so an amount mismatch that was deliberately NOT
    auto-resolved is visible to a human rather than silently dropped.
    """

    def append(
        self, txn: Txn, tenant_id: UUID, record: ReconciliationRecord
    ) -> ReconciliationRecord: ...

    def get(self, txn: Txn, record_id: UUID) -> ReconciliationRecord | None: ...

    def list_unresolved(self, txn: Txn, *, limit: int = 100) -> list[ReconciliationRecord]:
        """Records awaiting human resolution (``resolved_at IS NULL``)."""
        ...


@runtime_checkable
class AuditEventRepository(Protocol):
    """Append-only audit trail (never updated, never deleted)."""

    def append(self, txn: Txn, tenant_id: UUID, event: AuditEvent) -> AuditEvent: ...


@runtime_checkable
class UnitOfWork(Protocol):
    """One DB transaction exposing every repository.

    Concrete implementations wrap a single framework transaction (SQLAlchemy
    ``Session`` / Django ``transaction.atomic``) and expose it as ``txn`` so
    the shared payment_core workflows can orchestrate lock → validate →
    apply → audit → commit identically on both frameworks.
    """

    # Read-only properties rather than plain attributes. Two reasons, both
    # deliberate: a unit of work's repositories must not be swappable mid-transaction,
    # and a Protocol *attribute* is invariant, so declaring them as attributes would
    # reject an implementation whose ``payments`` is a concrete
    # ``SqlAlchemyPaymentRepository`` instead of the port type itself — which is every
    # real implementation.
    @property
    def payments(self) -> PaymentRepository: ...

    @property
    def transactions(self) -> TransactionRepository: ...

    @property
    def refunds(self) -> RefundRepository: ...

    @property
    def idempotency(self) -> IdempotencyRepository: ...

    @property
    def webhook_events(self) -> WebhookEventRepository: ...

    @property
    def audit_events(self) -> AuditEventRepository: ...

    @property
    def reconciliations(self) -> ReconciliationRecordRepository: ...

    @property
    def txn(self) -> Txn:
        """The framework transaction handle for this unit of work.

        A read-only property rather than a plain attribute: the concrete
        implementations expose it as one (and raise if the unit of work has not been
        entered), and a Protocol attribute would require it to be settable, which
        would let a caller swap the handle mid-transaction.
        """
        ...

    def __enter__(self) -> UnitOfWork: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...
