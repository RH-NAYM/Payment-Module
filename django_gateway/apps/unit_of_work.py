"""Django Unit of Work (Task 10).

Wraps one ``transaction.atomic()`` block (one DB transaction) and exposes every
repository implementation plus ``txn`` / ``commit`` / ``rollback`` so the
shared ``payment_core`` workflows run identically here and on the FastAPI side.

Commit semantics: Django commits the transaction when the ``atomic`` block
exits cleanly, so ``commit()`` is a no-op here (it must be called by the shared
workflows for protocol symmetry). Because the shared workflows complete
idempotency records in the SAME transaction as the result row, deferred-commit
is safe (record + row commit together).

``rollback()`` marks the atomic block for rollback via
``transaction.set_rollback(True)`` rather than raising. That distinction
matters: the shared ``payment_core`` services roll back and then *return* a
verdict (a rejected webhook, an unresolvable reconciliation), so a rollback that
raised would skip the return and discard the verdict. Marking instead means the
transaction is guaranteed to roll back at block exit while ordinary control flow
continues — identical observable behaviour to the SQLAlchemy side.
"""

from __future__ import annotations

from contextlib import AbstractContextManager
from types import TracebackType
from typing import Any

from django.db import transaction

from django_gateway.apps.audit.repositories import DjangoAuditEventRepository
from django_gateway.apps.core.repositories import DjangoIdempotencyRepository
from django_gateway.apps.payments.repositories import (
    DjangoPaymentRepository,
    DjangoRefundRepository,
    DjangoTransactionRepository,
)
from django_gateway.apps.reconciliation.repositories import (
    DjangoReconciliationRecordRepository,
)
from django_gateway.apps.webhooks.repositories import DjangoWebhookEventRepository


class DjangoUnitOfWork:
    """One DB transaction exposing every repository."""

    def __init__(self, using: str = "default") -> None:
        self._using = using
        # Django ships no type information, so the atomic block is typed as the
        # context manager it is rather than left bare.
        self._atomic: AbstractContextManager[Any] | None = None
        self.payments = DjangoPaymentRepository()
        self.transactions = DjangoTransactionRepository()
        self.refunds = DjangoRefundRepository()
        self.idempotency = DjangoIdempotencyRepository()
        self.webhook_events = DjangoWebhookEventRepository()
        self.audit_events = DjangoAuditEventRepository()
        self.reconciliations = DjangoReconciliationRecordRepository()

    @property
    def txn(self) -> str:
        if self._atomic is None:
            raise RuntimeError("UnitOfWork not entered; use it as a context manager")
        return self._using

    def __enter__(self) -> DjangoUnitOfWork:
        self._atomic = transaction.atomic(using=self._using)
        self._atomic.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        atomic = self._atomic
        if atomic is None:
            raise RuntimeError("UnitOfWork exited without being entered")
        try:
            if exc_type is not None:
                # atomic() rolls back here, then re-raises: never swallow.
                atomic.__exit__(exc_type, exc_value, traceback)
                return None
            # Commits on clean exit — or rolls back if rollback() marked it.
            atomic.__exit__(None, None, None)
            return None
        finally:
            self._atomic = None

    def commit(self) -> None:
        """Committed when the enclosing ``atomic`` block exits cleanly."""
        return None

    def rollback(self) -> None:
        """Mark this transaction for rollback without unwinding the caller.

        See the module docstring: the shared services roll back and then return
        a verdict, so this must not raise.
        """
        transaction.set_rollback(True, using=self._using)
