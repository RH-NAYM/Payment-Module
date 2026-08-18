"""Django Unit of Work (Task 10).

Wraps one ``transaction.atomic()`` block (one DB transaction) and exposes the
six repository implementations plus ``txn`` / ``commit`` / ``rollback`` so the
shared ``payment_core`` workflows run identically here and on the FastAPI side.

Commit semantics: Django commits the transaction when the ``atomic`` block
exits cleanly, so ``commit()`` is a no-op here (it must be called by the shared
workflows for protocol symmetry). ``rollback()`` triggers a rollback via an
internal sentinel that the context manager suppresses. Because the shared
workflows complete idempotency records in the SAME transaction as the result
row, deferred-commit is safe (record + row commit together).
"""
from __future__ import annotations

from django.db import transaction

from django_gateway.apps.audit.repositories import DjangoAuditEventRepository
from django_gateway.apps.core.repositories import DjangoIdempotencyRepository
from django_gateway.apps.payments.repositories import (
    DjangoPaymentRepository,
    DjangoRefundRepository,
    DjangoTransactionRepository,
)
from django_gateway.apps.webhooks.repositories import DjangoWebhookEventRepository


class _Rollback(Exception):
    """Internal sentinel used to trigger an explicit rollback()."""


class DjangoUnitOfWork:
    """One DB transaction exposing all six repositories."""

    def __init__(self, using: str = "default") -> None:
        self._using = using
        self._atomic = None
        self.payments = DjangoPaymentRepository()
        self.transactions = DjangoTransactionRepository()
        self.refunds = DjangoRefundRepository()
        self.idempotency = DjangoIdempotencyRepository()
        self.webhook_events = DjangoWebhookEventRepository()
        self.audit_events = DjangoAuditEventRepository()

    @property
    def txn(self) -> str:
        if self._atomic is None:
            raise RuntimeError("UnitOfWork not entered; use it as a context manager")
        return self._using

    def __enter__(self) -> "DjangoUnitOfWork":
        self._atomic = transaction.atomic(using=self._using)
        self._atomic.__enter__()
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        try:
            if exc_type is not None:
                # atomic() rolls back here, then re-raises unless suppressed.
                self._atomic.__exit__(exc_type, exc_value, traceback)
                return exc_type is _Rollback  # suppress our own rollback sentinel
            self._atomic.__exit__(None, None, None)  # commit on clean exit
            return False
        finally:
            self._atomic = None

    def commit(self) -> None:
        """Committed when the enclosing ``atomic`` block exits cleanly."""
        return None

    def rollback(self) -> None:
        raise _Rollback()
