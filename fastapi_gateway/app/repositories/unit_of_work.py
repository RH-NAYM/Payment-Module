"""SQLAlchemy Unit of Work (FastAPI side, Task 10).

Wraps one SQLAlchemy :class:`Session` (one DB transaction) and exposes every
repository implementation plus ``txn`` / ``commit`` / ``rollback`` so the
shared ``payment_core`` workflows run identically on this framework.
"""

from __future__ import annotations

from collections.abc import Callable
from types import TracebackType

from sqlalchemy.orm import Session

from fastapi_gateway.app.infrastructure.db import session as _session_module
from fastapi_gateway.app.repositories.sqlalchemy_repositories import (
    SqlAlchemyAuditEventRepository,
    SqlAlchemyIdempotencyRepository,
    SqlAlchemyPaymentRepository,
    SqlAlchemyReconciliationRecordRepository,
    SqlAlchemyRefundRepository,
    SqlAlchemyTransactionRepository,
    SqlAlchemyWebhookEventRepository,
)


class SqlAlchemyUnitOfWork:
    """One DB transaction exposing every repository."""

    def __init__(self, session_factory: Callable[[], Session] | None = None) -> None:
        self._session_factory = session_factory or _session_module.session_factory
        self._session: Session | None = None
        self.payments = SqlAlchemyPaymentRepository()
        self.transactions = SqlAlchemyTransactionRepository()
        self.refunds = SqlAlchemyRefundRepository()
        self.idempotency = SqlAlchemyIdempotencyRepository()
        self.webhook_events = SqlAlchemyWebhookEventRepository()
        self.audit_events = SqlAlchemyAuditEventRepository()
        self.reconciliations = SqlAlchemyReconciliationRecordRepository()

    @property
    def txn(self) -> Session:
        if self._session is None:
            raise RuntimeError("UnitOfWork not entered; use it as a context manager")
        return self._session

    def __enter__(self) -> SqlAlchemyUnitOfWork:
        self._session = self._session_factory()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        session = self._session
        if session is None:
            raise RuntimeError("UnitOfWork exited without being entered")
        try:
            if exc_type is not None:
                session.rollback()
        finally:
            session.close()
        # never swallow exceptions
        return None

    def commit(self) -> None:
        self.txn.commit()

    def rollback(self) -> None:
        self.txn.rollback()
