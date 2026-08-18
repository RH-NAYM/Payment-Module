"""FastAPI gateway — SQLAlchemy repository layer (Task 10).

Implements the ``payment_core.ports.repositories`` contracts against the
Task 09 SQLAlchemy schema. ORM model types never cross the ``payment_core``
boundary — everything is converted to/from domain entities in ``mappers``.
"""
from fastapi_gateway.app.repositories.sqlalchemy_repositories import (
    SqlAlchemyAuditEventRepository,
    SqlAlchemyIdempotencyRepository,
    SqlAlchemyPaymentRepository,
    SqlAlchemyRefundRepository,
    SqlAlchemyTransactionRepository,
    SqlAlchemyWebhookEventRepository,
)
from fastapi_gateway.app.repositories.unit_of_work import SqlAlchemyUnitOfWork

__all__ = [
    "SqlAlchemyPaymentRepository",
    "SqlAlchemyTransactionRepository",
    "SqlAlchemyRefundRepository",
    "SqlAlchemyIdempotencyRepository",
    "SqlAlchemyWebhookEventRepository",
    "SqlAlchemyAuditEventRepository",
    "SqlAlchemyUnitOfWork",
]

