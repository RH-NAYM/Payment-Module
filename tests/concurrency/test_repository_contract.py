"""Task 10 acceptance criterion: "Both frameworks' repositories satisfy the same
``payment_core`` interfaces (verified by a shared contract test suite)".

The ports in ``payment_core.ports.repositories`` are ``@runtime_checkable``
Protocols, so this contract test asserts that the concrete SQLAlchemy (FastAPI)
and Django ORM repository/UnitOfWork classes structurally satisfy them without
needing a live database. It intentionally imports only the public implementations
and the abstract ports — no ORM model type is exercised here.
"""

from __future__ import annotations

from payment_core.ports.repositories import (
    AuditEventRepository,
    IdempotencyRepository,
    PaymentRepository,
    RefundRepository,
    TransactionRepository,
    UnitOfWork,
    WebhookEventRepository,
)


def test_fastapi_sqlalchemy_repos_satisfy_core_ports():
    from fastapi_gateway.app.repositories import (
        SqlAlchemyAuditEventRepository,
        SqlAlchemyIdempotencyRepository,
        SqlAlchemyPaymentRepository,
        SqlAlchemyRefundRepository,
        SqlAlchemyTransactionRepository,
        SqlAlchemyUnitOfWork,
        SqlAlchemyWebhookEventRepository,
    )

    assert isinstance(SqlAlchemyPaymentRepository(), PaymentRepository)
    assert isinstance(SqlAlchemyTransactionRepository(), TransactionRepository)
    assert isinstance(SqlAlchemyRefundRepository(), RefundRepository)
    assert isinstance(SqlAlchemyIdempotencyRepository(), IdempotencyRepository)
    assert isinstance(SqlAlchemyWebhookEventRepository(), WebhookEventRepository)
    assert isinstance(SqlAlchemyAuditEventRepository(), AuditEventRepository)
    assert isinstance(SqlAlchemyUnitOfWork(), UnitOfWork)


def test_django_orm_repos_satisfy_core_ports():
    import os

    try:
        import django
        from django.apps import apps
    except Exception:  # pragma: no cover - Django not installed
        import pytest

        pytest.skip("Django is not installed")

    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "django_gateway.config.settings")
    if not apps.ready:
        django.setup()

    from django_gateway.apps.audit.repositories import DjangoAuditEventRepository
    from django_gateway.apps.core.repositories import DjangoIdempotencyRepository
    from django_gateway.apps.payments.repositories import (
        DjangoPaymentRepository,
        DjangoRefundRepository,
        DjangoTransactionRepository,
    )
    from django_gateway.apps.unit_of_work import DjangoUnitOfWork
    from django_gateway.apps.webhooks.repositories import DjangoWebhookEventRepository

    assert isinstance(DjangoPaymentRepository(), PaymentRepository)
    assert isinstance(DjangoTransactionRepository(), TransactionRepository)
    assert isinstance(DjangoRefundRepository(), RefundRepository)
    assert isinstance(DjangoIdempotencyRepository(), IdempotencyRepository)
    assert isinstance(DjangoWebhookEventRepository(), WebhookEventRepository)
    assert isinstance(DjangoAuditEventRepository(), AuditEventRepository)
    assert isinstance(DjangoUnitOfWork(), UnitOfWork)
