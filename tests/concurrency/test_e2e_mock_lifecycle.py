"""End-to-end lifecycle (Task 11 acceptance criterion #3).

Drives a payment from ``CREATED`` to ``COMPLETED`` using **only**
``payment_core`` services + ``MockProvider`` + the Task 10 repositories against
a real PostgreSQL — with no HTTP framework in the loop. This proves the
framework-independent core is genuinely functional on its own.

Path walked: create payment (CREATED, via the shared idempotent workflow) ->
provider init (MockProvider) -> transition INITIATED -> provider settles
(SUCCESS) -> transition COMPLETED. Persisted state and the audit trail are
verified straight from the database.
"""

from __future__ import annotations

from decimal import Decimal
from uuid import uuid4

from fastapi_gateway.app.infrastructure.db.models import (
    AuditEvent as OrmAuditEvent,
)
from fastapi_gateway.app.infrastructure.db.models import Payment as OrmPayment
from fastapi_gateway.app.repositories.unit_of_work import SqlAlchemyUnitOfWork
from payment_core.domain.enums import AuditAction, PaymentStatus
from payment_core.domain.payment import Payment
from payment_core.money import Money
from payment_core.providers.mock import (
    MockCreatePaymentRequest,
    MockProvider,
    ProviderStatus,
    SimulationMode,
)
from payment_core.providers.registry import ProviderRegistry
from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.postgres_idempotency import PostgresIdempotencyService
from payment_core.services.repository_workflows import (
    create_payment_idempotently,
    execute_state_transition,
)

AMOUNT = Money(Decimal("100.00"), "BDT")


def test_payment_created_to_completed_end_to_end(db):
    # The provider goes through the registry — business logic is untouched
    # (criterion #4). The mock is resolved by name like any real provider.
    registry = ProviderRegistry()
    registry.register(MockProvider)
    provider = registry.get("mock")

    idem = PostgresIdempotencyService(connect=db.raw_connect, tenant_id=db.tenant_id)
    key = f"e2e-{uuid4()}"

    # 1. Create the payment (persisted CREATED) via the shared workflow.
    def build_payment():
        return Payment(
            payment_id=uuid4(),
            merchant_id=db.tenant_id,
            amount=AMOUNT,
            status=PaymentStatus.CREATED,
            idempotency_key=key,
        )

    with SqlAlchemyUnitOfWork(db.session_factory) as uow:
        outcome = create_payment_idempotently(
            uow=uow,
            idem=idem,
            tenant_id=db.tenant_id,
            key=key,
            scope="payments",
            fingerprint="fp-e2e",
            operation=IdempotentOperation.CREATE_PAYMENT,
            build_payment=build_payment,
        )
    assert outcome.payment is not None
    assert outcome.payment.status == PaymentStatus.CREATED
    payment_id = outcome.payment.payment_id

    # 2. Initiate at the provider: CREATED -> INITIATED.
    with SqlAlchemyUnitOfWork(db.session_factory) as uow:
        execute_state_transition(
            uow=uow, payment_id=payment_id, target=PaymentStatus.INITIATED, actor="e2e"
        )

    # 3. The provider settles synchronously (SUCCESS mode).
    create = provider.create_payment(
        MockCreatePaymentRequest(
            amount=AMOUNT,
            merchant_id=db.tenant_id,
            idempotency_key=key,
            mode=SimulationMode.SUCCESS,
        )
    )
    assert create.status == ProviderStatus.COMPLETED
    # The provider itself agrees the payment is settled (verification path).
    assert provider.get_payment(create.provider_payment_id).status == ProviderStatus.COMPLETED

    # 4. Complete locally: INITIATED -> COMPLETED.
    with SqlAlchemyUnitOfWork(db.session_factory) as uow:
        execute_state_transition(
            uow=uow, payment_id=payment_id, target=PaymentStatus.COMPLETED, actor="e2e"
        )

    # 5. Verify the persisted record and the audit trail.
    session = db.session_factory()
    try:
        row = session.get(OrmPayment, payment_id)
        assert row is not None
        assert row.status == PaymentStatus.COMPLETED.value
        audits = (
            session.query(OrmAuditEvent)
            .filter(
                OrmAuditEvent.entity_id == payment_id,
                OrmAuditEvent.tenant_id == db.tenant_id,
            )
            .all()
        )
    finally:
        session.close()

    actions = [a.action for a in audits]
    assert actions.count(AuditAction.CREATED.value) == 1
    assert actions.count(AuditAction.STATE_TRANSITION.value) == 2
