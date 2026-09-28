"""Test fixtures for the FastAPI gateway (Task 16).

The app is exercised against the in-memory Unit of Work (``payment_core.tests
.fakes``) and the Task 11 ``MockProvider``, so the whole HTTP surface is testable
without PostgreSQL. What is *not* faked is the thing under test: the real
middleware, the real dependency wiring, the real ``payment_core`` services, and
the real error mapping all run.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from decimal import Decimal
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from fastapi_gateway.app.core.settings import Settings
from fastapi_gateway.app.dependencies import (
    get_order_repository,
    get_uow_factory,
)
from fastapi_gateway.app.main import create_app
from fastapi_gateway.app.repositories.orders import (
    OrderNotFoundError,
    OrderNotPayableError,
    TrustedOrder,
)
from payment_core.money import Money
from payment_core.providers.mock import MockCreatePaymentRequest, MockProvider, SimulationMode
from payment_core.security.auth import JwtService, hash_api_key
from payment_core.security.rbac import Role
from payment_core.security.tenancy import TenantContext
from payment_core.tests.fakes import (
    FakeStore,
    FakeUnitOfWork,
    InMemoryIdempotencyService,
)

AMOUNT = Money(Decimal("100.00"), "BDT")


class FakeOrderRepository:
    """Stands in for the trusted order read (§65).

    Deliberately still *authoritative*: the amount lives here, on the server side,
    and the tests prove a client cannot influence it.
    """

    def __init__(self) -> None:
        self.orders: dict[tuple[UUID, UUID], TrustedOrder] = {}

    def add(
        self,
        *,
        tenant_id: UUID,
        amount: Money = AMOUNT,
        status: str = "CREATED",
        customer_id: UUID | None = None,
    ) -> TrustedOrder:
        order = TrustedOrder(
            order_id=uuid4(),
            tenant_id=tenant_id,
            amount=amount,
            customer_id=customer_id,
            status=status,
        )
        self.orders[(tenant_id, order.order_id)] = order
        return order

    def get_payable(self, txn, *, tenant_id: UUID, order_id: UUID) -> TrustedOrder:
        order = self.orders.get((tenant_id, order_id))
        if order is None:
            raise OrderNotFoundError(order_id)
        if order.status not in ("CREATED", "PENDING", "AWAITING_PAYMENT"):
            raise OrderNotPayableError(order_id, order.status)
        return order


@dataclass
class Harness:
    """Everything a test needs to drive the API."""

    client: TestClient
    app: object
    store: FakeStore
    provider: MockProvider
    orders: FakeOrderRepository
    tenant_id: UUID
    jwt: JwtService

    def token(self, *, roles=(Role.ADMIN,), tenant_id: UUID | None = None) -> str:
        token, _ = self.jwt.issue(
            subject="test-user",
            tenant_id=tenant_id or self.tenant_id,
            roles=set(roles),
        )
        return token

    def auth(self, **kwargs) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token(**kwargs)}"}

    def seed_provider_payment(self, *, amount: Money = AMOUNT, mode=SimulationMode.SUCCESS):
        """Create a payment at the provider and return its ids."""
        return self.provider.create_payment(
            MockCreatePaymentRequest(
                amount=amount,
                merchant_id=self.tenant_id,
                idempotency_key=f"seed-{uuid4().hex[:8]}",
                mode=mode,
            )
        )


@pytest.fixture
def harness() -> Iterator[Harness]:
    settings = Settings(
        ENVIRONMENT="test",
        JWT_SIGNING_KEY="x" * 48,
        JWT_KEY_ID="test",
        RATE_LIMIT_ENABLED=False,  # limits get their own dedicated tests
        ENABLED_PROVIDERS="mock",
    )
    app = create_app(settings)

    store = FakeStore()
    provider = MockProvider(default_mode=SimulationMode.SUCCESS)
    orders = FakeOrderRepository()
    tenant_id = uuid4()

    app.state.provider = provider
    app.state.idempotency_service = InMemoryIdempotencyService()
    app.state.webhook_tenant_id = tenant_id

    app.dependency_overrides[get_uow_factory] = lambda: lambda: FakeUnitOfWork(store)
    app.dependency_overrides[get_order_repository] = lambda: orders

    from fastapi_gateway.app.dependencies import get_jwt_service

    jwt = get_jwt_service(settings)
    app.dependency_overrides[get_jwt_service] = lambda: jwt
    # The middleware builds its own JWT service, so pin the same instance there.
    for middleware in app.user_middleware:
        # Starlette types `.cls` as a middleware factory protocol, which has no
        # declared __name__; at runtime it is the class we registered.
        if middleware.cls.__name__ == "AuthenticationMiddleware":  # type: ignore[attr-defined]
            middleware.kwargs["jwt_service_factory"] = lambda request: jwt

    with TestClient(app, raise_server_exceptions=False) as client:
        yield Harness(
            client=client,
            app=app,
            store=store,
            provider=provider,
            orders=orders,
            tenant_id=tenant_id,
            jwt=jwt,
        )
