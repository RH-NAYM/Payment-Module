"""Test fixtures for the Django gateway (Task 17).

Mirrors the FastAPI harness in purpose, not in code: the app is exercised against
the in-memory Unit of Work and the Task 11 mock provider, while the real
middleware, views, ``payment_core`` services and shared error mapping all run.

Django is configured here rather than through ``pytest-django``'s database
machinery because these tests deliberately need **no** database: the repositories
are the in-memory fakes, so the suite runs anywhere.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from decimal import Decimal
from uuid import UUID, uuid4

import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "django_gateway.config.settings")
os.environ.setdefault("JWT_SIGNING_KEY", "x" * 48)
os.environ.setdefault("JWT_KEY_ID", "test")
os.environ.setdefault("ENVIRONMENT", "test")
# Limits get their own dedicated tests; the rest must not trip over them.
os.environ.setdefault("RATE_LIMIT_ENABLED", "0")

import django

django.setup()

from django.test import Client  # noqa: E402

from django_gateway.apps import services  # noqa: E402
from django_gateway.config.gateway_settings import get_gateway_settings  # noqa: E402
from payment_core.contracts.checkout import (  # noqa: E402
    OrderNotFoundError,
    TrustedOrder,
)
from payment_core.money import Money  # noqa: E402
from payment_core.providers.mock import (  # noqa: E402
    MockCreatePaymentRequest,
    MockProvider,
    SimulationMode,
)
from payment_core.security.auth import JwtService  # noqa: E402
from payment_core.security.rbac import Role  # noqa: E402
from payment_core.tests.fakes import (  # noqa: E402
    FakeStore,
    FakeUnitOfWork,
    InMemoryIdempotencyService,
)

AMOUNT = Money(Decimal("100.00"), "BDT")


class FakeOrderRepository:
    """Stands in for the trusted order read (§65), still server-authoritative."""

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
        return order.assert_payable()


@dataclass
class DjangoHarness:
    client: Client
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
        return {"HTTP_AUTHORIZATION": f"Bearer {self.token(**kwargs)}"}

    def seed_provider_payment(self, *, amount: Money = AMOUNT):
        return self.provider.create_payment(
            MockCreatePaymentRequest(
                amount=amount,
                merchant_id=self.tenant_id,
                idempotency_key=f"seed-{uuid4().hex[:8]}",
                mode=SimulationMode.SUCCESS,
            )
        )


@pytest.fixture
def harness() -> Iterator[DjangoHarness]:
    services.reset_registry()
    get_gateway_settings(refresh=True)

    store = FakeStore()
    provider = MockProvider(default_mode=SimulationMode.SUCCESS)
    orders = FakeOrderRepository()
    tenant_id = uuid4()

    services.set_provider(provider)
    services.set_unit_of_work_factory(lambda: FakeUnitOfWork(store))
    services.set_order_repository(orders)
    services.set_idempotency_service(InMemoryIdempotencyService())
    services.set_webhook_tenant_id(tenant_id)

    jwt = services.build_jwt_service()
    try:
        yield DjangoHarness(
            client=Client(),
            store=store,
            provider=provider,
            orders=orders,
            tenant_id=tenant_id,
            jwt=jwt,
        )
    finally:
        services.reset_registry()
