"""Cross-framework consistency (Task 17 deliverable).

Runs the *same* business scenario through both applications and asserts they reach
the same domain state and return the same contract. This is the test that would
fail first if business logic were ever duplicated into a gateway and allowed to
drift — which is the failure mode ``GLOBAL_RULES`` is most concerned about.

Both apps are driven over HTTP, against the same in-memory Unit of Work
implementation and the same Task 11 mock provider, so the only variable is the web
framework.
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
from decimal import Decimal
from uuid import UUID, uuid4

import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "django_gateway.config.settings")
os.environ.setdefault("JWT_SIGNING_KEY", "x" * 48)
os.environ.setdefault("JWT_KEY_ID", "test")
os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("RATE_LIMIT_ENABLED", "0")

import django

django.setup()

from django.test import Client as DjangoClient  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from payment_core.contracts.checkout import (  # noqa: E402
    OrderNotFoundError,
    TrustedOrder,
)
from payment_core.domain.enums import PaymentStatus  # noqa: E402
from payment_core.money import Money  # noqa: E402
from payment_core.providers.mock import (  # noqa: E402
    MockCreatePaymentRequest,
    MockProvider,
    SimulationMode,
)
from payment_core.security.rbac import Role  # noqa: E402
from payment_core.tests.fakes import (  # noqa: E402
    FakeStore,
    FakeUnitOfWork,
    InMemoryIdempotencyService,
)
from payment_core.tests.providers.mock.scenarios import (  # noqa: E402
    make_payment,
    scenario_successful_payment,
)

AMOUNT = Money(Decimal("100.00"), "BDT")
ORDER_AMOUNT = Money(Decimal("1250.75"), "BDT")


def _now_iso() -> str:
    from payment_core.domain.clock import utcnow

    return utcnow().isoformat().replace("+00:00", "Z")


class _Orders:
    """The trusted order read, shared by both gateways in this test."""

    def __init__(self) -> None:
        self.orders: dict[tuple[UUID, UUID], TrustedOrder] = {}

    def add(self, *, tenant_id: UUID, amount: Money) -> TrustedOrder:
        order = TrustedOrder(order_id=uuid4(), tenant_id=tenant_id, amount=amount)
        self.orders[(tenant_id, order.order_id)] = order
        return order

    def get_payable(self, txn, *, tenant_id: UUID, order_id: UUID) -> TrustedOrder:
        order = self.orders.get((tenant_id, order_id))
        if order is None:
            raise OrderNotFoundError(order_id)
        return order.assert_payable()


class _Gateway:
    """One framework, driven over HTTP, with a normalized interface."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.store = FakeStore()
        self.provider = MockProvider(default_mode=SimulationMode.SUCCESS)
        self.orders = _Orders()
        self.tenant_id = uuid4()

    # -- normalized operations ------------------------------------------
    def create_payment(self, order, *, key: str) -> dict:
        raise NotImplementedError

    def get_payment(self, payment_id: str) -> dict:
        raise NotImplementedError

    def refund(self, payment_id: str, *, key: str, amount: str | None = None) -> dict:
        raise NotImplementedError

    def deliver_webhook(self, provider_payment_id: str) -> dict:
        raise NotImplementedError

    def reconcile(self) -> dict:
        raise NotImplementedError

    # -- shared helpers -------------------------------------------------
    def seed_provider_payment(self, amount: Money = AMOUNT):
        return self.provider.create_payment(
            MockCreatePaymentRequest(
                amount=amount,
                merchant_id=self.tenant_id,
                idempotency_key=f"seed-{uuid4().hex[:8]}",
                mode=SimulationMode.SUCCESS,
            )
        )

    def link_to_provider(self, payment_id: UUID, provider_payment_id: str, status):
        stored = self.store.payments[payment_id]
        self.store.payments[payment_id] = replace(
            stored, provider_payment_id=provider_payment_id, status=status
        )

    def webhook_body(self, provider_payment_id: str) -> tuple[dict, str, str]:
        webhook = self.provider.emit_webhook(provider_payment_id, timestamp=_now_iso())
        return (
            {
                "event_id": webhook.event_id,
                "event_type": webhook.event_type,
                "provider_payment_id": webhook.provider_payment_id,
                "payload": dict(webhook.payload),
            },
            webhook.signature,
            webhook.timestamp,
        )

    def local_status(self, payment_id: UUID) -> PaymentStatus:
        return self.store.payments[payment_id].status


class FastApiGateway(_Gateway):
    def __init__(self) -> None:
        super().__init__("fastapi")
        from fastapi_gateway.app.core.settings import Settings
        from fastapi_gateway.app.dependencies import (
            get_jwt_service,
            get_order_repository,
            get_uow_factory,
        )
        from fastapi_gateway.app.main import create_app

        settings = Settings(
            ENVIRONMENT="test",
            JWT_SIGNING_KEY="x" * 48,
            JWT_KEY_ID="test",
            RATE_LIMIT_ENABLED=False,
            ENABLED_PROVIDERS="mock",
        )
        app = create_app(settings)
        app.state.provider = self.provider
        app.state.idempotency_service = InMemoryIdempotencyService()
        app.state.webhook_tenant_id = self.tenant_id
        app.dependency_overrides[get_uow_factory] = lambda: lambda: FakeUnitOfWork(self.store)
        app.dependency_overrides[get_order_repository] = lambda: self.orders

        self.jwt = get_jwt_service(settings)
        app.dependency_overrides[get_jwt_service] = lambda: self.jwt
        for middleware in app.user_middleware:
            if middleware.cls.__name__ == "AuthenticationMiddleware":
                middleware.kwargs["jwt_service_factory"] = lambda request: self.jwt

        self._client_cm = TestClient(app, raise_server_exceptions=False)
        self.client = self._client_cm.__enter__()

    def close(self) -> None:
        self._client_cm.__exit__(None, None, None)

    def _auth(self, roles=(Role.ADMIN,)) -> dict[str, str]:
        token, _ = self.jwt.issue(subject="parity-user", tenant_id=self.tenant_id, roles=set(roles))
        return {"Authorization": f"Bearer {token}"}

    def create_payment(self, order, *, key: str) -> dict:
        response = self.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": key,
            },
            headers=self._auth(),
        )
        return {"status_code": response.status_code, "body": response.json()}

    def get_payment(self, payment_id: str) -> dict:
        response = self.client.get(f"/api/v1/payments/{payment_id}", headers=self._auth())
        return {"status_code": response.status_code, "body": response.json()}

    def refund(self, payment_id: str, *, key: str, amount: str | None = None) -> dict:
        body: dict = {"payment_id": payment_id, "idempotency_key": key}
        if amount is not None:
            body["amount"] = amount
        response = self.client.post("/api/v1/refunds", json=body, headers=self._auth())
        return {"status_code": response.status_code, "body": response.json()}

    def deliver_webhook(self, provider_payment_id: str) -> dict:
        body, signature, timestamp = self.webhook_body(provider_payment_id)
        response = self.client.post(
            "/api/v1/webhooks/mock",
            json=body,
            headers={"X-Signature": signature, "X-Timestamp": timestamp},
        )
        return {"status_code": response.status_code, "body": response.json()}

    def reconcile(self) -> dict:
        response = self.client.post(
            "/api/v1/reconciliation",
            json={"provider": "mock", "stale_after_seconds": 900},
            headers=self._auth(roles=(Role.FINANCE,)),
        )
        return {"status_code": response.status_code, "body": response.json()}


class DjangoGateway(_Gateway):
    def __init__(self) -> None:
        super().__init__("django")
        from django_gateway.apps import services
        from django_gateway.config.gateway_settings import get_gateway_settings

        services.reset_registry()
        get_gateway_settings(refresh=True)
        services.set_provider(self.provider)
        services.set_unit_of_work_factory(lambda: FakeUnitOfWork(self.store))
        services.set_order_repository(self.orders)
        services.set_idempotency_service(InMemoryIdempotencyService())
        services.set_webhook_tenant_id(self.tenant_id)
        self.jwt = services.build_jwt_service()
        self.client = DjangoClient()

    def close(self) -> None:
        from django_gateway.apps import services

        services.reset_registry()

    def _auth(self, roles=(Role.ADMIN,)) -> dict[str, str]:
        token, _ = self.jwt.issue(subject="parity-user", tenant_id=self.tenant_id, roles=set(roles))
        return {"HTTP_AUTHORIZATION": f"Bearer {token}"}

    def _post(self, path: str, body: dict, **extra) -> dict:
        response = self.client.post(
            path, data=json.dumps(body), content_type="application/json", **extra
        )
        return {"status_code": response.status_code, "body": response.json()}

    def create_payment(self, order, *, key: str) -> dict:
        return self._post(
            "/api/v1/payments",
            {
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": key,
            },
            **self._auth(),
        )

    def get_payment(self, payment_id: str) -> dict:
        response = self.client.get(f"/api/v1/payments/{payment_id}", **self._auth())
        return {"status_code": response.status_code, "body": response.json()}

    def refund(self, payment_id: str, *, key: str, amount: str | None = None) -> dict:
        body: dict = {"payment_id": payment_id, "idempotency_key": key}
        if amount is not None:
            body["amount"] = amount
        return self._post("/api/v1/refunds", body, **self._auth())

    def deliver_webhook(self, provider_payment_id: str) -> dict:
        body, signature, timestamp = self.webhook_body(provider_payment_id)
        response = self.client.post(
            "/api/v1/webhooks/mock",
            data=json.dumps(body),
            content_type="application/json",
            HTTP_X_SIGNATURE=signature,
            HTTP_X_TIMESTAMP=timestamp,
        )
        return {"status_code": response.status_code, "body": response.json()}

    def reconcile(self) -> dict:
        return self._post(
            "/api/v1/reconciliation",
            {"provider": "mock", "stale_after_seconds": 900},
            **self._auth(roles=(Role.FINANCE,)),
        )


@pytest.fixture
def gateways():
    """Both applications, side by side."""
    fastapi_gateway = FastApiGateway()
    django_gateway = DjangoGateway()
    try:
        yield fastapi_gateway, django_gateway
    finally:
        fastapi_gateway.close()
        django_gateway.close()


def _volatile(body: dict) -> dict:
    """Drop the fields that legitimately differ between two runs."""
    return {
        key: value
        for key, value in body.items()
        if key
        not in (
            "payment_id",
            "refund_id",
            "order_id",
            "created_at",
            "updated_at",
            "provider_payment_id",
            "provider_refund_id",
            "event_id",
            "correlation_id",
        )
    }


class TestCrossFrameworkParity:
    def test_the_full_lifecycle_produces_identical_state_and_responses(self, gateways):
        """create → webhook → COMPLETED → GET, on both frameworks."""
        results = {}
        for gateway in gateways:
            order = gateway.orders.add(tenant_id=gateway.tenant_id, amount=ORDER_AMOUNT)
            created = gateway.create_payment(order, key="parity-create-1")
            assert created["status_code"] == 201, (gateway.name, created)
            payment_id = created["body"]["payment_id"]

            # Link to the provider and advance to PENDING, as initiation would.
            provider_payment = gateway.seed_provider_payment(ORDER_AMOUNT)
            gateway.link_to_provider(
                UUID(payment_id),
                provider_payment.provider_payment_id,
                PaymentStatus.PENDING,
            )

            hook = gateway.deliver_webhook(provider_payment.provider_payment_id)
            assert hook["status_code"] == 200, (gateway.name, hook)

            fetched = gateway.get_payment(payment_id)
            results[gateway.name] = {
                "created": _volatile(created["body"]),
                "hook_status": hook["body"]["status"],
                "fetched": _volatile(fetched["body"]),
                "final_state": gateway.local_status(UUID(payment_id)),
            }

        fastapi_result = results["fastapi"]
        django_result = results["django"]

        # The same final domain state…
        assert fastapi_result["final_state"] == PaymentStatus.COMPLETED
        assert django_result["final_state"] == fastapi_result["final_state"]
        # …and the same contract on the wire.
        assert fastapi_result["hook_status"] == django_result["hook_status"] == "APPLIED"
        assert fastapi_result["created"] == django_result["created"]
        assert fastapi_result["fetched"] == django_result["fetched"]
        assert fastapi_result["fetched"]["amount"] == {
            "amount": "1250.75",
            "currency": "BDT",
        }

    def test_the_task_11_scenario_agrees_with_both_gateways(self, gateways):
        """``scenario_successful_payment()`` and both HTTP paths agree."""
        scenario = scenario_successful_payment(amount=ORDER_AMOUNT)
        assert scenario.status == PaymentStatus.COMPLETED

        for gateway in gateways:
            order = gateway.orders.add(tenant_id=gateway.tenant_id, amount=ORDER_AMOUNT)
            created = gateway.create_payment(order, key="parity-scenario-1")
            payment_id = UUID(created["body"]["payment_id"])
            provider_payment = gateway.seed_provider_payment(ORDER_AMOUNT)
            gateway.link_to_provider(
                payment_id, provider_payment.provider_payment_id, PaymentStatus.PENDING
            )
            gateway.deliver_webhook(provider_payment.provider_payment_id)
            assert gateway.local_status(payment_id) == scenario.status, gateway.name

    def test_partial_refunds_behave_identically(self, gateways):
        outcomes = {}
        for gateway in gateways:
            provider_payment = gateway.seed_provider_payment()
            payment = gateway.store.seed_payment(
                make_payment(
                    merchant_id=gateway.tenant_id,
                    amount=AMOUNT,
                    provider_payment_id=provider_payment.provider_payment_id,
                    status=PaymentStatus.COMPLETED,
                )
            )
            first = gateway.refund(str(payment.payment_id), key="parity-refund-1", amount="30.00")
            second = gateway.refund(str(payment.payment_id), key="parity-refund-2", amount="70.00")
            # Fully refunded is terminal, so a further refund is refused as
            # "not allowed" rather than as a ceiling breach.
            after_full = gateway.refund(
                str(payment.payment_id), key="parity-refund-3", amount="0.01"
            )

            # The ceiling itself, on a fresh payment with room left.
            second_provider = gateway.seed_provider_payment()
            partial_payment = gateway.store.seed_payment(
                make_payment(
                    merchant_id=gateway.tenant_id,
                    amount=AMOUNT,
                    provider_payment_id=second_provider.provider_payment_id,
                    status=PaymentStatus.COMPLETED,
                )
            )
            gateway.refund(str(partial_payment.payment_id), key="parity-ceil-1", amount="60.00")
            over = gateway.refund(
                str(partial_payment.payment_id), key="parity-ceil-2", amount="50.00"
            )

            outcomes[gateway.name] = {
                "first": _volatile(first["body"]),
                "second": _volatile(second["body"]),
                "after_full": (after_full["status_code"], after_full["body"]["code"]),
                "over": (over["status_code"], over["body"]["code"]),
                "final_state": gateway.local_status(payment.payment_id),
            }

        assert outcomes["fastapi"] == outcomes["django"]
        assert outcomes["fastapi"]["final_state"] == PaymentStatus.REFUNDED
        # Both refuse identically, because the rules are the core's.
        assert outcomes["fastapi"]["after_full"] == (409, "refund.not_allowed")
        assert outcomes["fastapi"]["over"] == (422, "refund.ceiling_exceeded")

    def test_error_responses_are_identical(self, gateways):
        """A given failure must produce the same status and code on both."""
        unknown = uuid4()
        for scenario in ("unauthenticated", "not_found", "forbidden"):
            shapes = {}
            for gateway in gateways:
                if scenario == "unauthenticated":
                    if gateway.name == "fastapi":
                        response = gateway.client.get(f"/api/v1/payments/{unknown}")
                        shapes[gateway.name] = (response.status_code, response.json()["code"])
                    else:
                        response = gateway.client.get(f"/api/v1/payments/{unknown}")
                        shapes[gateway.name] = (
                            response.status_code,
                            response.json()["code"],
                        )
                elif scenario == "not_found":
                    result = gateway.get_payment(str(unknown))
                    shapes[gateway.name] = (result["status_code"], result["body"]["code"])
                else:
                    foreign = gateway.store.seed_payment(
                        make_payment(
                            merchant_id=uuid4(),
                            amount=AMOUNT,
                            status=PaymentStatus.COMPLETED,
                        )
                    )
                    result = gateway.get_payment(str(foreign.payment_id))
                    shapes[gateway.name] = (result["status_code"], result["body"]["code"])
            assert shapes["fastapi"] == shapes["django"], scenario

    def test_cross_tenant_reads_are_refused_identically(self, gateways):
        for gateway in gateways:
            foreign = gateway.store.seed_payment(
                make_payment(merchant_id=uuid4(), amount=AMOUNT, status=PaymentStatus.COMPLETED)
            )
            result = gateway.get_payment(str(foreign.payment_id))
            assert result["status_code"] == 404, gateway.name
            assert result["body"]["code"] == "resource.not_found", gateway.name

    def test_a_non_finite_refund_amount_is_refused_identically(self, gateways):
        """Regression: "NaN" and "Infinity" are valid Decimal() input.

        Both parse without raising, and both then break rather than fail the checks
        that follow — comparing a NaN raises InvalidOperation, and a non-finite
        value's exponent is a marker string, so negating it raises TypeError. The
        Django side used to surface these as a 500 while FastAPI rejected them via
        Pydantic's ``gt=0``, which is exactly the kind of divergence this suite
        exists to catch. Both must now refuse them as validation errors.
        """
        outcomes: dict[str, dict[str, int]] = {}
        for gateway in gateways:
            provider_payment = gateway.seed_provider_payment()
            payment = gateway.store.seed_payment(
                make_payment(
                    merchant_id=gateway.tenant_id,
                    amount=AMOUNT,
                    provider_payment_id=provider_payment.provider_payment_id,
                    status=PaymentStatus.COMPLETED,
                )
            )
            statuses = {}
            for index, bad in enumerate(("NaN", "sNaN", "Infinity", "-Infinity")):
                response = gateway.refund(
                    str(payment.payment_id), key=f"parity-nonfinite-{index}", amount=bad
                )
                statuses[bad] = response["status_code"]
            outcomes[gateway.name] = statuses

        for name, statuses in outcomes.items():
            for bad, status in statuses.items():
                # A client error, never a 500 — and never an accepted refund.
                assert 400 <= status < 500, (name, bad, status)
        assert outcomes["fastapi"] == outcomes["django"], outcomes


class TestNoDuplicatedLogic:
    """Acceptance criterion: no business logic duplicated between the gateways."""

    def test_neither_gateway_reimplements_a_core_rule(self):
        """The core's rules must not be re-expressed in a gateway.

        A grep-level guard: the distinctive tokens of the state machine, the refund
        ceiling and the reconciliation classifier must appear only in
        ``payment_core``. If one shows up in a gateway, a rule has been copied out
        of the core and the two APIs can now drift.
        """
        import pathlib

        root = pathlib.Path(__file__).resolve().parents[2]
        # Call sites of shared helpers are legitimate; only re-definitions are a
        # copied rule, so the guard matches definitions rather than bare tokens.
        definitions = (
            "def refunded_total",
            "def can_transition",
            "TRANSITIONS: dict",
            "class MismatchKind",
        )
        offenders: list[str] = []
        for gateway in ("fastapi_gateway", "django_gateway"):
            for path in (root / gateway).rglob("*.py"):
                if "tests" in path.parts:
                    continue
                text = path.read_text(encoding="utf-8")
                for token in definitions:
                    if token in text:
                        offenders.append(f"{gateway}/{path.name}: defines {token!r}")
        assert not offenders, "a payment_core rule has been redefined in a gateway:\n" + "\n".join(
            offenders
        )

    def test_both_gateways_share_one_error_mapping(self):
        import django_gateway.apps.middleware as django_middleware
        from fastapi_gateway.app.core.errors import ERROR_MAP as fastapi_map
        from payment_core.contracts.http_errors import ERROR_MAP

        assert fastapi_map is ERROR_MAP
        assert django_middleware.map_exception.__module__ == ("payment_core.contracts.http_errors")

    def test_both_gateways_share_one_response_shaper(self):
        import django_gateway.apps.views as django_views
        import fastapi_gateway.app.api.v1 as fastapi_routes

        assert fastapi_routes.payment_to_dict is django_views.payment_to_dict, (
            "both gateways must serialize through the one shared contract"
        )
        assert fastapi_routes.refund_to_dict is django_views.refund_to_dict

    def test_both_gateways_share_one_route_classifier(self):
        import django_gateway.apps.middleware as django_middleware
        import fastapi_gateway.app.middleware as fastapi_middleware
        from payment_core.contracts.api_v1 import category_for_path

        assert fastapi_middleware.category_for_path is category_for_path
        assert django_middleware.category_for_path is category_for_path
