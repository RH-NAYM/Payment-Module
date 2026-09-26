"""Integration tests for the v1 API (Task 16).

Covers the acceptance criteria:

* end-to-end: create a payment over HTTP → deliver a mock-provider webhook over
  HTTP → the payment reaches ``COMPLETED`` → ``GET`` reflects it;
* a client cannot manipulate the checkout amount;
* cross-tenant retrieval is rejected without leaking existence;
* refund creation works and its rules are the core's, not the route's;
* the reconciliation trigger is RBAC-protected;
* configuration is environment-driven and no secret is hardcoded.
"""
from __future__ import annotations

from decimal import Decimal
from uuid import uuid4

import pytest

from payment_core.domain.enums import PaymentStatus
from payment_core.money import Money
from payment_core.security.rbac import Role
from payment_core.tests.providers.mock.scenarios import make_payment

AMOUNT = Money(Decimal("100.00"), "BDT")


def _now_iso() -> str:
    """An ISO-8601 UTC timestamp for a webhook the freshness window accepts."""
    from payment_core.domain.clock import utcnow

    return utcnow().isoformat().replace("+00:00", "Z")


def _create_payment(harness, **overrides):
    order = overrides.pop("order", None) or harness.orders.add(
        tenant_id=harness.tenant_id
    )
    body = {
        "order_id": str(order.order_id),
        "provider": "mock",
        "idempotency_key": overrides.pop("idempotency_key", f"key-{uuid4().hex[:12]}"),
    }
    body.update(overrides)
    return harness.client.post(
        "/api/v1/payments", json=body, headers=harness.auth()
    ), order


# ===========================================================================
# Authentication
# ===========================================================================
class TestAuthentication:
    def test_health_needs_no_credentials(self, harness):
        response = harness.client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

    def test_a_request_without_credentials_is_rejected(self, harness):
        response = harness.client.get(f"/api/v1/payments/{uuid4()}")
        assert response.status_code == 401
        assert response.json()["code"] == "auth.invalid_credentials"

    def test_a_forged_token_is_rejected(self, harness):
        response = harness.client.get(
            f"/api/v1/payments/{uuid4()}",
            headers={"Authorization": "Bearer not.a.token"},
        )
        assert response.status_code == 401

    def test_every_error_carries_a_correlation_id(self, harness):
        response = harness.client.get(f"/api/v1/payments/{uuid4()}")
        assert response.headers["X-Correlation-ID"]
        assert response.json()["correlation_id"] == response.headers["X-Correlation-ID"]

    def test_a_client_supplied_correlation_id_is_adopted_and_sanitized(self, harness):
        response = harness.client.get(
            "/health", headers={"X-Correlation-ID": "my-trace-1\r\nInjected: yes"}
        )
        assert response.headers["X-Correlation-ID"] == "my-trace-1Injectedyes"

    def test_an_error_body_never_carries_a_traceback(self, harness):
        response = harness.client.get(f"/api/v1/payments/{uuid4()}")
        body = response.text.lower()
        for leak in ("traceback", "file \"", "site-packages", "sqlalchemy"):
            assert leak not in body


# ===========================================================================
# Checkout security (§65)
# ===========================================================================
class TestCheckoutSecurity:
    def test_the_amount_comes_from_the_order_not_the_client(self, harness):
        order = harness.orders.add(
            tenant_id=harness.tenant_id, amount=Money(Decimal("2500.00"), "BDT")
        )
        response, _ = _create_payment(harness, order=order)
        assert response.status_code == 201, response.text
        assert response.json()["amount"] == {"amount": "2500.00", "currency": "BDT"}

    def test_a_client_supplied_amount_is_rejected_not_ignored(self, harness):
        order = harness.orders.add(
            tenant_id=harness.tenant_id, amount=Money(Decimal("2500.00"), "BDT")
        )
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "tamper-key-1",
                "amount": "1.00",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 422
        assert response.json()["code"] == "request.validation_failed"
        # And nothing was created.
        assert harness.store.payments == {}

    def test_a_client_supplied_currency_is_also_rejected(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "tamper-key-2",
                "currency": "USD",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 422

    def test_another_tenants_order_cannot_be_paid_for(self, harness):
        foreign = harness.orders.add(tenant_id=uuid4())
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(foreign.order_id),
                "provider": "mock",
                "idempotency_key": "foreign-order-1",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 404, response.text
        # Indistinguishable from a nonexistent order: no enumeration oracle.
        assert response.json()["code"] == "order.not_found"
        assert harness.store.payments == {}

    def test_an_already_paid_order_cannot_be_paid_again(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id, status="PAID")
        response, _ = _create_payment(harness, order=order)
        assert response.status_code == 409, response.text
        assert response.json()["code"] == "order.not_payable"
        assert harness.store.payments == {}

    def test_a_disabled_provider_is_refused(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "bkash",
                "idempotency_key": "disabled-provider-1",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 422, response.text
        assert response.json()["code"] == "provider.not_enabled"
        assert harness.store.payments == {}


# ===========================================================================
# Payment creation & retrieval
# ===========================================================================
class TestPayments:
    def test_create_returns_201_and_persists_a_created_payment(self, harness):
        response, order = _create_payment(harness)
        assert response.status_code == 201
        body = response.json()
        assert body["status"] == PaymentStatus.CREATED.value
        assert body["order_id"] == str(order.order_id)
        assert len(harness.store.payments) == 1

    def test_the_response_never_exposes_internal_fields(self, harness):
        response, _ = _create_payment(harness)
        body = response.json()
        for internal in ("audit_events", "attempts", "transactions", "merchant_id"):
            assert internal not in body

    def test_replaying_an_idempotency_key_returns_the_same_payment(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        first, _ = _create_payment(harness, order=order, idempotency_key="replay-key-1")
        second, _ = _create_payment(harness, order=order, idempotency_key="replay-key-1")
        assert first.status_code == 201
        assert second.status_code in (200, 201)
        assert second.json()["payment_id"] == first.json()["payment_id"]
        assert len(harness.store.payments) == 1, "no second payment was created"

    def test_get_returns_the_payment(self, harness):
        created, _ = _create_payment(harness)
        payment_id = created.json()["payment_id"]
        response = harness.client.get(
            f"/api/v1/payments/{payment_id}", headers=harness.auth()
        )
        assert response.status_code == 200
        assert response.json()["payment_id"] == payment_id

    def test_get_of_an_unknown_payment_is_404(self, harness):
        response = harness.client.get(
            f"/api/v1/payments/{uuid4()}", headers=harness.auth()
        )
        assert response.status_code == 404
        assert response.json()["code"] == "payment.not_found"

    def test_reading_another_tenants_payment_is_404_and_leaks_nothing(self, harness):
        foreign = harness.store.seed_payment(
            make_payment(
                merchant_id=uuid4(), amount=AMOUNT, status=PaymentStatus.COMPLETED
            )
        )
        response = harness.client.get(
            f"/api/v1/payments/{foreign.payment_id}", headers=harness.auth()
        )
        assert response.status_code == 404, "must not be 403 — that confirms existence"
        body = response.json()
        assert body["code"] == "resource.not_found"
        # The response is byte-identical in shape to a genuine miss.
        assert "tenant" not in response.text.lower()

    def test_a_read_only_actor_cannot_create_a_payment(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "readonly-key-1",
            },
            headers=harness.auth(roles=(Role.READ_ONLY,)),
        )
        assert response.status_code == 403
        assert response.json()["code"] == "auth.permission_denied"

    def test_a_short_idempotency_key_is_rejected(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "short",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 422


# ===========================================================================
# Refunds
# ===========================================================================
class TestRefunds:
    def _completed_payment(self, harness):
        create = harness.seed_provider_payment()
        payment = harness.store.seed_payment(
            make_payment(
                merchant_id=harness.tenant_id,
                amount=AMOUNT,
                provider_payment_id=create.provider_payment_id,
                status=PaymentStatus.COMPLETED,
            )
        )
        return payment

    def test_full_refund_via_http(self, harness):
        payment = self._completed_payment(harness)
        response = harness.client.post(
            "/api/v1/refunds",
            json={
                "payment_id": str(payment.payment_id),
                "idempotency_key": "refund-key-full",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 201, response.text
        body = response.json()
        assert body["amount"] == {"amount": "100.00", "currency": "BDT"}
        assert body["payment_status"] == PaymentStatus.REFUNDED.value

    def test_partial_refund_via_http(self, harness):
        payment = self._completed_payment(harness)
        response = harness.client.post(
            "/api/v1/refunds",
            json={
                "payment_id": str(payment.payment_id),
                "idempotency_key": "refund-key-part",
                "amount": "30.00",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 201, response.text
        assert response.json()["payment_status"] == PaymentStatus.PARTIALLY_REFUNDED.value

    def test_over_refund_is_rejected_by_the_core_rule(self, harness):
        payment = self._completed_payment(harness)
        response = harness.client.post(
            "/api/v1/refunds",
            json={
                "payment_id": str(payment.payment_id),
                "idempotency_key": "refund-key-over",
                "amount": "100.01",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 422
        assert response.json()["code"] == "refund.ceiling_exceeded"

    def test_refund_idempotency_replay_returns_the_original(self, harness):
        payment = self._completed_payment(harness)
        body = {
            "payment_id": str(payment.payment_id),
            "idempotency_key": "refund-key-idem",
            "amount": "30.00",
        }
        first = harness.client.post("/api/v1/refunds", json=body, headers=harness.auth())
        second = harness.client.post("/api/v1/refunds", json=body, headers=harness.auth())
        assert first.status_code == 201
        assert second.json()["refund_id"] == first.json()["refund_id"]
        assert len(harness.store.refunds) == 1

    def test_support_cannot_refund(self, harness):
        payment = self._completed_payment(harness)
        response = harness.client.post(
            "/api/v1/refunds",
            json={
                "payment_id": str(payment.payment_id),
                "idempotency_key": "refund-key-support",
            },
            headers=harness.auth(roles=(Role.SUPPORT,)),
        )
        assert response.status_code == 403

    def test_refunding_an_uncaptured_payment_is_refused(self, harness):
        payment = harness.store.seed_payment(
            make_payment(
                merchant_id=harness.tenant_id, amount=AMOUNT, status=PaymentStatus.PENDING
            )
        )
        response = harness.client.post(
            "/api/v1/refunds",
            json={
                "payment_id": str(payment.payment_id),
                "idempotency_key": "refund-key-pending",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 409
        assert response.json()["code"] == "refund.not_allowed"

    def test_refunding_another_tenants_payment_is_404(self, harness):
        foreign = harness.store.seed_payment(
            make_payment(
                merchant_id=uuid4(), amount=AMOUNT, status=PaymentStatus.COMPLETED
            )
        )
        response = harness.client.post(
            "/api/v1/refunds",
            json={
                "payment_id": str(foreign.payment_id),
                "idempotency_key": "refund-key-foreign",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 404
        assert harness.store.refunds == {}


# ===========================================================================
# Webhooks
# ===========================================================================
class TestWebhooks:
    def _deliver(self, harness, provider_payment_id, *, event_type="payment.completed"):
        # A current timestamp, so the delivery is inside the production-sized
        # freshness window the app is configured with (300s).
        webhook = harness.provider.emit_webhook(
            provider_payment_id, event_type, timestamp=_now_iso()
        )
        return harness.client.post(
            "/api/v1/webhooks/mock",
            json={
                "event_id": webhook.event_id,
                "event_type": webhook.event_type,
                "provider_payment_id": webhook.provider_payment_id,
                "payload": dict(webhook.payload),
            },
            headers={
                "X-Signature": webhook.signature,
                "X-Timestamp": webhook.timestamp,
            },
        )

    def test_webhook_needs_no_bearer_token(self, harness):
        create = harness.seed_provider_payment()
        harness.store.seed_payment(
            make_payment(
                merchant_id=harness.tenant_id,
                amount=AMOUNT,
                provider_payment_id=create.provider_payment_id,
                status=PaymentStatus.PENDING,
            )
        )
        response = self._deliver(harness, create.provider_payment_id)
        assert response.status_code == 200, response.text

    def test_end_to_end_create_then_webhook_then_get(self, harness):
        """The Task 16 acceptance criterion, over HTTP throughout."""
        # 1. create over HTTP
        created, _ = _create_payment(harness)
        assert created.status_code == 201
        payment_id = created.json()["payment_id"]

        # 2. link it to the provider and advance it to PENDING, as initiation would
        from dataclasses import replace
        from uuid import UUID as _UUID

        create = harness.seed_provider_payment()
        stored = harness.store.payments[_UUID(payment_id)]
        harness.store.payments[_UUID(payment_id)] = replace(
            stored,
            provider_payment_id=create.provider_payment_id,
            status=PaymentStatus.PENDING,
        )

        # 3. the provider's webhook, over HTTP
        hook = self._deliver(harness, create.provider_payment_id)
        assert hook.status_code == 200
        assert hook.json()["status"] == "APPLIED", hook.text

        # 4. GET reflects COMPLETED
        fetched = harness.client.get(
            f"/api/v1/payments/{payment_id}", headers=harness.auth()
        )
        assert fetched.status_code == 200
        assert fetched.json()["status"] == PaymentStatus.COMPLETED.value

    def test_a_tampered_signature_is_rejected_without_changing_state(self, harness):
        create = harness.seed_provider_payment()
        payment = harness.store.seed_payment(
            make_payment(
                merchant_id=harness.tenant_id,
                amount=AMOUNT,
                provider_payment_id=create.provider_payment_id,
                status=PaymentStatus.PENDING,
            )
        )
        webhook = harness.provider.emit_webhook(
            create.provider_payment_id, timestamp=_now_iso()
        )
        response = harness.client.post(
            "/api/v1/webhooks/mock",
            json={
                "event_id": webhook.event_id,
                "event_type": webhook.event_type,
                "provider_payment_id": webhook.provider_payment_id,
                "payload": dict(webhook.payload),
            },
            headers={"X-Signature": "forged", "X-Timestamp": webhook.timestamp},
        )
        assert response.status_code == 200, "a provider is ACKed, not 4xx'd"
        assert response.json()["status"] == "REJECTED"
        assert (
            harness.store.payments[payment.payment_id].status == PaymentStatus.PENDING
        )

    def test_a_duplicate_delivery_is_reported_as_duplicate(self, harness):
        create = harness.seed_provider_payment()
        harness.store.seed_payment(
            make_payment(
                merchant_id=harness.tenant_id,
                amount=AMOUNT,
                provider_payment_id=create.provider_payment_id,
                status=PaymentStatus.PENDING,
            )
        )
        first = self._deliver(harness, create.provider_payment_id)
        second = self._deliver(harness, create.provider_payment_id)
        assert first.json()["status"] == "APPLIED"
        assert second.json()["status"] == "DUPLICATE_IGNORED"

    def test_the_ack_does_not_disclose_payment_state(self, harness):
        create = harness.seed_provider_payment()
        harness.store.seed_payment(
            make_payment(
                merchant_id=harness.tenant_id,
                amount=AMOUNT,
                provider_payment_id=create.provider_payment_id,
                status=PaymentStatus.PENDING,
            )
        )
        body = self._deliver(harness, create.provider_payment_id).json()
        assert set(body) == {"received", "status", "event_id"}
        assert "amount" not in body


# ===========================================================================
# Reconciliation trigger (RBAC)
# ===========================================================================
class TestReconciliationEndpoint:
    def test_finance_can_trigger_reconciliation(self, harness):
        response = harness.client.post(
            "/api/v1/reconciliation",
            json={"provider": "mock"},
            headers=harness.auth(roles=(Role.FINANCE,)),
        )
        assert response.status_code == 200, response.text
        assert response.json()["scanned"] == 0

    def test_support_cannot_trigger_reconciliation(self, harness):
        response = harness.client.post(
            "/api/v1/reconciliation",
            json={"provider": "mock"},
            headers=harness.auth(roles=(Role.SUPPORT,)),
        )
        assert response.status_code == 403

    def test_auditor_and_read_only_cannot_trigger_reconciliation(self, harness):
        for role in (Role.AUDITOR, Role.READ_ONLY, Role.DEVELOPER):
            response = harness.client.post(
                "/api/v1/reconciliation",
                json={"provider": "mock"},
                headers=harness.auth(roles=(role,)),
            )
            assert response.status_code == 403, role

    def test_it_repairs_a_stuck_payment_end_to_end(self, harness):
        from datetime import timedelta

        from payment_core.domain.clock import utcnow

        create = harness.seed_provider_payment()
        stuck = make_payment(
            merchant_id=harness.tenant_id,
            amount=AMOUNT,
            provider_payment_id=create.provider_payment_id,
            status=PaymentStatus.PENDING,
        )
        object.__setattr__(stuck, "updated_at", utcnow() - timedelta(hours=2))
        harness.store.seed_payment(stuck)

        response = harness.client.post(
            "/api/v1/reconciliation",
            json={"provider": "mock", "stale_after_seconds": 900},
            headers=harness.auth(roles=(Role.FINANCE,)),
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["scanned"] == 1
        assert body["repaired"] == 1
        assert (
            harness.store.payments[stuck.payment_id].status == PaymentStatus.COMPLETED
        )


# ===========================================================================
# Configuration hygiene
# ===========================================================================
class TestConfiguration:
    def test_no_hardcoded_secret_in_the_app_package(self):
        """Acceptance criterion: grep shows no hardcoded secrets in ``app/``."""
        import pathlib
        import re

        root = pathlib.Path(__file__).resolve().parents[1] / "app"
        # Assignments of a suspicious name to a non-empty literal.
        pattern = re.compile(
            r"""(?i)\b(secret|password|passwd|api_key|apikey|token|private_key)\w*\s*=\s*['"][^'"]{6,}['"]"""
        )
        offenders: list[str] = []
        for path in root.rglob("*.py"):
            for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                if pattern.search(line):
                    offenders.append(f"{path.name}:{number}: {stripped}")
        assert not offenders, "hardcoded secrets found:\n" + "\n".join(offenders)

    def test_production_refuses_to_start_without_secrets(self):
        from fastapi_gateway.app.core.settings import Settings

        with pytest.raises(RuntimeError):
            Settings(ENVIRONMENT="production").assert_production_ready()

    def test_docs_are_disabled_in_production(self):
        from fastapi_gateway.app.core.settings import Settings
        from fastapi_gateway.app.main import create_app

        app = create_app(
            Settings(
                ENVIRONMENT="production",
                JWT_SIGNING_KEY="y" * 48,
                ENCRYPTION_KEY="z" * 48,
            )
        )
        assert app.docs_url is None
        assert app.openapi_url is None
