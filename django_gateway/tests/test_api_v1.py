"""Integration tests for the Django v1 API (Task 17).

Mirrors the FastAPI coverage: payment creation, retrieval (including cross-tenant
rejection), refunds, webhook ingestion, and the RBAC-protected reconciliation
trigger — proving the same ``payment_core`` drives both frameworks.
"""
from __future__ import annotations

import json
from decimal import Decimal
from uuid import uuid4

from payment_core.domain.enums import AuditAction, PaymentStatus
from payment_core.money import Money
from payment_core.security.rbac import Role
from payment_core.tests.providers.mock.scenarios import make_payment

AMOUNT = Money(Decimal("100.00"), "BDT")


def _now_iso() -> str:
    from payment_core.domain.clock import utcnow

    return utcnow().isoformat().replace("+00:00", "Z")


def _post(harness, path, body, **extra):
    return harness.client.post(
        path, data=json.dumps(body), content_type="application/json", **extra
    )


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
    return _post(harness, "/api/v1/payments", body, **harness.auth()), order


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
            f"/api/v1/payments/{uuid4()}", HTTP_AUTHORIZATION="Bearer not.a.token"
        )
        assert response.status_code == 401

    def test_every_response_carries_a_correlation_id(self, harness):
        response = harness.client.get(f"/api/v1/payments/{uuid4()}")
        assert response["X-Correlation-ID"]
        assert response.json()["correlation_id"] == response["X-Correlation-ID"]

    def test_an_error_body_never_carries_a_traceback(self, harness):
        response = harness.client.get(f"/api/v1/payments/{uuid4()}")
        body = response.content.decode().lower()
        for leak in ("traceback", 'file "', "site-packages", "django/db"):
            assert leak not in body


class TestCheckoutSecurity:
    def test_the_amount_comes_from_the_order_not_the_client(self, harness):
        order = harness.orders.add(
            tenant_id=harness.tenant_id, amount=Money(Decimal("2500.00"), "BDT")
        )
        response, _ = _create_payment(harness, order=order)
        assert response.status_code == 201, response.content
        assert response.json()["amount"] == {"amount": "2500.00", "currency": "BDT"}

    def test_a_client_supplied_amount_is_rejected_not_ignored(self, harness):
        order = harness.orders.add(
            tenant_id=harness.tenant_id, amount=Money(Decimal("2500.00"), "BDT")
        )
        response = _post(
            harness,
            "/api/v1/payments",
            {
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "tamper-key-1",
                "amount": "1.00",
            },
            **harness.auth(),
        )
        assert response.status_code == 422
        assert response.json()["code"] == "request.validation_failed"
        assert "amount" in response.json()["details"]
        assert harness.store.payments == {}

    def test_another_tenants_order_cannot_be_paid_for(self, harness):
        foreign = harness.orders.add(tenant_id=uuid4())
        response = _post(
            harness,
            "/api/v1/payments",
            {
                "order_id": str(foreign.order_id),
                "provider": "mock",
                "idempotency_key": "foreign-order-1",
            },
            **harness.auth(),
        )
        assert response.status_code == 404
        assert response.json()["code"] == "order.not_found"
        assert harness.store.payments == {}

    def test_an_already_paid_order_cannot_be_paid_again(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id, status="PAID")
        response, _ = _create_payment(harness, order=order)
        assert response.status_code == 409
        assert response.json()["code"] == "order.not_payable"

    def test_a_disabled_provider_is_refused(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = _post(
            harness,
            "/api/v1/payments",
            {
                "order_id": str(order.order_id),
                "provider": "bkash",
                "idempotency_key": "disabled-provider-1",
            },
            **harness.auth(),
        )
        assert response.status_code == 422
        assert response.json()["code"] == "provider.not_enabled"


class TestPayments:
    def test_create_returns_201(self, harness):
        response, order = _create_payment(harness)
        assert response.status_code == 201
        body = response.json()
        assert body["status"] == PaymentStatus.CREATED.value
        assert body["order_id"] == str(order.order_id)

    def test_the_response_never_exposes_internal_fields(self, harness):
        response, _ = _create_payment(harness)
        for internal in ("audit_events", "attempts", "transactions", "merchant_id"):
            assert internal not in response.json()

    def test_replaying_an_idempotency_key_returns_the_same_payment(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        first, _ = _create_payment(harness, order=order, idempotency_key="replay-key-1")
        second, _ = _create_payment(harness, order=order, idempotency_key="replay-key-1")
        assert second.json()["payment_id"] == first.json()["payment_id"]
        assert len(harness.store.payments) == 1

    def test_get_returns_the_payment(self, harness):
        created, _ = _create_payment(harness)
        payment_id = created.json()["payment_id"]
        response = harness.client.get(
            f"/api/v1/payments/{payment_id}", **harness.auth()
        )
        assert response.status_code == 200
        assert response.json()["payment_id"] == payment_id

    def test_get_of_an_unknown_payment_is_404(self, harness):
        response = harness.client.get(f"/api/v1/payments/{uuid4()}", **harness.auth())
        assert response.status_code == 404
        assert response.json()["code"] == "payment.not_found"

    def test_reading_another_tenants_payment_is_404_and_leaks_nothing(self, harness):
        foreign = harness.store.seed_payment(
            make_payment(
                merchant_id=uuid4(), amount=AMOUNT, status=PaymentStatus.COMPLETED
            )
        )
        response = harness.client.get(
            f"/api/v1/payments/{foreign.payment_id}", **harness.auth()
        )
        assert response.status_code == 404, "must not be 403 — that confirms existence"
        assert response.json()["code"] == "resource.not_found"
        assert "tenant" not in response.content.decode().lower()

    def test_a_read_only_actor_cannot_create_a_payment(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = _post(
            harness,
            "/api/v1/payments",
            {
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "readonly-key-1",
            },
            **harness.auth(roles=(Role.READ_ONLY,)),
        )
        assert response.status_code == 403
        assert response.json()["code"] == "auth.permission_denied"

    def test_a_short_idempotency_key_is_rejected(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = _post(
            harness,
            "/api/v1/payments",
            {
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "short",
            },
            **harness.auth(),
        )
        assert response.status_code == 422

    def test_a_get_to_the_collection_is_not_allowed(self, harness):
        response = harness.client.get("/api/v1/payments", **harness.auth())
        assert response.status_code == 405


class TestRefunds:
    def _completed_payment(self, harness):
        create = harness.seed_provider_payment()
        return harness.store.seed_payment(
            make_payment(
                merchant_id=harness.tenant_id,
                amount=AMOUNT,
                provider_payment_id=create.provider_payment_id,
                status=PaymentStatus.COMPLETED,
            )
        )

    def test_full_refund(self, harness):
        payment = self._completed_payment(harness)
        response = _post(
            harness,
            "/api/v1/refunds",
            {
                "payment_id": str(payment.payment_id),
                "idempotency_key": "refund-key-full",
            },
            **harness.auth(),
        )
        assert response.status_code == 201, response.content
        assert response.json()["amount"] == {"amount": "100.00", "currency": "BDT"}
        assert response.json()["payment_status"] == PaymentStatus.REFUNDED.value

    def test_partial_refund(self, harness):
        payment = self._completed_payment(harness)
        response = _post(
            harness,
            "/api/v1/refunds",
            {
                "payment_id": str(payment.payment_id),
                "idempotency_key": "refund-key-part",
                "amount": "30.00",
            },
            **harness.auth(),
        )
        assert response.status_code == 201
        assert (
            response.json()["payment_status"] == PaymentStatus.PARTIALLY_REFUNDED.value
        )

    def test_over_refund_is_rejected_by_the_core_rule(self, harness):
        payment = self._completed_payment(harness)
        response = _post(
            harness,
            "/api/v1/refunds",
            {
                "payment_id": str(payment.payment_id),
                "idempotency_key": "refund-key-over",
                "amount": "100.01",
            },
            **harness.auth(),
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
        first = _post(harness, "/api/v1/refunds", body, **harness.auth())
        second = _post(harness, "/api/v1/refunds", body, **harness.auth())
        assert second.json()["refund_id"] == first.json()["refund_id"]
        assert len(harness.store.refunds) == 1

    def test_support_cannot_refund(self, harness):
        payment = self._completed_payment(harness)
        response = _post(
            harness,
            "/api/v1/refunds",
            {
                "payment_id": str(payment.payment_id),
                "idempotency_key": "refund-key-support",
            },
            **harness.auth(roles=(Role.SUPPORT,)),
        )
        assert response.status_code == 403

    def test_refunding_an_uncaptured_payment_is_refused(self, harness):
        payment = harness.store.seed_payment(
            make_payment(
                merchant_id=harness.tenant_id,
                amount=AMOUNT,
                status=PaymentStatus.PENDING,
            )
        )
        response = _post(
            harness,
            "/api/v1/refunds",
            {
                "payment_id": str(payment.payment_id),
                "idempotency_key": "refund-key-pending",
            },
            **harness.auth(),
        )
        assert response.status_code == 409
        assert response.json()["code"] == "refund.not_allowed"

    def test_refunding_another_tenants_payment_is_404(self, harness):
        foreign = harness.store.seed_payment(
            make_payment(
                merchant_id=uuid4(), amount=AMOUNT, status=PaymentStatus.COMPLETED
            )
        )
        response = _post(
            harness,
            "/api/v1/refunds",
            {
                "payment_id": str(foreign.payment_id),
                "idempotency_key": "refund-key-foreign",
            },
            **harness.auth(),
        )
        assert response.status_code == 404
        assert harness.store.refunds == {}


class TestWebhooks:
    def _deliver(self, harness, provider_payment_id, *, signature=None):
        webhook = harness.provider.emit_webhook(
            provider_payment_id, timestamp=_now_iso()
        )
        return harness.client.post(
            "/api/v1/webhooks/mock",
            data=json.dumps(
                {
                    "event_id": webhook.event_id,
                    "event_type": webhook.event_type,
                    "provider_payment_id": webhook.provider_payment_id,
                    "payload": dict(webhook.payload),
                }
            ),
            content_type="application/json",
            HTTP_X_SIGNATURE=signature or webhook.signature,
            HTTP_X_TIMESTAMP=webhook.timestamp,
        )

    def _pending(self, harness):
        create = harness.seed_provider_payment()
        payment = harness.store.seed_payment(
            make_payment(
                merchant_id=harness.tenant_id,
                amount=AMOUNT,
                provider_payment_id=create.provider_payment_id,
                status=PaymentStatus.PENDING,
            )
        )
        return create, payment

    def test_webhook_needs_no_bearer_token(self, harness):
        create, _ = self._pending(harness)
        response = self._deliver(harness, create.provider_payment_id)
        assert response.status_code == 200, response.content
        assert response.json()["status"] == "APPLIED"

    def test_a_tampered_signature_is_rejected_without_changing_state(self, harness):
        create, payment = self._pending(harness)
        response = self._deliver(
            harness, create.provider_payment_id, signature="forged"
        )
        assert response.status_code == 200, "a provider is ACKed, not 4xx'd"
        assert response.json()["status"] == "REJECTED"
        assert (
            harness.store.payments[payment.payment_id].status == PaymentStatus.PENDING
        )

    def test_a_duplicate_delivery_is_reported_as_duplicate(self, harness):
        create, _ = self._pending(harness)
        first = self._deliver(harness, create.provider_payment_id)
        second = self._deliver(harness, create.provider_payment_id)
        assert first.json()["status"] == "APPLIED"
        assert second.json()["status"] == "DUPLICATE_IGNORED"

    def test_the_ack_does_not_disclose_payment_state(self, harness):
        create, _ = self._pending(harness)
        body = self._deliver(harness, create.provider_payment_id).json()
        assert set(body) == {"received", "status", "event_id"}


class TestReconciliationEndpoint:
    def test_finance_can_trigger_reconciliation(self, harness):
        response = _post(
            harness,
            "/api/v1/reconciliation",
            {"provider": "mock"},
            **harness.auth(roles=(Role.FINANCE,)),
        )
        assert response.status_code == 200, response.content
        assert response.json()["scanned"] == 0

    def test_lower_privileged_roles_cannot_trigger_reconciliation(self, harness):
        for role in (Role.SUPPORT, Role.AUDITOR, Role.READ_ONLY, Role.DEVELOPER):
            response = _post(
                harness,
                "/api/v1/reconciliation",
                {"provider": "mock"},
                **harness.auth(roles=(role,)),
            )
            assert response.status_code == 403, role

    def test_it_repairs_a_stuck_payment(self, harness):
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

        response = _post(
            harness,
            "/api/v1/reconciliation",
            {"provider": "mock", "stale_after_seconds": 900},
            **harness.auth(roles=(Role.FINANCE,)),
        )
        assert response.status_code == 200, response.content
        assert response.json()["repaired"] == 1
        assert (
            harness.store.payments[stuck.payment_id].status == PaymentStatus.COMPLETED
        )


class TestCeleryTasks:
    """§34: Celery jobs handle retries, idempotency and dead-letter explicitly."""

    def test_reconcile_task_is_idempotent_on_retry(self, harness):
        from datetime import timedelta

        from payment_core.domain.clock import utcnow

        from django_gateway.workers import reconcile

        create = harness.seed_provider_payment()
        stuck = make_payment(
            merchant_id=harness.tenant_id,
            amount=AMOUNT,
            provider_payment_id=create.provider_payment_id,
            status=PaymentStatus.PENDING,
        )
        object.__setattr__(stuck, "updated_at", utcnow() - timedelta(hours=2))
        harness.store.seed_payment(stuck)

        first = reconcile()
        assert first["repaired"] == 1

        # Re-running the task (a Celery retry, or the next beat tick) must not
        # re-apply anything: the payment is already COMPLETED and terminal here.
        second = reconcile()
        assert second["repaired"] == 0
        assert second["scanned"] == 0
        # Filter on the action: a repair also writes a RECONCILED row carrying
        # the same from/to pair as provenance, which is not a second transition.
        transitions = [
            a
            for a in harness.store.audit_events
            if a.action is AuditAction.STATE_TRANSITION
            and a.entity_type == "Payment"
            and a.current_state == PaymentStatus.COMPLETED.value
            and a.previous_state == PaymentStatus.PENDING.value
        ]
        assert len(transitions) == 1, "no duplicated state transition across retries"

    def test_reconcile_reports_needs_review_separately(self, harness):
        from datetime import timedelta

        from payment_core.domain.clock import utcnow

        from django_gateway.workers import reconcile

        create = harness.seed_provider_payment(amount=AMOUNT)
        # Local disagrees with the provider about the amount: never auto-resolved.
        mismatched = make_payment(
            merchant_id=harness.tenant_id,
            amount=Money(Decimal("42.00"), "BDT"),
            provider_payment_id=create.provider_payment_id,
            status=PaymentStatus.PENDING,
        )
        object.__setattr__(mismatched, "updated_at", utcnow() - timedelta(hours=2))
        harness.store.seed_payment(mismatched)

        summary = reconcile()
        assert summary["needs_review"] == 1
        assert summary["repaired"] == 0
        assert (
            harness.store.payments[mismatched.payment_id].status
            == PaymentStatus.PENDING
        )

    def test_celery_retries_are_disabled_in_favour_of_the_retry_engine(self):
        """Celery must not retry a money-moving task on a schedule of its own."""
        from django_gateway import workers

        source = open(workers.__file__, encoding="utf-8").read()
        assert 'options.setdefault("max_retries", 0)' in source

    def test_celery_task_time_limits_are_bounded(self):
        from django_gateway.config.gateway_settings import get_gateway_settings

        settings = get_gateway_settings()
        assert 0 < settings.CELERY_TASK_SOFT_TIME_LIMIT_SECONDS
        assert (
            settings.CELERY_TASK_SOFT_TIME_LIMIT_SECONDS
            <= settings.CELERY_TASK_TIME_LIMIT_SECONDS
        )

    def test_dead_letter_is_recorded_not_retried(self, harness, caplog):
        import logging

        from django_gateway.workers import handle_dead_letter

        with caplog.at_level(logging.ERROR):
            handle_dead_letter(
                operation="refund",
                error_class="TRANSIENT",
                detail="provider unreachable after 3 attempts",
                reference="refund-1",
            )
        assert any(
            record.message == "operation_dead_lettered" for record in caplog.records
        )


class TestConfiguration:
    def test_production_refuses_to_start_without_secrets(self):
        import pytest

        from django_gateway.config.gateway_settings import GatewaySettings

        with pytest.raises(RuntimeError):
            GatewaySettings(
                ENVIRONMENT="production", JWT_SIGNING_KEY="", ENCRYPTION_KEY=""
            ).assert_production_ready()

    def test_invalid_configuration_is_refused(self):
        import pytest

        from django_gateway.config.gateway_settings import GatewaySettings

        with pytest.raises(ValueError):
            GatewaySettings(CELERY_TASK_TIME_LIMIT_SECONDS=1,
                            CELERY_TASK_SOFT_TIME_LIMIT_SECONDS=60)

    def test_no_hardcoded_secret_in_the_gateway_package(self):
        import pathlib
        import re

        root = pathlib.Path(__file__).resolve().parents[1]
        pattern = re.compile(
            r"""(?i)\b(secret|password|passwd|api_key|apikey|token|private_key)\w*\s*=\s*['"][^'"]{6,}['"]"""
        )
        offenders: list[str] = []
        for path in root.rglob("*.py"):
            if "tests" in path.parts or "migrations" in path.parts:
                continue
            for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                if pattern.search(line):
                    offenders.append(f"{path.name}:{number}: {stripped}")
        # settings.py's documented dev SECRET_KEY default is the one allowance,
        # and it is read from the environment first.
        offenders = [o for o in offenders if "dev-only-insecure-key" not in o]
        assert not offenders, "hardcoded secrets found:\n" + "\n".join(offenders)
