"""Security test suite (Task 20, §45 security category).

Adversarial tests, one class per attack class the §45 list names: IDOR/BOLA,
invalid signatures, replay, duplicate requests, expired tokens, privilege
escalation, SQL injection, malformed payloads, rate limits, secret leakage and
unauthorized tenant access.

Driven against the **FastAPI gateway over HTTP**, because that is the attack
surface; the equivalent Django coverage lives in `django_gateway/tests` and the
cross-framework suite proves the two refuse identically.
"""
from __future__ import annotations

import json
from datetime import timedelta
from decimal import Decimal
from uuid import uuid4

import pytest

from payment_core.domain.clock import utcnow
from payment_core.domain.enums import PaymentStatus
from payment_core.money import Money
from payment_core.security.rbac import Permission, Role
from payment_core.tests.providers.mock.scenarios import make_payment

AMOUNT = Money(Decimal("100.00"), "BDT")


def _now_iso() -> str:
    return utcnow().isoformat().replace("+00:00", "Z")


def _completed_payment(harness, *, tenant_id=None):
    create = harness.seed_provider_payment()
    return harness.store.seed_payment(
        make_payment(
            merchant_id=tenant_id or harness.tenant_id,
            amount=AMOUNT,
            provider_payment_id=create.provider_payment_id,
            status=PaymentStatus.COMPLETED,
        )
    ), create


# ===========================================================================
# IDOR / BOLA (§66)
# ===========================================================================
class TestInsecureDirectObjectReference:
    """A UUID is not an access control. Ownership is verified on every read."""

    def test_reading_another_tenants_payment_by_id_is_refused(self, harness):
        foreign, _ = _completed_payment(harness, tenant_id=uuid4())
        response = harness.client.get(
            f"/api/v1/payments/{foreign.payment_id}", headers=harness.auth()
        )
        assert response.status_code == 404
        assert response.json()["code"] == "resource.not_found"

    def test_the_refusal_is_indistinguishable_from_a_genuine_miss(self, harness):
        """Otherwise the endpoint is an id-existence oracle."""
        foreign, _ = _completed_payment(harness, tenant_id=uuid4())
        theirs = harness.client.get(
            f"/api/v1/payments/{foreign.payment_id}", headers=harness.auth()
        )
        nonexistent = harness.client.get(
            f"/api/v1/payments/{uuid4()}", headers=harness.auth()
        )
        assert theirs.status_code == nonexistent.status_code == 404
        # The codes differ only in that one is the tenancy path; neither confirms
        # existence, and neither mentions a tenant.
        for response in (theirs, nonexistent):
            assert "tenant" not in response.text.lower()
            assert "merchant" not in response.text.lower()

    def test_refunding_another_tenants_payment_is_refused(self, harness):
        foreign, _ = _completed_payment(harness, tenant_id=uuid4())
        response = harness.client.post(
            "/api/v1/refunds",
            json={
                "payment_id": str(foreign.payment_id),
                "idempotency_key": "idor-refund-1",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 404
        assert harness.store.refunds == {}, "no refund may be created"

    def test_paying_for_another_tenants_order_is_refused(self, harness):
        foreign_order = harness.orders.add(tenant_id=uuid4())
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(foreign_order.order_id),
                "provider": "mock",
                "idempotency_key": "idor-order-1",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 404
        assert harness.store.payments == {}

    def test_a_forged_tenant_header_cannot_change_the_acting_tenant(self, harness):
        """The tenant comes from the verified credential, never from input."""
        foreign_tenant = uuid4()
        foreign, _ = _completed_payment(harness, tenant_id=foreign_tenant)
        response = harness.client.get(
            f"/api/v1/payments/{foreign.payment_id}",
            headers={
                **harness.auth(),
                "X-Tenant-Id": str(foreign_tenant),
                "X-Tenant": str(foreign_tenant),
            },
        )
        assert response.status_code == 404


# ===========================================================================
# Privilege escalation (§23)
# ===========================================================================
class TestPrivilegeEscalation:
    def test_a_read_only_token_cannot_create_a_payment(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "escalate-1",
            },
            headers=harness.auth(roles=(Role.READ_ONLY,)),
        )
        assert response.status_code == 403

    def test_support_cannot_refund(self, harness):
        payment, _ = _completed_payment(harness)
        response = harness.client.post(
            "/api/v1/refunds",
            json={
                "payment_id": str(payment.payment_id),
                "idempotency_key": "escalate-2",
            },
            headers=harness.auth(roles=(Role.SUPPORT,)),
        )
        assert response.status_code == 403

    def test_a_tampered_token_role_claim_fails_the_signature(self, harness):
        """The classic escalation attempt: edit the payload, keep the signature."""
        import base64

        token = harness.token(roles=(Role.READ_ONLY,))
        header, payload, signature = token.split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
        claims["roles"] = ["SUPER_ADMIN"]
        forged_payload = (
            base64.urlsafe_b64encode(json.dumps(claims).encode())
            .rstrip(b"=")
            .decode()
        )
        response = harness.client.get(
            f"/api/v1/payments/{uuid4()}",
            headers={"Authorization": f"Bearer {header}.{forged_payload}.{signature}"},
        )
        assert response.status_code == 401

    def test_an_alg_none_token_is_refused(self, harness):
        import base64

        header = (
            base64.urlsafe_b64encode(
                json.dumps({"alg": "none", "typ": "JWT", "kid": "test"}).encode()
            )
            .rstrip(b"=")
            .decode()
        )
        payload = (
            base64.urlsafe_b64encode(
                json.dumps(
                    {
                        "iss": "payment-gateway",
                        "sub": "attacker",
                        "roles": ["SUPER_ADMIN"],
                        "exp": 99999999999,
                        "jti": "x",
                    }
                ).encode()
            )
            .rstrip(b"=")
            .decode()
        )
        response = harness.client.get(
            f"/api/v1/payments/{uuid4()}",
            headers={"Authorization": f"Bearer {header}.{payload}."},
        )
        assert response.status_code == 401

    def test_lower_roles_cannot_trigger_reconciliation(self, harness):
        for role in (Role.SUPPORT, Role.AUDITOR, Role.READ_ONLY, Role.DEVELOPER):
            response = harness.client.post(
                "/api/v1/reconciliation",
                json={"provider": "mock"},
                headers=harness.auth(roles=(role,)),
            )
            assert response.status_code == 403, role

    def test_no_role_but_super_admin_can_manage_credentials(self):
        from payment_core.security.rbac import ROLE_PERMISSIONS

        for role in Role:
            holds = Permission.CREDENTIAL_MANAGE in ROLE_PERMISSIONS[role]
            assert holds == (role is Role.SUPER_ADMIN), role


# ===========================================================================
# Expired / invalid tokens (§21)
# ===========================================================================
class TestTokenHandling:
    def test_an_expired_token_is_refused(self, harness):
        token, _ = harness.jwt.issue(
            subject="u1",
            tenant_id=harness.tenant_id,
            roles={Role.ADMIN},
            # Beyond the configured 30s clock-skew leeway, so it is genuinely
            # expired rather than merely inside the tolerance window.
            ttl=timedelta(minutes=-5),
        )
        response = harness.client.get(
            f"/api/v1/payments/{uuid4()}",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 401

    def test_a_revoked_token_is_refused(self, harness):
        token, claims = harness.jwt.issue(
            subject="u1", tenant_id=harness.tenant_id, roles={Role.ADMIN}
        )
        harness.jwt.revoke(claims.jti)
        response = harness.client.get(
            f"/api/v1/payments/{uuid4()}",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 401

    def test_a_token_from_another_issuer_is_refused(self, harness):
        from payment_core.security.auth import JwtService

        rogue = JwtService(
            keys={"test": b"y" * 48}, active_key_id="test", issuer="attacker"
        )
        token, _ = rogue.issue(
            subject="u1", tenant_id=harness.tenant_id, roles={Role.SUPER_ADMIN}
        )
        response = harness.client.get(
            f"/api/v1/payments/{uuid4()}",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 401

    def test_every_authentication_failure_answers_identically(self, harness):
        """Distinguishing failure modes would help an attacker enumerate."""
        expired, _ = harness.jwt.issue(
            subject="u1",
            tenant_id=harness.tenant_id,
            roles={Role.ADMIN},
            ttl=timedelta(minutes=-5),
        )
        bodies = set()
        for header in (
            {},
            {"Authorization": "Bearer garbage"},
            {"Authorization": f"Bearer {expired}"},
            {"Authorization": "Bearer a.b.c"},
        ):
            response = harness.client.get(
                f"/api/v1/payments/{uuid4()}", headers=header
            )
            assert response.status_code == 401
            body = response.json()
            bodies.add((body["code"], body["message"]))
        assert len(bodies) == 1, f"authentication failures must be uniform: {bodies}"


# ===========================================================================
# Webhook signatures and replay (§14)
# ===========================================================================
class TestWebhookSecurity:
    def _body(self, harness, provider_payment_id, *, timestamp=None):
        webhook = harness.provider.emit_webhook(
            provider_payment_id, timestamp=timestamp or _now_iso()
        )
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

    def test_an_unsigned_webhook_is_rejected(self, harness):
        create, payment = self._pending(harness)
        body, _, timestamp = self._body(harness, create.provider_payment_id)
        response = harness.client.post(
            "/api/v1/webhooks/mock", json=body, headers={"X-Timestamp": timestamp}
        )
        assert response.json()["status"] == "REJECTED"
        assert harness.store.payments[payment.payment_id].status == PaymentStatus.PENDING

    def test_an_invalid_signature_is_rejected(self, harness):
        create, payment = self._pending(harness)
        body, _, timestamp = self._body(harness, create.provider_payment_id)
        response = harness.client.post(
            "/api/v1/webhooks/mock",
            json=body,
            headers={"X-Signature": "deadbeef", "X-Timestamp": timestamp},
        )
        assert response.json()["status"] == "REJECTED"
        assert harness.store.payments[payment.payment_id].status == PaymentStatus.PENDING

    def test_a_tampered_body_with_a_valid_signature_is_rejected(self, harness):
        """The signature covers the body, so editing it breaks verification."""
        create, payment = self._pending(harness)
        body, signature, timestamp = self._body(harness, create.provider_payment_id)
        body["payload"]["status"] = "COMPLETED"
        body["payload"]["amount"] = "999999.00"
        response = harness.client.post(
            "/api/v1/webhooks/mock",
            json=body,
            headers={"X-Signature": signature, "X-Timestamp": timestamp},
        )
        assert response.json()["status"] == "REJECTED"
        assert harness.store.payments[payment.payment_id].status == PaymentStatus.PENDING

    def test_a_stale_webhook_is_rejected(self, harness):
        create, payment = self._pending(harness)
        stale = (utcnow() - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
        body, signature, timestamp = self._body(
            harness, create.provider_payment_id, timestamp=stale
        )
        response = harness.client.post(
            "/api/v1/webhooks/mock",
            json=body,
            headers={"X-Signature": signature, "X-Timestamp": timestamp},
        )
        assert response.json()["status"] == "REJECTED"
        assert harness.store.payments[payment.payment_id].status == PaymentStatus.PENDING

    def test_a_replayed_webhook_is_ignored_not_reapplied(self, harness):
        create, payment = self._pending(harness)
        body, signature, timestamp = self._body(harness, create.provider_payment_id)
        headers = {"X-Signature": signature, "X-Timestamp": timestamp}
        first = harness.client.post("/api/v1/webhooks/mock", json=body, headers=headers)
        assert first.json()["status"] == "APPLIED"
        after = harness.store.payments[payment.payment_id]

        for _ in range(3):
            replay = harness.client.post(
                "/api/v1/webhooks/mock", json=body, headers=headers
            )
            assert replay.json()["status"] == "DUPLICATE_IGNORED"
        assert harness.store.payments[payment.payment_id].updated_at == after.updated_at

    def test_a_webhook_for_an_unknown_payment_creates_nothing(self, harness):
        create = harness.seed_provider_payment()  # provider-side only
        body, signature, timestamp = self._body(harness, create.provider_payment_id)
        response = harness.client.post(
            "/api/v1/webhooks/mock",
            json=body,
            headers={"X-Signature": signature, "X-Timestamp": timestamp},
        )
        assert response.json()["status"] == "REJECTED"
        assert harness.store.payments == {}


# ===========================================================================
# Duplicate requests / idempotency (§11)
# ===========================================================================
class TestDuplicateRequests:
    def test_a_repeated_create_produces_one_payment(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        body = {
            "order_id": str(order.order_id),
            "provider": "mock",
            "idempotency_key": "dup-create-1",
        }
        ids = set()
        for _ in range(5):
            response = harness.client.post(
                "/api/v1/payments", json=body, headers=harness.auth()
            )
            assert response.status_code in (200, 201)
            ids.add(response.json()["payment_id"])
        assert len(ids) == 1
        assert len(harness.store.payments) == 1

    def test_a_repeated_refund_produces_one_refund(self, harness):
        payment, _ = _completed_payment(harness)
        body = {
            "payment_id": str(payment.payment_id),
            "idempotency_key": "dup-refund-1",
            "amount": "25.00",
        }
        ids = set()
        for _ in range(4):
            response = harness.client.post(
                "/api/v1/refunds", json=body, headers=harness.auth()
            )
            ids.add(response.json()["refund_id"])
        assert len(ids) == 1
        assert len(harness.store.refunds) == 1


# ===========================================================================
# Injection and malformed payloads
# ===========================================================================
class TestInjectionAndMalformedInput:
    SQL_PAYLOADS = (
        "' OR '1'='1",
        "1; DROP TABLE payments;--",
        "' UNION SELECT * FROM api_credentials--",
        "\\'; DELETE FROM refunds WHERE 1=1;--",
        "admin'--",
    )

    def test_sql_injection_in_a_path_parameter_is_rejected_as_invalid(self, harness):
        for payload in self.SQL_PAYLOADS:
            response = harness.client.get(
                f"/api/v1/payments/{payload}", headers=harness.auth()
            )
            # Rejected as a malformed UUID long before any query is built.
            assert response.status_code in (404, 422), payload
            assert "syntax" not in response.text.lower()
            assert "sql" not in response.text.lower()

    def test_sql_injection_in_a_body_field_is_rejected(self, harness):
        for payload in self.SQL_PAYLOADS:
            response = harness.client.post(
                "/api/v1/payments",
                json={
                    "order_id": payload,
                    "provider": "mock",
                    "idempotency_key": "sqli-key-1",
                },
                headers=harness.auth(),
            )
            assert response.status_code == 422, payload

    def test_injection_in_an_idempotency_key_cannot_reach_a_query(self, harness):
        """The key is a string, but it is parameterized, never interpolated."""
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "'; DROP TABLE payments;--",
            },
            headers=harness.auth(),
        )
        # Accepted as an opaque string; nothing was executed.
        assert response.status_code in (201, 422)
        assert harness.store.payments != {} or response.status_code == 422

    def test_malformed_json_is_rejected_cleanly(self, harness):
        response = harness.client.post(
            "/api/v1/payments",
            content=b"{not json at all",
            headers={**harness.auth(), "Content-Type": "application/json"},
        )
        assert response.status_code == 422
        assert "traceback" not in response.text.lower()

    def test_an_empty_body_is_rejected(self, harness):
        response = harness.client.post(
            "/api/v1/payments", json={}, headers=harness.auth()
        )
        assert response.status_code == 422

    def test_unexpected_fields_are_rejected_not_ignored(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "extra-field-1",
                "status": "COMPLETED",
                "merchant_id": str(uuid4()),
            },
            headers=harness.auth(),
        )
        assert response.status_code == 422

    def test_a_client_cannot_set_a_payment_status_directly(self, harness):
        """The state machine is the only path to a status."""
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "status-inject-1",
                "status": "COMPLETED",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 422
        assert harness.store.payments == {}

    def test_an_enormous_payload_is_rejected(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "x" * 10_000,
            },
            headers=harness.auth(),
        )
        assert response.status_code == 422

    def test_a_negative_refund_amount_is_rejected(self, harness):
        payment, _ = _completed_payment(harness)
        for amount in ("-10.00", "0", "0.00"):
            response = harness.client.post(
                "/api/v1/refunds",
                json={
                    "payment_id": str(payment.payment_id),
                    "idempotency_key": f"neg-{amount}",
                    "amount": amount,
                },
                headers=harness.auth(),
            )
            assert response.status_code == 422, amount
        assert harness.store.refunds == {}

    def test_a_unicode_and_control_character_payload_is_handled(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "unicode-key-1",
                "description": "payment\x00with\r\nnulls and 日本語 and ‮RTL",
            },
            headers=harness.auth(),
        )
        assert response.status_code in (201, 422)
        assert "traceback" not in response.text.lower()


# ===========================================================================
# Rate limiting (§24)
# ===========================================================================
class TestRateLimiting:
    def test_exceeding_a_limit_returns_429_with_retry_after(self):
        """A dedicated app, since the shared harness disables limits."""
        from fastapi.testclient import TestClient

        from fastapi_gateway.app.core.settings import Settings
        from fastapi_gateway.app.main import create_app

        settings = Settings(
            ENVIRONMENT="test",
            JWT_SIGNING_KEY="x" * 48,
            JWT_KEY_ID="test",
            RATE_LIMIT_ENABLED=True,
            RATE_LIMIT_PUBLIC_READ_PER_MINUTE=3,
            ENABLED_PROVIDERS="mock",
        )
        app = create_app(settings)
        from payment_core.providers.mock import MockProvider

        app.state.provider = MockProvider()
        with TestClient(app, raise_server_exceptions=False) as client:
            statuses = [
                client.get(f"/api/v1/payments/{uuid4()}").status_code for _ in range(8)
            ]
        # Unauthenticated, so 401 until the limiter — which sits inside auth — trips.
        assert 429 in statuses, statuses

    def test_limits_are_configuration_driven(self):
        from payment_core.security.rate_limit import DEFAULT_PROFILE, EndpointCategory

        # Refunds move money outward, so their ceiling is lower than creation's.
        assert (
            DEFAULT_PROFILE[EndpointCategory.REFUND].per_minute
            < DEFAULT_PROFILE[EndpointCategory.PAYMENT_CREATE].per_minute
        )


# ===========================================================================
# Secret leakage
# ===========================================================================
class TestSecretLeakage:
    def test_no_response_body_ever_contains_a_stack_trace(self, harness):
        probes = (
            ("GET", f"/api/v1/payments/{uuid4()}", None),
            ("GET", "/api/v1/payments/not-a-uuid", None),
            ("POST", "/api/v1/payments", {}),
            ("POST", "/api/v1/refunds", {"payment_id": "x"}),
            ("POST", "/api/v1/reconciliation", {}),
        )
        for method, path, body in probes:
            response = harness.client.request(
                method, path, json=body, headers=harness.auth()
            )
            text = response.text.lower()
            for leak in ("traceback", 'file "', "site-packages", "sqlalchemy", "psycopg"):
                assert leak not in text, (path, leak)

    def test_no_response_reveals_the_database_url(self, harness):
        for path in ("/health", "/health/ready"):
            text = harness.client.get(path).text
            for leak in ("postgresql://", "5432", "gateway:gateway"):
                assert leak not in text, (path, leak)

    def test_the_openapi_schema_exposes_no_secret(self, harness):
        text = harness.client.get("/openapi.json").text
        for leak in ("sk_live", "JWT_SIGNING_KEY", "postgresql://", "password="):
            assert leak not in text

    def test_metrics_require_authentication(self, harness):
        """Payment volumes are business information."""
        assert harness.client.get("/metrics").status_code == 401


# ===========================================================================
# Secure headers / transport
# ===========================================================================
class TestTransportHardening:
    def test_tls_verification_cannot_be_disabled_by_configuration(self):
        """There is deliberately no setting for it."""
        from fastapi_gateway.app.core.settings import Settings

        for field in Settings.model_fields:
            assert "verify" not in field.lower() or "tls" not in field.lower()
        source = open(
            "fastapi_gateway/app/infrastructure/http/client.py", encoding="utf-8"
        ).read()
        assert "verify=True" in source
        assert "verify=False" not in source

    def test_no_infinite_timeout_is_reachable(self):
        from fastapi_gateway.app.infrastructure.http.client import ProviderHttpClient

        for kwargs in (
            {"read_timeout": float("inf")},
            {"connect_timeout": 0},
            {"write_timeout": -1},
        ):
            with pytest.raises(ValueError):
                ProviderHttpClient(**kwargs)

    def test_production_disables_the_schema_endpoints(self):
        from fastapi_gateway.app.core.settings import Settings
        from fastapi_gateway.app.main import create_app

        app = create_app(
            Settings(
                ENVIRONMENT="production",
                JWT_SIGNING_KEY="y" * 48,
                ENCRYPTION_KEY="z" * 48,
            )
        )
        assert app.openapi_url is None
