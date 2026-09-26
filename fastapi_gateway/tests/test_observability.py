"""Task 19 at the HTTP layer: correlation propagation, probes, metrics, no leaks.

The core unit tests cover redaction and the audit service. These prove the wiring:
that a real request through the real middleware propagates one correlation id into
the audit trail and the log lines, that the probes behave differently from each
other, and that a request carrying secrets leaves none of them anywhere.
"""
from __future__ import annotations

import io
import json
import logging
from uuid import uuid4

from payment_core.domain.enums import PaymentStatus
from payment_core.services.observability import JsonFormatter, MetricName, metrics

SECRETS = (
    "sk_live_51H8xQ2abcdefghijk",
    "hunter2-the-password",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.signature",
    "4111111111111111",
)


class _CaptureLogs:
    """Attach the JSON formatter to the root logger and collect every line."""

    def __init__(self) -> None:
        self.buffer = io.StringIO()

    def __enter__(self) -> "_CaptureLogs":
        self.handler = logging.StreamHandler(self.buffer)
        self.handler.setFormatter(JsonFormatter(service="test", environment="test"))
        self.root = logging.getLogger()
        self.original = list(self.root.handlers)
        self.original_level = self.root.level
        self.root.handlers = [self.handler]
        self.root.setLevel(logging.DEBUG)
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.root.handlers = self.original
        self.root.setLevel(self.original_level)

    @property
    def text(self) -> str:
        return self.buffer.getvalue()

    def lines(self) -> list[dict]:
        return [
            json.loads(line)
            for line in self.text.strip().splitlines()
            if line.strip().startswith("{")
        ]


class TestCorrelationPropagation:
    def test_one_correlation_id_ties_the_response_the_logs_and_the_audit_trail(
        self, harness
    ):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        with _CaptureLogs() as logs:
            response = harness.client.post(
                "/api/v1/payments",
                json={
                    "order_id": str(order.order_id),
                    "provider": "mock",
                    "idempotency_key": "observability-1",
                },
                headers={**harness.auth(), "X-Correlation-ID": "trace-abc123"},
            )
        assert response.status_code == 201, response.text
        assert response.headers["X-Correlation-ID"] == "trace-abc123"

        # …in the log lines…
        correlated = [
            line for line in logs.lines() if line.get("correlation_id") == "trace-abc123"
        ]
        assert correlated, logs.text

        # …and in the audit trail written by payment_core, which never saw the request.
        audited = [
            event
            for event in harness.store.audit_events
            if event.correlation_id == "trace-abc123"
        ]
        assert audited, "the correlation id must reach the audit rows"

    def test_the_audit_trail_records_the_authenticated_actor(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "observability-2",
            },
            headers=harness.auth(),
        )
        actors = {event.actor_id for event in harness.store.audit_events}
        assert "test-user" in actors

    def test_the_audit_trail_records_the_caller_ip(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "observability-3",
            },
            headers=harness.auth(),
        )
        details = [dict(event.details) for event in harness.store.audit_events]
        assert any("ip_address" in detail for detail in details)

    def test_a_correlation_id_is_generated_when_the_client_sends_none(self, harness):
        response = harness.client.get("/health")
        assert response.headers["X-Correlation-ID"]

    def test_a_failed_request_is_still_logged(self, harness):
        with _CaptureLogs() as logs:
            harness.client.get(f"/api/v1/payments/{uuid4()}", headers=harness.auth())
        events = {line.get("event") for line in logs.lines()}
        assert "http_request" in events


class TestNoSecretsLeak:
    def test_a_request_full_of_secrets_leaks_none_of_them(self, harness):
        """Real secrets, real request, then grep the logs, audit rows and response."""
        order = harness.orders.add(tenant_id=harness.tenant_id)
        with _CaptureLogs() as logs:
            response = harness.client.post(
                "/api/v1/payments",
                json={
                    "order_id": str(order.order_id),
                    "provider": "mock",
                    "idempotency_key": "secret-carrying-1",
                    # Rejected by the schema, but it reaches the validation handler,
                    # which is exactly the path that might echo it back.
                    "password": "hunter2-the-password",
                },
                headers={
                    **harness.auth(),
                    "X-Api-Key-Secret": "sk_live_51H8xQ2abcdefghijk",
                    "X-Card-Number": "4111111111111111",
                },
            )
        assert response.status_code == 422

        haystacks = {
            "response": response.text,
            "logs": logs.text,
            "audit": json.dumps(
                [dict(e.details) for e in harness.store.audit_events], default=str
            ),
        }
        for where, haystack in haystacks.items():
            for secret in SECRETS:
                assert secret not in haystack, f"{secret[:12]} leaked into {where}"

    def test_a_validation_error_does_not_echo_the_offending_value(self, harness):
        order = harness.orders.add(tenant_id=harness.tenant_id)
        response = harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "echo-test-1",
                "amount": "0.01-attacker-controlled",
            },
            headers=harness.auth(),
        )
        assert response.status_code == 422
        assert "attacker-controlled" not in response.text

    def test_an_authorization_header_never_appears_in_a_log_line(self, harness):
        token = harness.token()
        with _CaptureLogs() as logs:
            harness.client.get(
                f"/api/v1/payments/{uuid4()}",
                headers={"Authorization": f"Bearer {token}"},
            )
        assert token not in logs.text
        assert "Bearer" not in logs.text


class TestHealthProbes:
    def test_liveness_does_not_check_dependencies(self, harness):
        """A live process with a dead database is still live."""
        response = harness.client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

    def test_readiness_reports_each_dependency(self, harness):
        response = harness.client.get("/health/ready")
        body = response.json()
        assert set(body["checks"]) == {"http_client", "provider", "database"}
        # No PostgreSQL in this environment, so readiness must fail — which is the
        # point: an instance that cannot reach the authoritative store is not ready.
        assert body["checks"]["database"] == "failing"
        assert response.status_code == 503

    def test_readiness_and_liveness_disagree_when_a_dependency_is_down(self, harness):
        assert harness.client.get("/health").status_code == 200
        assert harness.client.get("/health/ready").status_code == 503

    def test_the_probes_reveal_no_connection_details(self, harness):
        text = harness.client.get("/health/ready").text
        for leak in ("postgresql://", "password", "gateway@", "5432"):
            assert leak not in text


class TestMetricsEndpoint:
    def test_the_endpoint_requires_authentication(self, harness):
        """Metrics reveal payment volumes, so /metrics is not a public path.

        A scraper authenticates like any other client. Exposing transaction counts
        unauthenticated would leak business information to anyone who can reach the
        pod.
        """
        assert harness.client.get("/metrics").status_code == 401

    def test_the_endpoint_serves_the_snapshot(self, harness):
        response = harness.client.get("/metrics", headers=harness.auth())
        assert response.status_code == 200
        body = response.json()
        assert set(body) >= {"counters", "gauges", "histograms", "rates"}

    def test_a_payment_creation_is_counted(self, harness):
        before = metrics.counter(MetricName.PAYMENT_CREATED)
        order = harness.orders.add(tenant_id=harness.tenant_id)
        harness.client.post(
            "/api/v1/payments",
            json={
                "order_id": str(order.order_id),
                "provider": "mock",
                "idempotency_key": "metric-create-1",
            },
            headers=harness.auth(),
        )
        assert metrics.counter(MetricName.PAYMENT_CREATED) == before + 1

    def test_request_latency_is_recorded(self, harness):
        harness.client.get("/health")
        snapshot = harness.client.get("/metrics", headers=harness.auth()).json()
        assert any(
            MetricName.HTTP_REQUEST_MS in key for key in snapshot["histograms"]
        ), snapshot["histograms"]

    def test_a_webhook_rejection_is_counted(self, harness):
        from payment_core.tests.providers.mock.scenarios import make_payment

        from payment_core.money import Money
        from decimal import Decimal

        create = harness.seed_provider_payment()
        harness.store.seed_payment(
            make_payment(
                merchant_id=harness.tenant_id,
                amount=Money(Decimal("100.00"), "BDT"),
                provider_payment_id=create.provider_payment_id,
                status=PaymentStatus.PENDING,
            )
        )
        before = metrics.counter(
            MetricName.WEBHOOK_REJECTED, {"provider": "mock"}
        )
        webhook = harness.provider.emit_webhook(create.provider_payment_id)
        harness.client.post(
            "/api/v1/webhooks/mock",
            json={
                "event_id": webhook.event_id,
                "event_type": webhook.event_type,
                "provider_payment_id": webhook.provider_payment_id,
                "payload": dict(webhook.payload),
            },
            headers={"X-Signature": "forged", "X-Timestamp": webhook.timestamp},
        )
        assert (
            metrics.counter(MetricName.WEBHOOK_REJECTED, {"provider": "mock"})
            == before + 1
        )

    def test_a_refund_rejection_is_counted(self, harness):
        from decimal import Decimal

        from payment_core.money import Money
        from payment_core.tests.providers.mock.scenarios import make_payment

        create = harness.seed_provider_payment()
        payment = harness.store.seed_payment(
            make_payment(
                merchant_id=harness.tenant_id,
                amount=Money(Decimal("100.00"), "BDT"),
                provider_payment_id=create.provider_payment_id,
                status=PaymentStatus.COMPLETED,
            )
        )
        before = metrics.counter(MetricName.REFUND_REJECTED)
        harness.client.post(
            "/api/v1/refunds",
            json={
                "payment_id": str(payment.payment_id),
                "idempotency_key": "metric-over-refund",
                "amount": "500.00",
            },
            headers=harness.auth(),
        )
        assert metrics.counter(MetricName.REFUND_REJECTED) == before + 1
