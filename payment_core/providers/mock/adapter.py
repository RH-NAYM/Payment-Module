"""Mock/Sandbox payment provider — deterministic end-to-end simulation (Task 11).

This adapter makes the *entire* payment lifecycle exercisable without any real
financial transaction, proving core works before real providers land (master
spec §56 Sandbox Provider / §57 Payment Simulation). It satisfies the full
:class:`PaymentProvider` port and declares **every** :class:`Capability`, going
through exactly the same capability model and port real providers will use — no
special-cased shortcuts (GLOBAL_RULES / §55).

Behaviour is selected by a :class:`SimulationMode` carried on the request (or an
instance default) and is fully deterministic:

* ``SUCCESS`` / ``FAILURE`` / ``TIMEOUT`` / ``PENDING`` — the four base
  outcomes of ``create_payment``.
* ``DUPLICATE_WEBHOOK`` / ``DELAYED_WEBHOOK`` — the mock can deliver the *same*
  webhook twice or late (same ``event_id``) so replay/protection scenarios work.
* ``REFUND_FULL`` / ``REFUND_PARTIAL`` — refund status derives from how the
  refund amount compares to the payment amount.
* ``PROVIDER_ERROR`` — a simulated 5xx-equivalent raised by the adapter.
* ``RECONCILIATION_MISMATCH`` — the mock reports a provider-side truth that
  differs from what the local ledger believes.

The mock keeps an in-memory *provider-side* ledger (payments / refunds /
delivered webhooks). It is meant to be a synthetic, deterministic testing tool,
**not** a reverse-engineered clone of any real provider (GLOBAL_RULES).

This module is framework- and database-free: stdlib + ``payment_core`` types.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from dataclasses import replace
from decimal import Decimal
from uuid import uuid4

from payment_core.domain import Payment
from payment_core.money import Money
from payment_core.ports import Capability
from payment_core.providers.base import BasePaymentProvider
from payment_core.providers.mock.modes import (
    MockAuthorizeResponse,
    MockCancelResponse,
    MockCaptureResponse,
    MockCreatePaymentRequest,
    MockCreatePaymentResponse,
    MockGetPaymentResponse,
    MockGetRefundResponse,
    MockParsedWebhook,
    MockPaymentState,
    MockProviderError,
    MockProviderTimeoutError,
    MockReconciliationResult,
    MockRefundResponse,
    MockRefundState,
    MockWebhookPayload,
    ProviderStatus,
    SimulationMode,
    _resolve_mode,
    sign_payload,
)

__all__ = ["MockProvider"]

_DEFAULT_WEBHOOK_SECRET = b"mock-webhook-secret-not-a-real-secret"


class MockProvider(BasePaymentProvider):
    """Deterministic, stateful mock/sandbox payment provider."""

    NAME = "mock"

    # The mock implements the full port — every capability is supported.
    SUPPORTED_CAPABILITIES: frozenset[Capability] = frozenset(Capability)

    def __init__(
        self,
        *,
        default_mode: SimulationMode = SimulationMode.SUCCESS,
        webhook_secret: bytes = _DEFAULT_WEBHOOK_SECRET,
    ) -> None:
        super().__init__()
        self.default_mode = default_mode
        self._webhook_secret = webhook_secret
        # Provider-side ledger (the "provider's own record of reality").
        self._payments: dict[str, MockPaymentState] = {}
        self._refunds: dict[str, MockRefundState] = {}
        self._delivered_webhooks: set[str] = set()
        # Provider-side idempotency: (merchant, idempotency_key) -> payment id.
        self._idem_keys: dict[tuple[str, str], str] = {}

    # ------------------------------------------------------------------
    # internal helpers
    # ------------------------------------------------------------------
    def _get_payment_or_404(self, provider_payment_id: str | None) -> MockPaymentState:
        """Look up provider-side state, or raise the provider's 404.

        ``provider_payment_id`` is optional because ``Payment.provider_payment_id``
        is: a payment that was never successfully sent to the provider has none. That
        is a distinct situation from "the provider has never heard of this id", so it
        gets its own message rather than being looked up as ``None``.
        """
        if provider_payment_id is None:
            raise MockProviderError(
                "Payment has no provider_payment_id; it was never created at the provider",
                code="NOT_FOUND",
                http_status=404,
            )
        state = self._payments.get(provider_payment_id)
        if state is None:
            raise MockProviderError(
                f"Payment {provider_payment_id!r} not found at provider",
                code="NOT_FOUND",
                http_status=404,
            )
        return state

    def _replace_payment(self, state: MockPaymentState) -> None:
        self._payments[state.provider_payment_id] = state

    def settle(
        self,
        provider_payment_id: str,
        *,
        status: ProviderStatus = ProviderStatus.COMPLETED,
    ) -> MockGetPaymentResponse:
        """Resolve a still-open payment, as a later provider action/webhook would.

        Lets ``PENDING`` (or ``INITIATED``/``CREATED``) payments be moved to a
        settled outcome after the fact — the mechanical basis of the
        "stays pending until a later simulated webhook resolves it" mode.
        """
        state = self._get_payment_or_404(provider_payment_id)
        if state.status not in (
            ProviderStatus.PENDING,
            ProviderStatus.INITIATED,
            ProviderStatus.CREATED,
        ):
            raise MockProviderError(
                f"Payment {provider_payment_id!r} is already resolved "
                f"({state.status.value}); nothing to settle",
                code="BAD_STATE",
                http_status=409,
            )
        self._replace_payment(replace(state, status=status))
        return self.get_payment(provider_payment_id)

    # ------------------------------------------------------------------
    # AUTHENTICATE
    # ------------------------------------------------------------------
    def authenticate(self, credentials: object) -> None:
        # Synthetic adapter: authentication always succeeds (no real secrets).
        self.require_supported(Capability.AUTHENTICATE)
        return None

    # ------------------------------------------------------------------
    # CREATE_PAYMENT
    # ------------------------------------------------------------------
    def create_payment(self, request: object) -> MockCreatePaymentResponse:
        self.require_supported(Capability.CREATE_PAYMENT)
        # The port types `request` as `object` so the core never depends on any one
        # provider's request shape. Checking it here turns that duck-typing into a
        # checked assumption and gives a clear error instead of an AttributeError
        # somewhere further down.
        if not isinstance(request, MockCreatePaymentRequest):
            raise TypeError(
                "MockProvider.create_payment expects a MockCreatePaymentRequest, "
                f"got {type(request).__name__}"
            )
        req = request
        mode = _resolve_mode(req.mode, req.meta, self.default_mode)

        if mode == SimulationMode.PROVIDER_ERROR:
            raise MockProviderError(
                "Simulated provider 5xx while creating payment",
                code="INTERNAL",
                http_status=500,
            )
        if mode == SimulationMode.TIMEOUT:
            raise MockProviderTimeoutError()

        # Provider-side idempotency: a repeated (merchant, idempotency_key)
        # returns the SAME provider payment instead of creating a second one —
        # the provider-side half of the "duplicate payment request" scenario.
        merchant_key = str(req.merchant_id) if req.merchant_id else ""
        dedup_key: tuple[str, str] | None = (
            (merchant_key, req.idempotency_key) if req.idempotency_key else None
        )
        if dedup_key is not None:
            existing = self._idem_keys.get(dedup_key)
            if existing is not None:
                prior = self._get_payment_or_404(existing)
                return MockCreatePaymentResponse(
                    provider_payment_id=prior.provider_payment_id,
                    provider_transaction_id=prior.provider_transaction_id,
                    status=prior.status,
                    mode=prior.mode,
                    checkout_url=(
                        f"https://sandbox.mock.test/checkout/{prior.provider_payment_id}"
                    ),
                )

        provider_payment_id = f"mockpay_{uuid4().hex}"
        provider_transaction_id = f"mocktxn_{uuid4().hex}"

        # status the provider will report for this mode
        if mode == SimulationMode.FAILURE:
            status = ProviderStatus.FAILED
        elif mode in (SimulationMode.PENDING, SimulationMode.RECONCILIATION_MISMATCH):
            status = ProviderStatus.PENDING  # provider still resolving
        else:
            # SUCCESS and webhook/refund modes default to a settled payment.
            status = ProviderStatus.COMPLETED

        zero = Money(Decimal("0.00"), req.amount.currency)
        state = MockPaymentState(
            provider_payment_id=provider_payment_id,
            provider_transaction_id=provider_transaction_id,
            amount=req.amount,
            status=status,
            refunded=zero,
            mode=mode,
        )
        self._payments[provider_payment_id] = state
        if dedup_key is not None:
            self._idem_keys[dedup_key] = provider_payment_id

        return MockCreatePaymentResponse(
            provider_payment_id=provider_payment_id,
            provider_transaction_id=provider_transaction_id,
            status=status,
            mode=mode,
            checkout_url=f"https://sandbox.mock.test/checkout/{provider_payment_id}",
        )

    # ------------------------------------------------------------------
    # INITIATE_CHECKOUT
    # ------------------------------------------------------------------
    def initiate_checkout(self, request: object) -> MockCreatePaymentResponse:
        self.require_supported(Capability.INITIATE_CHECKOUT)
        # The mock's "initiate checkout" creates the payment and returns a URL,
        # exactly as a hosted-checkout gateway would.
        return self.create_payment(request)

    # ------------------------------------------------------------------
    # GET_PAYMENT / VERIFY_PAYMENT
    # ------------------------------------------------------------------
    def get_payment(self, provider_payment_id: str) -> MockGetPaymentResponse:
        self.require_supported(Capability.GET_PAYMENT)
        state = self._get_payment_or_404(provider_payment_id)
        return MockGetPaymentResponse(
            provider_payment_id=state.provider_payment_id,
            provider_transaction_id=state.provider_transaction_id,
            status=state.status,
            amount=state.amount,
        )

    def verify_payment(self, provider_payment_id: str) -> MockGetPaymentResponse:
        self.require_supported(Capability.VERIFY_PAYMENT)
        # For the mock, "verifying" means re-reading the provider's ledger.
        return self.get_payment(provider_payment_id)

    # ------------------------------------------------------------------
    # AUTHORIZE / CAPTURE / CANCEL
    # ------------------------------------------------------------------
    def authorize(self, payment: Payment, amount: Money | None = None) -> MockAuthorizeResponse:
        self.require_supported(Capability.AUTHORIZE)
        state = self._get_payment_or_404(payment.provider_payment_id)
        self._replace_payment(replace(state, status=ProviderStatus.AUTHORIZED))
        return MockAuthorizeResponse(provider_payment_id=state.provider_payment_id)

    def capture(self, payment: Payment, amount: Money | None = None) -> MockCaptureResponse:
        self.require_supported(Capability.CAPTURE)
        state = self._get_payment_or_404(payment.provider_payment_id)
        self._replace_payment(replace(state, status=ProviderStatus.CAPTURED))
        return MockCaptureResponse(provider_payment_id=state.provider_payment_id)

    def cancel(self, payment: Payment) -> MockCancelResponse:
        self.require_supported(Capability.CANCEL)
        state = self._get_payment_or_404(payment.provider_payment_id)
        # A cancelled payment the provider reports as failed/void upstream.
        self._replace_payment(replace(state, status=ProviderStatus.FAILED))
        return MockCancelResponse(provider_payment_id=state.provider_payment_id)

    # ------------------------------------------------------------------
    # REFUND / GET_REFUND
    # ------------------------------------------------------------------
    def refund(self, payment: Payment, amount: Money) -> MockRefundResponse:
        self.require_supported(Capability.REFUND)
        state = self._get_payment_or_404(payment.provider_payment_id)

        if self.default_mode == SimulationMode.PROVIDER_ERROR:
            raise MockProviderError(
                "Simulated provider 5xx while processing refund",
                code="INTERNAL",
                http_status=500,
            )
        if self.default_mode == SimulationMode.TIMEOUT:
            raise MockProviderTimeoutError()

        # Full vs partial refund is driven deterministically by the amount:
        # amount >= payment amount -> full; otherwise partial.
        if amount.amount >= state.amount.amount:
            refund_status = ProviderStatus.REFUNDED
        else:
            refund_status = ProviderStatus.PARTIALLY_REFUNDED

        provider_refund_id = f"mockref_{uuid4().hex}"
        prev = state.refunded or Money(Decimal("0.00"), amount.currency)
        self._refunds[provider_refund_id] = MockRefundState(
            provider_refund_id=provider_refund_id,
            provider_payment_id=state.provider_payment_id,
            amount=amount,
            status=refund_status,
        )
        self._replace_payment(replace(state, status=refund_status, refunded=prev))

        return MockRefundResponse(
            provider_refund_id=provider_refund_id,
            provider_payment_id=state.provider_payment_id,
            refunded_amount=amount,
            status=refund_status,
        )

    def get_refund(self, provider_refund_id: str) -> MockGetRefundResponse:
        self.require_supported(Capability.GET_REFUND)
        state = self._refunds.get(provider_refund_id)
        if state is None:
            raise MockProviderError(
                f"Refund {provider_refund_id!r} not found at provider",
                code="NOT_FOUND",
                http_status=404,
            )
        return MockGetRefundResponse(
            provider_refund_id=state.provider_refund_id,
            status=state.status,
            amount=state.amount,
        )

    # ------------------------------------------------------------------
    # WEBHOOK verification / parsing / emission
    # ------------------------------------------------------------------
    @staticmethod
    def _signable(payload: object) -> Mapping[str, str]:
        """The part of a delivery the signature covers.

        A transport hands the whole delivery to the port, so the adapter — which
        is the only thing that knows its own wire shape — narrows it to the body
        the signature was computed over. Accepting the envelope
        (:class:`MockWebhookPayload`) or the bare body makes
        ``verify_webhook``/``parse_webhook`` consumable from one request object,
        which is what the Task 12 pipeline passes.
        """
        # The envelope's inner body, whether the envelope is the in-process
        # dataclass (attribute) or a decoded JSON object (key). Checking only the
        # attribute would silently sign the WHOLE envelope for an HTTP delivery,
        # which then fails to verify against a signature computed over the body.
        inner = getattr(payload, "payload", None)
        if inner is None and isinstance(payload, Mapping):
            inner = payload.get("payload")
        if isinstance(inner, Mapping):
            return inner
        if isinstance(payload, Mapping):
            return payload
        raise MockProviderError(
            "webhook body is not a mapping; nothing to verify",
            code="VALIDATION",
            http_status=400,
        )

    def verify_webhook(self, *, payload: object, signature: str, timestamp: str) -> bool:
        self.require_supported(Capability.WEBHOOK_VERIFICATION)
        expected = sign_payload(self._signable(payload), self._webhook_secret, timestamp)
        return hmac.compare_digest((signature or ""), expected)

    def parse_webhook(self, payload: object) -> MockParsedWebhook:
        """Normalize a delivery into the shape the Task 12 pipeline consumes.

        Accepts either the in-process :class:`MockWebhookPayload` envelope or the
        decoded JSON body an HTTP transport hands over — a real adapter has to cope
        with the latter, since that is all that arrives over the wire. Reading the
        envelope's fields through one accessor keeps both paths on one code path
        rather than two that can drift.
        """
        self.require_supported(Capability.WEBHOOK_PARSING)

        def field(name: str) -> object:
            if isinstance(payload, Mapping):
                return payload.get(name)
            return getattr(payload, name, None)

        inner = field("payload")
        if not isinstance(inner, Mapping):
            raise MockProviderError(
                "webhook delivery carries no payload object to parse",
                code="VALIDATION",
                http_status=400,
            )
        body = dict(inner)
        try:
            status = ProviderStatus(body["status"])
        except (KeyError, ValueError) as exc:
            raise MockProviderError(
                "webhook payload carries no recognizable provider status",
                code="VALIDATION",
                http_status=400,
            ) from exc
        return MockParsedWebhook(
            event_id=str(field("event_id") or ""),
            event_type=str(field("event_type") or ""),
            provider_payment_id=str(field("provider_payment_id") or ""),
            provider_status=status,
            payload=body,
        )

    def emit_webhook(
        self,
        provider_payment_id: str,
        event_type: str = "payment.completed",
        *,
        timestamp: str | None = None,
    ) -> MockWebhookPayload:
        """Simulate the provider delivering a webhook for a known payment.

        The ``event_id`` is deterministic in ``(provider_payment_id, event_type)``
        so calling this twice yields the *same* event — the basis for duplicate
        and delayed webhook scenarios. Note that determinism lives in the event
        id, not the clock, so the timestamp is free to vary.

        The default timestamp is deliberately a fixed past instant, which makes a
        default delivery *stale* under a realistic freshness window — handy for
        exercising §14's replay rejection. Pass ``timestamp`` (e.g. "now") when
        the test needs a delivery that a production-sized window accepts.

        The payload is signed over the given timestamp, so a caller cannot
        re-stamp a delivery after the fact without breaking the signature — which
        is exactly the property replay protection relies on.
        """
        state = self._get_payment_or_404(provider_payment_id)
        event_id = hashlib.sha256(f"{provider_payment_id}:{event_type}".encode()).hexdigest()[:24]
        timestamp = timestamp or "2026-08-19T00:00:00Z"
        payload: Mapping[str, str] = {
            "provider_payment_id": provider_payment_id,
            "event_type": event_type,
            "status": state.status.value,
        }
        signature = sign_payload(payload, self._webhook_secret, timestamp)
        self._delivered_webhooks.add(event_id)
        return MockWebhookPayload(
            event_id=event_id,
            event_type=event_type,
            provider_payment_id=provider_payment_id,
            payload=payload,
            signature=signature,
            timestamp=timestamp,
            delivered_at=timestamp,
        )

    # ------------------------------------------------------------------
    # RECONCILIATION
    # ------------------------------------------------------------------
    def reconcile_transaction(self, provider_transaction_id: str) -> MockReconciliationResult:
        self.require_supported(Capability.RECONCILIATION)
        state = next(
            (
                p
                for p in self._payments.values()
                if p.provider_transaction_id == provider_transaction_id
            ),
            None,
        )
        if state is None:
            raise MockProviderError(
                f"Transaction {provider_transaction_id!r} not found at provider",
                code="NOT_FOUND",
                http_status=404,
            )
        # ``matched`` reflects provider-internal consistency (always True here);
        # a caller detects *local* mismatch by comparing this provider truth to
        # its own expected record (see scenario_reconciliation_repair).
        return MockReconciliationResult(
            provider_transaction_id=state.provider_transaction_id,
            provider_amount=state.amount,
            provider_status=state.status,
            matched=True,
        )
