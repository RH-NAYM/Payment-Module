"""Individual tests for each of the ten §56 simulation modes (Task 11).

Each test drives :class:`MockProvider` through exactly one mode and asserts the
deterministic outcome. This is acceptance criterion #1 ("all 10 simulation modes
are implemented and individually tested") — every mode is exercised, none is
merely theoretically possible.
"""

from __future__ import annotations

from decimal import Decimal
from uuid import uuid4

import pytest

from payment_core.domain.enums import PaymentStatus
from payment_core.domain.payment import Payment
from payment_core.money import Money
from payment_core.providers.mock import (
    MockCreatePaymentRequest,
    MockProvider,
    MockProviderError,
    MockProviderTimeoutError,
    ProviderStatus,
    SimulationMode,
)

AMOUNT = Money(Decimal("100.00"), "BDT")


def _req(*, mode=None, meta=None, idem="k"):
    return MockCreatePaymentRequest(
        amount=AMOUNT, merchant_id=uuid4(), idempotency_key=idem, mode=mode, meta=meta or {}
    )


def test_mode_success():
    provider = MockProvider()
    response = provider.create_payment(_req(mode=SimulationMode.SUCCESS))
    assert response.status == ProviderStatus.COMPLETED
    assert provider.get_payment(response.provider_payment_id).status == ProviderStatus.COMPLETED


def test_mode_failure():
    provider = MockProvider()
    response = provider.create_payment(_req(mode=SimulationMode.FAILURE))
    assert response.status == ProviderStatus.FAILED


def test_mode_timeout():
    provider = MockProvider()
    with pytest.raises(MockProviderTimeoutError) as exc:
        provider.create_payment(_req(mode=SimulationMode.TIMEOUT))
    assert exc.value.code == "TIMEOUT"
    assert exc.value.http_status == 504


def test_mode_pending_resolves_later_via_webhook():
    provider = MockProvider()
    response = provider.create_payment(_req(mode=SimulationMode.PENDING))
    assert response.status == ProviderStatus.PENDING
    # still pending on the provider until a later action resolves it
    assert provider.get_payment(response.provider_payment_id).status == ProviderStatus.PENDING
    # a later action/webhook settles it
    resolved = provider.settle(response.provider_payment_id)
    assert resolved.status == ProviderStatus.COMPLETED
    webhook = provider.emit_webhook(response.provider_payment_id)
    parsed = provider.parse_webhook(webhook)
    assert parsed.provider_status == ProviderStatus.COMPLETED


def test_mode_duplicate_webhook():
    provider = MockProvider()
    response = provider.create_payment(_req(mode=SimulationMode.DUPLICATE_WEBHOOK, idem="dw"))
    first = provider.emit_webhook(response.provider_payment_id)
    second = provider.emit_webhook(response.provider_payment_id)
    # the same delivery re-arrives -> identical event id (replay detectable)
    assert first.event_id == second.event_id


def test_mode_delayed_webhook():
    provider = MockProvider()
    response = provider.create_payment(_req(mode=SimulationMode.DELAYED_WEBHOOK, idem="dl"))
    webhook = provider.emit_webhook(response.provider_payment_id)
    # verified + parsed as a normal completion webhook despite being late
    assert provider.verify_webhook(
        payload=webhook.payload, signature=webhook.signature, timestamp=webhook.timestamp
    )
    assert provider.parse_webhook(webhook).provider_status == ProviderStatus.COMPLETED


def test_mode_refund_full():
    provider = MockProvider(default_mode=SimulationMode.REFUND_FULL)
    response = provider.create_payment(_req(mode=SimulationMode.SUCCESS, idem="rf"))
    created = provider.get_payment(response.provider_payment_id)
    payment = Payment(
        payment_id=uuid4(),
        merchant_id=uuid4(),
        amount=created.amount,
        status=PaymentStatus.COMPLETED,
        provider_payment_id=response.provider_payment_id,
    )
    refund = provider.refund(payment, created.amount)
    assert refund.status == ProviderStatus.REFUNDED
    assert provider.get_refund(refund.provider_refund_id).status == ProviderStatus.REFUNDED


def test_mode_refund_partial():
    provider = MockProvider(default_mode=SimulationMode.REFUND_PARTIAL)
    response = provider.create_payment(_req(mode=SimulationMode.SUCCESS, idem="rp"))
    created = provider.get_payment(response.provider_payment_id)
    payment = Payment(
        payment_id=uuid4(),
        merchant_id=uuid4(),
        amount=created.amount,
        status=PaymentStatus.COMPLETED,
        provider_payment_id=response.provider_payment_id,
    )
    partial = Money(Decimal("30.00"), created.amount.currency)
    refund = provider.refund(payment, partial)
    assert refund.status == ProviderStatus.PARTIALLY_REFUNDED


def test_mode_provider_error():
    provider = MockProvider()
    with pytest.raises(MockProviderError) as exc:
        provider.create_payment(_req(mode=SimulationMode.PROVIDER_ERROR))
    assert exc.value.code == "INTERNAL"
    assert exc.value.http_status == 500


def test_mode_reconciliation_mismatch():
    provider = MockProvider()
    response = provider.create_payment(_req(mode=SimulationMode.RECONCILIATION_MISMATCH, idem="rc"))
    # provider still reports PENDING (the mismatch source vs. a local COMPLETED)
    assert response.status == ProviderStatus.PENDING
    reconcile = provider.reconcile_transaction(response.provider_transaction_id)
    assert reconcile.provider_status == ProviderStatus.PENDING


def test_mode_driven_by_metadata_flag():
    """The mode can be selected by a request metadata flag, not just the field."""
    provider = MockProvider()  # default SUCCESS
    response = provider.create_payment(_req(meta={"mode": "failure"}))
    assert response.status == ProviderStatus.FAILED
