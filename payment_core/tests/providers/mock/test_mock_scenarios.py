"""Tests for the named §57 scenario fixtures + registry criterion (Task 11).

Covers acceptance criterion #2 ("all named scenarios exist as reusable
fixtures/functions") and #4 (registering ``MockProvider`` requires no changes to
any business service — it just goes through ``ProviderRegistry``).
"""

from __future__ import annotations

from payment_core.domain.enums import PaymentStatus
from payment_core.ports import Capability
from payment_core.providers.mock import MockProvider
from payment_core.providers.registry import ProviderRegistry
from payment_core.tests.providers.mock import scenarios as s


def test_scenario_successful_payment():
    result = s.scenario_successful_payment()
    assert result.status == PaymentStatus.COMPLETED
    assert result.payment is not None
    assert result.payment.status == PaymentStatus.COMPLETED


def test_scenario_payment_timeout():
    result = s.scenario_payment_timeout()
    assert result.error_code == "TIMEOUT"
    assert result.status == PaymentStatus.FAILED


def test_scenario_provider_success_webhook_lost():
    result = s.scenario_provider_success_webhook_lost()
    assert result.status == PaymentStatus.COMPLETED


def test_scenario_provider_success_local_db_failure():
    result = s.scenario_provider_success_local_db_failure()
    assert result.status == PaymentStatus.COMPLETED
    assert result.repaired is True


def test_scenario_duplicate_webhook():
    result = s.scenario_duplicate_webhook()
    assert len(result.webhooks) == 2
    assert result.replayed is True
    assert result.webhooks[0].event_id == result.webhooks[1].event_id


def test_scenario_duplicate_payment_request():
    result = s.scenario_duplicate_payment_request()
    assert result.duplicate is True


def test_scenario_failed_refund():
    result = s.scenario_failed_refund()
    assert result.error_code == "INTERNAL"


def test_scenario_partial_refund():
    result = s.scenario_partial_refund()
    assert len(result.refunds) == 1
    assert result.refunds[0].status.value == "PARTIALLY_REFUNDED"


def test_scenario_reconciliation_repair():
    result = s.scenario_reconciliation_repair()
    assert result.repaired is True
    assert result.status == PaymentStatus.PENDING  # repaired to provider's truth


def test_scenario_delayed_webhook():
    result = s.scenario_delayed_webhook()
    assert result.status == PaymentStatus.COMPLETED
    assert len(result.webhooks) == 1


def test_ten_named_scenarios_exist():
    """Every §57 scenario must exist as a callable reusable fixture."""
    names = [
        "scenario_successful_payment",
        "scenario_payment_timeout",
        "scenario_provider_success_webhook_lost",
        "scenario_provider_success_local_db_failure",
        "scenario_duplicate_webhook",
        "scenario_duplicate_payment_request",
        "scenario_failed_refund",
        "scenario_partial_refund",
        "scenario_reconciliation_repair",
        "scenario_delayed_webhook",
    ]
    for name in names:
        assert callable(getattr(s, name, None)), f"missing scenario {name}"


def test_mock_registers_in_registry_without_service_changes():
    """Registering MockProvider is a pure registry action — no business logic
    or provider-conditional code is touched (criterion #4)."""
    registry = ProviderRegistry()
    registry.register(MockProvider)
    assert "mock" in registry
    provider = registry.get("mock")
    assert provider.name == "mock"
    # the full port is reachable through the registry entry
    assert provider.supports(Capability.CREATE_PAYMENT)
    assert provider.supports(Capability.REFUND)
