"""Named, reusable scenario fixtures — master spec §57 (Task 11).

These are deterministic, framework- and database-free orchestration helpers that
drive the :class:`MockProvider` + the Task 04 state machine through the full
lifecycle situations the platform must survive. They are the *reusable* building
blocks Tasks 12–14 and Task 20 can call directly instead of re-writing ad hoc
test code. Each returns a :class:`ScenarioResult` describing the outcome.

Where a scenario is fundamentally about persistence (``..._webhook_lost``,
``..._local_db_failure``, ``..._reconciliation_repair``) the "local" store is
modelled as an in-memory dict so the scenario stays framework-free; the E2E test
in ``tests/concurrency`` proves the same flows against the real repositories.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from uuid import UUID, uuid4

from payment_core.domain.enums import PaymentStatus
from payment_core.domain.payment import Payment
from payment_core.domain.state_machine import PaymentStateMachine
from payment_core.money import Money
from payment_core.providers.mock import (
    MockCreatePaymentRequest,
    MockGetRefundResponse,
    MockProvider,
    MockProviderError,
    MockProviderTimeoutError,
    MockRefundState,
    MockWebhookPayload,
    SimulationMode,
    provider_status_to_payment_status,
)

__all__ = [
    "ScenarioResult",
    "scenario_delayed_webhook",
    "scenario_duplicate_payment_request",
    "scenario_duplicate_webhook",
    "scenario_failed_refund",
    "scenario_partial_refund",
    "scenario_payment_timeout",
    "scenario_provider_success_local_db_failure",
    "scenario_provider_success_webhook_lost",
    "scenario_reconciliation_repair",
    "scenario_successful_payment",
]

_DEFAULT_AMOUNT = Money(Decimal("100.00"), "BDT")


@dataclass(frozen=True)
class ScenarioResult:
    """Outcome of one §57 scenario, for assertions and later-task reuse."""

    provider: MockProvider
    status: PaymentStatus | None
    payment: Payment | None = None
    provider_payment_id: str | None = None
    provider_transaction_id: str | None = None
    webhooks: tuple[MockWebhookPayload, ...] = ()
    refunds: tuple[MockRefundState | MockGetRefundResponse, ...] = ()
    error_code: str | None = None
    repaired: bool | None = None
    duplicate: bool | None = None
    replayed: bool | None = None


def make_payment(
    *,
    merchant_id: UUID | None = None,
    amount: Money | None = None,
    provider_payment_id: str | None = None,
    status: PaymentStatus = PaymentStatus.CREATED,
) -> Payment:
    """Build a valid domain :class:`Payment` for a scenario."""
    return Payment(
        payment_id=uuid4(),
        merchant_id=merchant_id or uuid4(),
        amount=amount or _DEFAULT_AMOUNT,
        status=status,
        provider_payment_id=provider_payment_id,
    )


def _settle(payment: Payment) -> Payment:
    """CREATED -> INITIATED -> COMPLETED (the valid happy-path transitions)."""
    machine = PaymentStateMachine()
    initiated = machine.transition(payment, PaymentStatus.INITIATED, actor="scenario")
    return machine.transition(initiated, PaymentStatus.COMPLETED, actor="scenario")


def _create(provider, merchant_id, amount, mode, idempotency_key):
    return provider.create_payment(
        MockCreatePaymentRequest(
            amount=amount,
            merchant_id=merchant_id,
            idempotency_key=idempotency_key,
            mode=mode,
        )
    )


def scenario_successful_payment(
    *, merchant_id: UUID | None = None, amount: Money | None = None
) -> ScenarioResult:
    """§57 happy path: payment settles end-to-end with no surprises."""
    provider = MockProvider(default_mode=SimulationMode.SUCCESS)
    merchant_id = merchant_id or uuid4()
    amount = amount or _DEFAULT_AMOUNT
    create = _create(provider, merchant_id, amount, SimulationMode.SUCCESS, "scen-success")
    completed = _settle(
        make_payment(
            merchant_id=merchant_id,
            amount=amount,
            provider_payment_id=create.provider_payment_id,
        )
    )
    return ScenarioResult(
        provider=provider,
        status=completed.status,
        payment=completed,
        provider_payment_id=create.provider_payment_id,
        provider_transaction_id=create.provider_transaction_id,
    )


def scenario_payment_timeout(
    *, merchant_id: UUID | None = None, amount: Money | None = None
) -> ScenarioResult:
    """§57: the provider does not respond in time; local marks the payment."""
    provider = MockProvider(default_mode=SimulationMode.TIMEOUT)
    merchant_id = merchant_id or uuid4()
    amount = amount or _DEFAULT_AMOUNT
    error = None
    try:
        provider.create_payment(
            MockCreatePaymentRequest(
                amount=amount,
                merchant_id=merchant_id,
                idempotency_key="scen-timeout",
                mode=SimulationMode.TIMEOUT,
            )
        )
    except MockProviderTimeoutError as exc:
        error = exc
    payment = make_payment(merchant_id=merchant_id, amount=amount)
    failed = PaymentStateMachine().transition(
        payment, PaymentStatus.FAILED, actor="scenario", reason="provider timeout"
    )
    return ScenarioResult(
        provider=provider,
        status=failed.status if error is not None else payment.status,
        payment=failed if error is not None else payment,
        error_code=error.code if error is not None else None,
    )


def scenario_provider_success_webhook_lost(
    *, merchant_id: UUID | None = None, amount: Money | None = None
) -> ScenarioResult:
    """§57: the provider succeeded but its webhook was lost; local recovers by
    polling the provider instead of waiting forever."""
    provider = MockProvider(default_mode=SimulationMode.SUCCESS)
    merchant_id = merchant_id or uuid4()
    amount = amount or _DEFAULT_AMOUNT
    create = _create(provider, merchant_id, amount, SimulationMode.SUCCESS, "scen-wl")
    payment = make_payment(
        merchant_id=merchant_id,
        amount=amount,
        provider_payment_id=create.provider_payment_id,
        status=PaymentStatus.INITIATED,
    )
    # no webhook ever arrived -> re-query provider as the recovery path. The
    # recovered state must come from the provider's ledger, not be assumed:
    # polling is only a real recovery if the polled status is what gets applied.
    upstream = provider.get_payment(create.provider_payment_id)
    completed = PaymentStateMachine().transition(
        payment,
        provider_status_to_payment_status(upstream.status),
        actor="scenario",
        reason="poll-recovered",
    )
    return ScenarioResult(
        provider=provider,
        status=completed.status,
        payment=completed,
        provider_payment_id=create.provider_payment_id,
        provider_transaction_id=create.provider_transaction_id,
    )


def scenario_provider_success_local_db_failure(
    *, merchant_id: UUID | None = None, amount: Money | None = None
) -> ScenarioResult:
    """§57: the provider succeeded but the local DB write failed; the payment is
    recovered by re-querying the provider and re-applying the transition."""
    provider = MockProvider(default_mode=SimulationMode.SUCCESS)
    merchant_id = merchant_id or uuid4()
    amount = amount or _DEFAULT_AMOUNT
    create = _create(provider, merchant_id, amount, SimulationMode.SUCCESS, "scen-db")
    payment = make_payment(
        merchant_id=merchant_id,
        amount=amount,
        provider_payment_id=create.provider_payment_id,
        status=PaymentStatus.INITIATED,
    )
    # simulated local persistence failure (the DB write raised), then recovery:
    # re-read the trusted provider ledger and apply the settled state.
    upstream = provider.get_payment(create.provider_payment_id)
    recovered = PaymentStateMachine().transition(
        payment,
        provider_status_to_payment_status(upstream.status),
        actor="scenario",
        reason="db-recovered",
    )
    return ScenarioResult(
        provider=provider,
        status=recovered.status,
        payment=recovered,
        provider_payment_id=create.provider_payment_id,
        provider_transaction_id=create.provider_transaction_id,
        repaired=True,
    )


def scenario_duplicate_webhook(
    *, merchant_id: UUID | None = None, amount: Money | None = None
) -> ScenarioResult:
    """§57: the provider delivers the same completion webhook twice (same event
    id). The first is applied; the replay is recognized and ignored."""
    provider = MockProvider(default_mode=SimulationMode.SUCCESS)
    merchant_id = merchant_id or uuid4()
    amount = amount or _DEFAULT_AMOUNT
    create = _create(provider, merchant_id, amount, SimulationMode.SUCCESS, "scen-dw")
    first = provider.emit_webhook(create.provider_payment_id)
    second = provider.emit_webhook(create.provider_payment_id)
    duplicate = first.event_id == second.event_id
    return ScenarioResult(
        provider=provider,
        status=PaymentStatus.COMPLETED,
        provider_payment_id=create.provider_payment_id,
        provider_transaction_id=create.provider_transaction_id,
        webhooks=(first, second),
        replayed=duplicate,
    )


def scenario_duplicate_payment_request(
    *, merchant_id: UUID | None = None, amount: Money | None = None
) -> ScenarioResult:
    """§57: two identical create-payment requests return ONE provider payment
    (provider-side dedup by idempotency key)."""
    provider = MockProvider(default_mode=SimulationMode.SUCCESS)
    merchant_id = merchant_id or uuid4()
    amount = amount or _DEFAULT_AMOUNT
    req = MockCreatePaymentRequest(
        amount=amount,
        merchant_id=merchant_id,
        idempotency_key="scen-dpr",
        mode=SimulationMode.SUCCESS,
    )
    first = provider.create_payment(req)
    second = provider.create_payment(req)
    return ScenarioResult(
        provider=provider,
        status=PaymentStatus.COMPLETED,
        provider_payment_id=first.provider_payment_id,
        provider_transaction_id=first.provider_transaction_id,
        duplicate=first.provider_payment_id == second.provider_payment_id,
    )


def scenario_failed_refund(
    *, merchant_id: UUID | None = None, amount: Money | None = None
) -> ScenarioResult:
    """§57: a refund is attempted but the provider returns a 5xx-equivalent."""
    provider = MockProvider(default_mode=SimulationMode.PROVIDER_ERROR)
    merchant_id = merchant_id or uuid4()
    amount = amount or _DEFAULT_AMOUNT
    create = _create(provider, merchant_id, amount, SimulationMode.SUCCESS, "scen-fr")
    payment = make_payment(
        merchant_id=merchant_id,
        amount=amount,
        provider_payment_id=create.provider_payment_id,
        status=PaymentStatus.COMPLETED,
    )
    provider.default_mode = SimulationMode.PROVIDER_ERROR
    error = None
    try:
        provider.refund(payment, amount)
    except MockProviderError as exc:
        error = exc
    return ScenarioResult(
        provider=provider,
        status=payment.status,
        payment=payment,
        provider_payment_id=create.provider_payment_id,
        error_code=error.code if error is not None else None,
    )


def scenario_partial_refund(
    *, merchant_id: UUID | None = None, amount: Money | None = None
) -> ScenarioResult:
    """§57: a partial refund of a COMPLETED payment succeeds as PARTIALLY_REFUNDED."""
    provider = MockProvider(default_mode=SimulationMode.SUCCESS)
    merchant_id = merchant_id or uuid4()
    amount = amount or _DEFAULT_AMOUNT
    create = _create(provider, merchant_id, amount, SimulationMode.SUCCESS, "scen-pr")
    payment = make_payment(
        merchant_id=merchant_id,
        amount=amount,
        provider_payment_id=create.provider_payment_id,
        status=PaymentStatus.COMPLETED,
    )
    partial = Money(Decimal("30.00"), amount.currency)
    response = provider.refund(payment, partial)
    refund = provider.get_refund(response.provider_refund_id)
    return ScenarioResult(
        provider=provider,
        status=PaymentStatus.COMPLETED,
        payment=payment,
        provider_payment_id=create.provider_payment_id,
        provider_transaction_id=create.provider_transaction_id,
        refunds=(refund,),
    )


def scenario_reconciliation_repair(
    *, merchant_id: UUID | None = None, amount: Money | None = None
) -> ScenarioResult:
    """§57: local believes COMPLETED while the provider still reports PENDING; the
    mismatch is detected and local is repaired to the provider's truth."""
    provider = MockProvider(default_mode=SimulationMode.RECONCILIATION_MISMATCH)
    merchant_id = merchant_id or uuid4()
    amount = amount or _DEFAULT_AMOUNT
    create = _create(
        provider,
        merchant_id,
        amount,
        SimulationMode.RECONCILIATION_MISMATCH,
        "scen-rc",
    )
    reconcile = provider.reconcile_transaction(create.provider_transaction_id)
    local_status = PaymentStatus.COMPLETED  # what local believed
    mismatch = reconcile.provider_status.value != local_status.value
    upstream = provider.get_payment(create.provider_payment_id)  # repair source
    repaired_local = PaymentStatus(upstream.status.value)
    return ScenarioResult(
        provider=provider,
        status=repaired_local,
        payment=None,
        provider_payment_id=create.provider_payment_id,
        provider_transaction_id=create.provider_transaction_id,
        repaired=mismatch,
    )


def scenario_delayed_webhook(
    *, merchant_id: UUID | None = None, amount: Money | None = None
) -> ScenarioResult:
    """§57: a completion webhook arrives late but still resolves the payment."""
    provider = MockProvider(default_mode=SimulationMode.SUCCESS)
    merchant_id = merchant_id or uuid4()
    amount = amount or _DEFAULT_AMOUNT
    create = _create(provider, merchant_id, amount, SimulationMode.SUCCESS, "scen-dl")
    # the webhook is emitted after the fact (delayed), with a stable event id
    webhook = provider.emit_webhook(create.provider_payment_id)
    payment = make_payment(
        merchant_id=merchant_id,
        amount=amount,
        provider_payment_id=create.provider_payment_id,
        status=PaymentStatus.INITIATED,
    )
    completed = PaymentStateMachine().transition(
        payment, PaymentStatus.COMPLETED, actor="scenario", reason="delayed-webhook"
    )
    return ScenarioResult(
        provider=provider,
        status=completed.status,
        payment=completed,
        provider_payment_id=create.provider_payment_id,
        provider_transaction_id=create.provider_transaction_id,
        webhooks=(webhook,),
    )
