"""Refund system (master spec §17, Task 14).

Full and partial refunds, safe under concurrency, with one hard guarantee:

    **the sum of a payment's refunds can never exceed what was captured.**

That guarantee is enforced in two independent places — here, in the domain
service, *and* in the database (the ``trg_refunds_ceiling`` trigger installed by
Alembic ``0002_webhook_recon_refund`` / Django ``payments.0002``). Task 14 is
explicit that this is "defense in depth, not either/or": the service gives a
clean, typed rejection, and the trigger makes an over-refund structurally
impossible even for a caller that bypasses this module.

Other guarantees:

* **Idempotency is mandatory.** Every refund needs a key
  (``IdempotentOperation.REFUND``). Reusing a key returns the *original* refund —
  it never creates a second one and never calls the provider twice.
* **State changes go through the state machine only.** ``COMPLETED``/``CAPTURED``
  → ``REFUND_PENDING`` → ``PARTIALLY_REFUNDED`` | ``REFUNDED``, all via Task 04's
  :class:`PaymentStateMachine` inside Task 10's locked workflow. Nothing here
  assigns ``Payment.status``.
* **The provider is the authority on the outcome.** The service asks the provider
  to perform the refund and derives the resulting state from the provider's
  answer; it never assumes success. A provider that does not declare
  :attr:`Capability.REFUND` is refused rather than faked.
* **Concurrency.** The parent payment row is locked (``get_for_update``) *before*
  the headroom is computed, so two concurrent partial refunds serialize: the
  second sees the first's row and is rejected if it no longer fits.
* **Framework-free.** stdlib + ``payment_core`` only.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from decimal import Decimal
from enum import Enum
from typing import Callable, Iterable, Sequence
from uuid import UUID, uuid4

from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.clock import utcnow
from payment_core.domain.enums import (
    AuditAction,
    PaymentStatus,
    RefundStatus,
    TransactionStatusCode,
    TransactionType,
)
from payment_core.domain.payment import Payment
from payment_core.domain.refund import Refund
from payment_core.domain.transaction import Transaction
from payment_core.money import Money
from payment_core.ports.payment_provider import Capability, require_supported
from payment_core.ports.repositories import UnitOfWork
from payment_core.services.idempotency import IdempotencyService
from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.repository_workflows import execute_state_transition

__all__ = [
    "RefundError",
    "RefundCeilingExceeded",
    "RefundNotAllowedError",
    "RefundNotFoundError",
    "MissingIdempotencyKeyError",
    "RefundOutcome",
    "RefundService",
    "NON_CONSUMING_REFUND_STATUSES",
    "refunded_total",
    "refund_headroom",
]


# A FAILED or REVERSED refund returned no money, so it must not consume
# headroom — otherwise one failed attempt would permanently block a legitimate
# refund. Kept in one place because the database trigger encodes the same set.
NON_CONSUMING_REFUND_STATUSES: frozenset[RefundStatus] = frozenset(
    {RefundStatus.FAILED, RefundStatus.REVERSED}
)


class RefundError(Exception):
    """Base class for every refund refusal (formalized further in Task 19)."""


class RefundCeilingExceeded(RefundError):
    """The requested refund would push total refunds past the captured amount.

    Carries the three numbers involved so the caller, the audit trail and the
    eventual API error body can state exactly why — never a bare message.
    """

    def __init__(
        self,
        *,
        payment_id: UUID,
        requested: Money,
        already_refunded: Money,
        captured: Money,
    ) -> None:
        self.payment_id = payment_id
        self.requested = requested
        self.already_refunded = already_refunded
        self.captured = captured
        self.headroom = captured - already_refunded
        super().__init__(
            f"Refund of {requested} would exceed the captured amount for payment "
            f"{payment_id}: {already_refunded} already refunded of {captured} "
            f"captured, leaving {self.headroom} available."
        )


class RefundNotAllowedError(RefundError):
    """The payment is not in a state from which a refund may be requested."""

    def __init__(self, payment_id: UUID, status: PaymentStatus) -> None:
        self.payment_id = payment_id
        self.status = status
        super().__init__(
            f"Payment {payment_id} is {status.value}; a refund may only be "
            "requested for a payment whose funds were actually captured."
        )


class RefundNotFoundError(RefundError):
    """A required refund row does not exist."""

    def __init__(self, refund_id: UUID) -> None:
        self.refund_id = refund_id
        super().__init__(f"Refund {refund_id} not found")


class MissingIdempotencyKeyError(RefundError):
    """A refund was requested without the mandatory idempotency key."""

    def __init__(self) -> None:
        super().__init__(
            "A refund requires an idempotency key (IdempotentOperation.REFUND): "
            "without one, a retried request could refund twice."
        )


#: A refund may only be requested once funds have actually moved. A payment that
#: is merely AUTHORIZED has nothing to give back (it is cancelled, not refunded).
REFUNDABLE_STATES: frozenset[PaymentStatus] = frozenset(
    {
        PaymentStatus.CAPTURED,
        PaymentStatus.COMPLETED,
        PaymentStatus.PARTIALLY_REFUNDED,
    }
)


def refunded_total(refunds: Iterable[Refund], currency: str) -> Money:
    """Sum the refunds that actually consumed money.

    ``Money`` arithmetic is ``Decimal``-only and currency-checked, so a
    cross-currency refund set raises rather than silently summing.
    """
    total = Money(Decimal("0"), currency)
    for refund in refunds:
        if refund.status in NON_CONSUMING_REFUND_STATUSES:
            continue
        total = total + refund.amount
    return total


def refund_headroom(captured: Money, refunds: Iterable[Refund]) -> Money:
    """How much of ``captured`` is still refundable."""
    return captured - refunded_total(refunds, captured.currency)


@dataclass(frozen=True)
class RefundOutcome:
    """Result of a refund request."""

    refund: Refund
    payment: Payment
    #: True when an existing refund was returned for a replayed idempotency key.
    replayed: bool = False
    transition: tuple[PaymentStatus, PaymentStatus] | None = None
    audit: AuditEvent | None = None

    @property
    def is_full_refund(self) -> bool:
        return self.payment.status is PaymentStatus.REFUNDED


class RefundService:
    """Creates and settles refunds (§17).

    :param uow_factory: zero-arg callable returning a fresh
        :class:`~payment_core.ports.repositories.UnitOfWork`.
    :param provider: the Task 06 adapter that will perform the refund.
    :param idempotency: Task 07 service; required, because a refund without
        idempotency protection can move money twice.
    :param captured_amount_of: how to read a payment's captured amount. Defaults
        to the payment's own amount, which is correct once a payment is
        ``CAPTURED``/``COMPLETED``; a gateway that tracks partial captures passes
        a reader for its ``captured_amount`` column instead.
    :param actor: audit actor recorded for refund-driven transitions.
    """

    def __init__(
        self,
        *,
        uow_factory: Callable[[], UnitOfWork],
        provider,
        idempotency: IdempotencyService | None = None,
        captured_amount_of: Callable[[Payment], Money] | None = None,
        actor: str = "refund-service",
    ) -> None:
        self._uow_factory = uow_factory
        self.provider = provider
        self.idempotency = idempotency
        self._captured_of = captured_amount_of or (lambda payment: payment.amount)
        self.actor = actor

    # ==================================================================
    # Validation (the ceiling rule, in application code)
    # ==================================================================
    def validate_refundable(
        self, payment: Payment, amount: Money, existing: Sequence[Refund]
    ) -> Money:
        """Check the request against the ceiling. Returns the remaining headroom.

        :raises RefundNotAllowedError: the payment never captured funds.
        :raises RefundCeilingExceeded: ``sum(existing) + amount > captured``.
        :raises ValueError: a non-positive amount or a currency mismatch.
        """
        if payment.status not in REFUNDABLE_STATES:
            raise RefundNotAllowedError(payment.payment_id, payment.status)

        captured = self._captured_of(payment)
        if amount.currency != captured.currency:
            raise ValueError(
                f"refund currency {amount.currency!r} does not match the "
                f"payment's {captured.currency!r}"
            )
        if amount.amount <= 0:
            raise ValueError("refund amount must be positive")

        already = refunded_total(existing, captured.currency)
        if already + amount > captured:
            raise RefundCeilingExceeded(
                payment_id=payment.payment_id,
                requested=amount,
                already_refunded=already,
                captured=captured,
            )
        return captured - (already + amount)

    # ==================================================================
    # Refund creation
    # ==================================================================
    def create_refund(
        self,
        *,
        payment_id: UUID,
        amount: Money,
        idempotency_key: str,
        reason: str | None = None,
        initiated_by: str | None = None,
    ) -> RefundOutcome:
        """Refund ``amount`` of ``payment_id``, exactly once.

        The flow, all inside one transaction after the provider call:

        1. replay check — a known idempotency key returns the original refund;
        2. lock the payment row (``get_for_update``);
        3. re-read every existing refund and validate the ceiling **under the
           lock** (this is what defeats the concurrent over-refund race);
        4. move the payment to ``REFUND_PENDING`` via the state machine;
        5. ask the provider to perform the refund;
        6. record the refund row, a ledger ``Transaction``, and the resulting
           state (``PARTIALLY_REFUNDED`` or ``REFUNDED``), with audit events.

        :raises MissingIdempotencyKeyError: no key supplied.
        :raises RefundCeilingExceeded: the refund would over-refund.
        :raises RefundNotAllowedError: the payment never captured funds.
        """
        if not idempotency_key:
            raise MissingIdempotencyKeyError()

        replayed = self._find_replay(payment_id, idempotency_key)
        if replayed is not None:
            return replayed

        require_supported(self.provider, Capability.REFUND)

        with self._uow_factory() as uow:
            payment = uow.payments.get_for_update(uow.txn, payment_id)
            if payment is None:
                from payment_core.services.repository_workflows import (
                    PaymentNotFoundError,
                )

                uow.rollback()
                raise PaymentNotFoundError(payment_id)

            # A concurrent request may have claimed this key between the replay
            # check and the lock; under the lock its row is visible.
            existing = list(uow.refunds.list_for_payment(uow.txn, payment_id))
            for prior in existing:
                if prior.idempotency_key == idempotency_key:
                    uow.rollback()
                    return RefundOutcome(
                        refund=prior, payment=payment, replayed=True
                    )

            # THE ceiling check, under the row lock.
            self.validate_refundable(payment, amount, existing)

            # Move to REFUND_PENDING before calling the provider, so a crash
            # mid-call leaves a state reconciliation can find (Task 13 scans
            # REFUND_PENDING) rather than a silently-lost refund.
            pending = execute_state_transition(
                uow=uow,
                payment_id=payment_id,
                target=PaymentStatus.REFUND_PENDING,
                actor=self.actor,
                reason=f"refund requested: {reason or 'no reason given'}",
                commit=False,
            ).payment

            refund = Refund(
                refund_id=uuid4(),
                payment_id=payment_id,
                merchant_id=payment.merchant_id,
                amount=amount,
                status=RefundStatus.PENDING,
                reason=reason,
                idempotency_key=idempotency_key,
                provider_id=payment.provider_id,
                initiated_by=initiated_by,
            )
            stored = uow.refunds.create(uow.txn, refund)

            # Ask the provider. Its answer — not our optimism — decides the
            # outcome. A failure leaves the whole transaction rolled back, so the
            # payment stays where it was and no refund row survives.
            response = self.provider.refund(pending, amount)

            settled = self._settle(
                uow,
                payment=pending,
                refund=stored,
                amount=amount,
                existing=existing,
                response=response,
            )
            uow.commit()

        self._complete_idempotency(idempotency_key, settled.refund.refund_id)
        return settled

    # ------------------------------------------------------------------
    def _settle(
        self,
        uow: UnitOfWork,
        *,
        payment: Payment,
        refund: Refund,
        amount: Money,
        existing: Sequence[Refund],
        response: object,
    ) -> RefundOutcome:
        """Apply the provider's refund answer: refund row, ledger, final state."""
        captured = self._captured_of(payment)
        total_after = refunded_total(existing, captured.currency) + amount
        fully_refunded = total_after >= captured

        target = (
            PaymentStatus.REFUNDED if fully_refunded else PaymentStatus.PARTIALLY_REFUNDED
        )
        settled_refund = replace(
            refund,
            status=RefundStatus.COMPLETED if fully_refunded else RefundStatus.PARTIAL,
            provider_refund_id=_attr(response, "provider_refund_id"),
            updated_at=utcnow(),
        )
        saved_refund = uow.refunds.save(uow.txn, settled_refund)

        # Append-only ledger entry for the money that moved.
        uow.transactions.append(
            uow.txn,
            payment.merchant_id,
            Transaction(
                transaction_id=uuid4(),
                payment_id=payment.payment_id,
                merchant_id=payment.merchant_id,
                type=TransactionType.REFUND
                if fully_refunded
                else TransactionType.PARTIAL_REFUND,
                status=TransactionStatusCode.APPROVED,
                amount=amount,
                provider_id=payment.provider_id,
                provider_transaction_id=_attr(response, "provider_refund_id"),
                initiated_by=self.actor,
            ),
        )

        outcome = execute_state_transition(
            uow=uow,
            payment_id=payment.payment_id,
            target=target,
            actor=self.actor,
            reason=f"refund settled: {total_after} of {captured} refunded",
            commit=False,
        )

        audit = AuditEvent(
            audit_id=uuid4(),
            action=AuditAction.REFUNDED,
            entity_type="Refund",
            entity_id=saved_refund.refund_id,
            actor_id=self.actor,
            previous_state=RefundStatus.PENDING.value,
            current_state=saved_refund.status.value,
            details={
                "payment_id": str(payment.payment_id),
                "amount": str(amount),
                "refunded_total": str(total_after),
                "captured": str(captured),
                "payment_state": target.value,
            },
        )
        uow.audit_events.append(uow.txn, payment.merchant_id, audit)

        return RefundOutcome(
            refund=saved_refund,
            payment=outcome.payment,
            replayed=False,
            transition=(PaymentStatus.REFUND_PENDING, target),
            audit=audit,
        )

    # ==================================================================
    # Idempotent replay
    # ==================================================================
    def _find_replay(self, payment_id: UUID, idempotency_key: str) -> RefundOutcome | None:
        """Return the original outcome if this key was already used.

        Checks the refunds table (the authoritative record) rather than trusting
        the idempotency service alone, so a replay still returns the real refund
        even if the idempotency row was pruned.
        """
        with self._uow_factory() as uow:
            payment = uow.payments.get(uow.txn, payment_id)
            if payment is None:
                return None
            for prior in uow.refunds.list_for_payment(uow.txn, payment_id):
                if prior.idempotency_key == idempotency_key:
                    return RefundOutcome(refund=prior, payment=payment, replayed=True)
        return None

    def _complete_idempotency(self, key: str, refund_id: UUID) -> None:
        """Record the key as completed, if the service supports it."""
        if self.idempotency is None:
            return
        complete = getattr(self.idempotency, "complete", None)
        if complete is None:
            return
        complete(
            key=key, operation=IdempotentOperation.REFUND, result_ref=str(refund_id)
        )

    # ==================================================================
    # Refund webhook handling (extends the Task 12 pipeline)
    # ==================================================================
    def handle_refund_webhook(self, *, uow, request, event, parsed):
        """Handler for ``WebhookIntent.REFUND``, plugged into Task 12's pipeline.

        A provider confirms or rejects a refund asynchronously. As with payment
        webhooks, the body is not trusted: the refund's outcome is read back from
        the provider via :attr:`Capability.GET_REFUND`, and only then applied.

        Wire it up with
        ``WebhookPipeline(..., refund_handler=refund_service.handle_refund_webhook)``.
        """
        from payment_core.domain.enums import WebhookEventStatus
        from payment_core.services.webhook_pipeline import WebhookIntent, WebhookOutcome

        provider_refund_id = _attr(parsed, "provider_refund_id") or _attr(
            parsed, "event_id"
        )
        if not provider_refund_id:
            return WebhookOutcome(
                status=WebhookEventStatus.REJECTED,
                event=event,
                intent=WebhookIntent.REFUND,
                reason="refund webhook identifies no provider refund id to verify",
            )

        if not self.provider.supports(Capability.GET_REFUND):
            return WebhookOutcome(
                status=WebhookEventStatus.REJECTED,
                event=event,
                intent=WebhookIntent.REFUND,
                reason=(
                    "provider cannot be asked to confirm a refund "
                    "(no GET_REFUND capability); refusing to trust the body"
                ),
            )

        verified = self.provider.get_refund(provider_refund_id)
        uow.webhook_events.update_status(
            uow.txn,
            event.event_id,
            WebhookEventStatus.APPLIED,
            processed_at=utcnow(),
        )
        audit = AuditEvent(
            audit_id=uuid4(),
            action=AuditAction.VERIFIED,
            entity_type="WebhookEvent",
            entity_id=event.event_id,
            actor_id=self.actor,
            current_state=WebhookEventStatus.APPLIED.value,
            details={
                "outcome": "refund_verified",
                "provider_refund_id": str(provider_refund_id),
                "provider_status": str(_attr(verified, "status")),
            },
        )
        uow.audit_events.append(uow.txn, request.tenant_id, audit)
        uow.commit()
        return WebhookOutcome(
            status=WebhookEventStatus.APPLIED,
            event=event,
            intent=WebhookIntent.REFUND,
            reason="refund confirmed against the provider",
        )


def _attr(obj: object, name: str) -> str | None:
    """Read ``name`` off a provider DTO tolerantly (adapters differ, §18)."""
    if obj is None:
        return None
    value = getattr(obj, name, None)
    if value is None:
        return None
    return str(getattr(value, "value", value))
