"""Reconciliation engine (master spec §16, Task 13).

Repairs the classic failure this platform must survive: **the provider
succeeded, but the local database never found out** — the process crashed
between the provider call and the commit, the webhook was lost, or the network
partitioned. Left alone, that payment sits in ``PENDING`` forever while the
customer has been charged.

The engine is a scan → verify → classify → repair-or-flag loop:

1. **Scan** for payments stuck in a non-terminal state beyond a configurable
   age (``PaymentRepository.find_stale``).
2. **Verify** each candidate against the provider — ``reconcile_transaction``
   when the provider declares :attr:`Capability.RECONCILIATION`, otherwise
   ``get_payment``. Chosen by capability discovery, never by provider name.
3. **Classify** local vs. provider state as a match, a *resolvable* mismatch
   (local is behind the provider and the move is legal), or an *unresolvable*
   one (the amounts differ, or the provider's state is unreachable from ours).
4. **Repair** resolvable mismatches through the Task 04 state machine inside
   Task 10's lock → validate → transition → audit → commit pattern, writing a
   ``ReconciliationRecord`` and an ``AuditEvent``.
5. **Flag** unresolvable mismatches as ``UNRESOLVABLE`` for human review.

Non-negotiables (GLOBAL_RULES, §16):

* **Never guess.** No financial state changes without the provider's own answer
  first; if the provider cannot be reached, the candidate is left alone.
* **An amount mismatch is never auto-resolved.** It is always flagged for manual
  review — a differing amount means one of the two sides is wrong about money,
  which is not a thing software should silently pick a winner for.
* **Every repair writes both a ``ReconciliationRecord`` and an ``AuditEvent``.**
* **Safe against a concurrent webhook.** The repair re-reads the payment under
  ``get_for_update`` and re-checks the target *after* taking the lock, so a
  webhook that already applied the same transition is detected as an
  already-matched no-op instead of producing a second transition. The state
  machine is the final backstop: an illegal move raises rather than forcing.
* **No scheduler coupling.** :func:`run_reconciliation_batch` is a plain
  callable; Tasks 16/17 schedule it from ARQ/Celery. This module imports no
  Celery, no ARQ, no HTTP client and no ORM.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from uuid import UUID, uuid4

from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.clock import utcnow
from payment_core.domain.enums import (
    PaymentStatus,
    ReconciliationStatus,
)
from payment_core.domain.payment import Payment
from payment_core.domain.reconciliation_record import ReconciliationRecord
from payment_core.domain.state_machine import PaymentStateMachine
from payment_core.exceptions import InvalidStateTransitionError, ReconciliationError
from payment_core.money import Money
from payment_core.ports.payment_provider import Capability, PaymentProvider
from payment_core.ports.repositories import UnitOfWork
from payment_core.services.audit import AuditService
from payment_core.services.observability import MetricName
from payment_core.services.observability import metrics as _metrics
from payment_core.services.repository_workflows import execute_state_transition
from payment_core.services.retry_engine import ErrorClass, classify_error

__all__ = [
    "DEFAULT_SCAN_STATUSES",
    "MismatchKind",
    "ProviderView",
    "ReconciliationBatchReport",
    "ReconciliationConfig",
    "ReconciliationEngine",
    "ReconciliationOutcome",
    "run_reconciliation_batch",
]


class MismatchKind(str, Enum):
    """How local state compares to the provider's own answer."""

    #: Local and provider agree; nothing to do.
    MATCH = "MATCH"
    #: The provider has moved on and local can legally follow — auto-repairable.
    LOCAL_BEHIND = "LOCAL_BEHIND"
    #: The two sides disagree about money. NEVER auto-resolved.
    AMOUNT_MISMATCH = "AMOUNT_MISMATCH"
    #: The provider's state is not reachable from local state per the state
    #: machine (e.g. local is terminal). Needs a human.
    ILLEGAL_TRANSITION = "ILLEGAL_TRANSITION"
    #: The provider does not recognise the transaction at all.
    PROVIDER_UNKNOWN = "PROVIDER_UNKNOWN"
    #: The provider could not be reached; retry on the next batch.
    PROVIDER_UNREACHABLE = "PROVIDER_UNREACHABLE"
    #: The provider answered with something we cannot map to a domain state.
    UNMAPPABLE = "UNMAPPABLE"

    @property
    def requires_manual_review(self) -> bool:
        """True for verdicts a human must settle (never auto-resolved)."""
        return self in (
            MismatchKind.AMOUNT_MISMATCH,
            MismatchKind.ILLEGAL_TRANSITION,
            MismatchKind.PROVIDER_UNKNOWN,
            MismatchKind.UNMAPPABLE,
        )


#: The non-terminal states a stuck payment can be sitting in. Terminal states
#: are excluded: there is nothing left to reconcile once a payment is finished.
DEFAULT_SCAN_STATUSES: tuple[PaymentStatus, ...] = (
    PaymentStatus.CREATED,
    PaymentStatus.INITIATED,
    PaymentStatus.PENDING,
    PaymentStatus.AUTHORIZED,
    PaymentStatus.CAPTURED,
    # Task 14 extension: a refund left hanging is the same class of problem.
    PaymentStatus.REFUND_PENDING,
)


@dataclass(frozen=True)
class ProviderView:
    """The provider's authoritative answer about one payment, normalized.

    Built from whichever capability answered (``reconcile_transaction`` or
    ``get_payment``), so classification never depends on which one it was.
    """

    status: PaymentStatus | None
    amount: Money | None = None
    provider_transaction_id: str | None = None
    raw: object | None = None


@dataclass(frozen=True)
class ReconciliationConfig:
    """Tunables for a reconciliation batch (§39 configuration, not hardcoded)."""

    #: How long a payment must have sat unchanged before it is a candidate.
    stale_after: timedelta = timedelta(minutes=15)
    #: Which non-terminal states to scan.
    scan_statuses: tuple[PaymentStatus, ...] = DEFAULT_SCAN_STATUSES
    #: Maximum candidates per batch, so a run is bounded and interruptible.
    batch_limit: int = 100
    #: Audit actor recorded for engine-driven repairs.
    actor: str = "reconciliation-engine"

    def __post_init__(self) -> None:
        if self.stale_after.total_seconds() < 0:
            raise ValueError("stale_after must be non-negative")
        if self.batch_limit < 1:
            raise ValueError("batch_limit must be >= 1")
        if not self.scan_statuses:
            raise ValueError("scan_statuses must not be empty")
        for status in self.scan_statuses:
            if not isinstance(status, PaymentStatus):
                raise TypeError("scan_statuses must contain PaymentStatus members")


@dataclass(frozen=True)
class ReconciliationOutcome:
    """What the engine decided (and did) about one payment."""

    payment_id: UUID
    kind: MismatchKind
    local_status: PaymentStatus
    provider_status: PaymentStatus | None = None
    repaired: bool = False
    record: ReconciliationRecord | None = None
    audit: AuditEvent | None = None
    payment: Payment | None = None
    reason: str = ""

    @property
    def flagged_for_review(self) -> bool:
        """True iff a record was written asking for human resolution."""
        return self.record is not None and self.record.status is ReconciliationStatus.UNRESOLVABLE


@dataclass(frozen=True)
class ReconciliationBatchReport:
    """Aggregate result of one batch, for logging/metrics (Task 19)."""

    scanned: int
    outcomes: tuple[ReconciliationOutcome, ...]

    @property
    def repaired(self) -> tuple[ReconciliationOutcome, ...]:
        return tuple(o for o in self.outcomes if o.repaired)

    @property
    def matched(self) -> tuple[ReconciliationOutcome, ...]:
        return tuple(o for o in self.outcomes if o.kind is MismatchKind.MATCH)

    @property
    def needs_review(self) -> tuple[ReconciliationOutcome, ...]:
        return tuple(o for o in self.outcomes if o.flagged_for_review)

    @property
    def deferred(self) -> tuple[ReconciliationOutcome, ...]:
        """Candidates left for the next batch (provider unreachable)."""
        return tuple(o for o in self.outcomes if o.kind is MismatchKind.PROVIDER_UNREACHABLE)


def _map_status(raw: object) -> PaymentStatus | None:
    """Map a provider-side status onto a domain state, or ``None``.

    Returning ``None`` (rather than a best guess) is what makes
    :attr:`MismatchKind.UNMAPPABLE` an explicit, reviewable verdict.
    """
    value = getattr(raw, "value", raw)
    if isinstance(value, PaymentStatus):
        return value
    try:
        return PaymentStatus(str(value))
    except ValueError:
        return None


class ReconciliationEngine:
    """Scans, verifies, classifies and repairs stuck payments.

    :param uow_factory: zero-arg callable returning a fresh
        :class:`~payment_core.ports.repositories.UnitOfWork`.
    :param provider: the Task 06 adapter for the payments being reconciled.
    :param config: :class:`ReconciliationConfig` (thresholds, limits).
    :param now_fn: clock, injectable so age thresholds are testable.
    """

    def __init__(
        self,
        *,
        uow_factory: Callable[[], UnitOfWork],
        provider: PaymentProvider,
        config: ReconciliationConfig | None = None,
        now_fn: Callable[[], datetime] = utcnow,
    ) -> None:
        self._uow_factory = uow_factory
        self.provider = provider
        self.config = config or ReconciliationConfig()
        self._now = now_fn
        self._machine = PaymentStateMachine()
        self._audit = AuditService()
        self._metrics = _metrics

    # ==================================================================
    # Step 1 — scan for stuck payments
    # ==================================================================
    def scan(self, *, tenant_id: UUID | None = None) -> list[Payment]:
        """Candidates: non-terminal payments older than the stale threshold."""
        cutoff = self._now() - self.config.stale_after
        with self._uow_factory() as uow:
            return list(
                uow.payments.find_stale(
                    uow.txn,
                    self.config.scan_statuses,
                    cutoff,
                    tenant_id=tenant_id,
                    limit=self.config.batch_limit,
                )
            )

    # ==================================================================
    # Step 2 — ask the provider (capability discovery, never provider names)
    # ==================================================================
    def fetch_provider_view(self, payment: Payment) -> ProviderView:
        """Get the provider's authoritative view of ``payment``.

        Prefers :attr:`Capability.RECONCILIATION` (``reconcile_transaction``,
        which is what a provider offers *for* this purpose) and falls back to
        :attr:`Capability.GET_PAYMENT`. A provider offering neither cannot be
        reconciled, which is reported rather than guessed around.
        """
        if (
            self.provider.supports(Capability.RECONCILIATION)
            and payment.last_transaction_id is not None
        ):
            raw = self.provider.reconcile_transaction(str(payment.last_transaction_id))
            return ProviderView(
                status=_map_status(getattr(raw, "provider_status", None)),
                amount=getattr(raw, "provider_amount", None),
                provider_transaction_id=getattr(raw, "provider_transaction_id", None),
                raw=raw,
            )

        if self.provider.supports(Capability.GET_PAYMENT):
            if not payment.provider_payment_id:
                return ProviderView(status=None, raw=None)
            raw = self.provider.get_payment(payment.provider_payment_id)
            return ProviderView(
                status=_map_status(getattr(raw, "status", None)),
                amount=getattr(raw, "amount", None),
                provider_transaction_id=getattr(raw, "provider_transaction_id", None),
                raw=raw,
            )

        raise NotImplementedError(
            f"Provider {getattr(self.provider, 'NAME', '?')!r} declares neither "
            "RECONCILIATION nor GET_PAYMENT; it cannot be reconciled. Do not "
            "infer its state locally."
        )

    # ==================================================================
    # Step 3 — classify
    # ==================================================================
    def classify(self, payment: Payment, view: ProviderView) -> tuple[MismatchKind, str]:
        """Compare local against provider state. Money first, then status.

        The amount check comes first deliberately: if the two sides disagree
        about *how much*, the status comparison is meaningless and no repair may
        be attempted whatever the statuses say.
        """
        if view.status is None and view.raw is None:
            return (
                MismatchKind.PROVIDER_UNKNOWN,
                "provider has no record of this payment",
            )
        if view.status is None:
            return (
                MismatchKind.UNMAPPABLE,
                "provider returned a status that maps to no domain state",
            )

        if view.amount is not None and view.amount != payment.amount:
            return (
                MismatchKind.AMOUNT_MISMATCH,
                (
                    f"amount differs: local {payment.amount} vs provider "
                    f"{view.amount}. Never auto-resolved — a money disagreement "
                    "requires human review."
                ),
            )

        if view.status == payment.status:
            return (MismatchKind.MATCH, "local state already matches the provider")

        if self._machine.can_transition(payment.status, view.status):
            return (
                MismatchKind.LOCAL_BEHIND,
                (
                    f"provider reports {view.status.value} while local is "
                    f"{payment.status.value}; the move is legal and repairable"
                ),
            )

        return (
            MismatchKind.ILLEGAL_TRANSITION,
            (
                f"provider reports {view.status.value} which is not reachable "
                f"from local {payment.status.value}; requires human review"
            ),
        )

    # ==================================================================
    # Steps 4/5 — repair, or flag for manual review
    # ==================================================================
    def reconcile_payment(self, payment: Payment) -> ReconciliationOutcome:
        """Verify, classify, and then repair or flag one payment."""
        try:
            view = self.fetch_provider_view(payment)
        except NotImplementedError:
            raise
        except Exception as error:
            error_class = classify_error(error)
            if error_class in (
                ErrorClass.TRANSIENT,
                ErrorClass.RATE_LIMITED,
                ErrorClass.PROVIDER_UNAVAILABLE,
                ErrorClass.AUTHENTICATION,
                ErrorClass.UNKNOWN,
            ):
                # Do not touch financial state on an unverified candidate.
                return ReconciliationOutcome(
                    payment_id=payment.payment_id,
                    kind=MismatchKind.PROVIDER_UNREACHABLE,
                    local_status=payment.status,
                    reason=(
                        f"provider verification failed ({error_class.value}): "
                        f"{error!r}; left for the next batch"
                    ),
                )
            view = ProviderView(status=None, raw=None)

        kind, reason = self.classify(payment, view)

        if kind is MismatchKind.MATCH:
            return self._write_verdict(
                payment,
                view,
                kind,
                reason,
                status=ReconciliationStatus.MATCHED,
                resolved=True,
            )

        if kind.requires_manual_review:
            return self._write_verdict(
                payment,
                view,
                kind,
                reason,
                status=ReconciliationStatus.UNRESOLVABLE,
                resolved=False,
            )

        return self._repair(payment, view, reason)

    def _repair(self, payment: Payment, view: ProviderView, reason: str) -> ReconciliationOutcome:
        """Apply the provider's truth under a row lock, atomically with its record.

        Everything here — lock, re-validate, transition, reconciliation record,
        audit — commits once. The post-lock re-check is what makes a repair
        racing a live webhook safe: whichever takes the lock first transitions,
        and the other observes the new state and records a match instead of a
        second transition.
        """
        target = view.status
        if target is None:
            # classify() guarantees this, but a bare `assert` is stripped under -O and
            # a None target would reach the state machine as a repair. This path moves
            # a payment's status, so the invariant is checked, not assumed.
            raise ReconciliationError(
                "cannot repair a payment without a provider status; "
                "classify() should have returned PROVIDER_UNKNOWN"
            )

        with self._uow_factory() as uow:
            current = uow.payments.get_for_update(uow.txn, payment.payment_id)
            if current is None:
                uow.rollback()
                return ReconciliationOutcome(
                    payment_id=payment.payment_id,
                    kind=MismatchKind.PROVIDER_UNKNOWN,
                    local_status=payment.status,
                    provider_status=target,
                    reason="payment disappeared before the repair could be applied",
                )

            # Re-check under the lock: a webhook may have won the race.
            if current.status == target:
                record = self._record_for(
                    current, view, ReconciliationStatus.MATCHED, resolved=True
                )
                stored = uow.reconciliations.append(uow.txn, current.merchant_id, record)
                audit = self._audit_for(
                    current,
                    ReconciliationStatus.MATCHED,
                    details={
                        "verdict": MismatchKind.MATCH.value,
                        "note": (
                            "another writer (webhook) already applied this state; "
                            "no second transition"
                        ),
                        "state": target.value,
                    },
                )
                uow.audit_events.append(uow.txn, current.merchant_id, audit)
                uow.commit()
                return ReconciliationOutcome(
                    payment_id=current.payment_id,
                    kind=MismatchKind.MATCH,
                    local_status=current.status,
                    provider_status=target,
                    repaired=False,
                    record=stored,
                    audit=audit,
                    payment=current,
                    reason=(
                        "a concurrent webhook applied the same transition first; "
                        "reconciliation recorded a match"
                    ),
                )

            try:
                outcome = execute_state_transition(
                    uow=uow,
                    payment_id=current.payment_id,
                    target=target,
                    actor=self.config.actor,
                    reason=f"reconciliation repair: {reason}",
                    commit=False,
                )
            except InvalidStateTransitionError as exc:
                uow.rollback()
                # The state moved under us into something incompatible: a human
                # decides, we do not force it.
                return self._write_verdict(
                    current,
                    view,
                    MismatchKind.ILLEGAL_TRANSITION,
                    (
                        "state changed concurrently into a state from which the "
                        f"provider's answer is unreachable: {exc}"
                    ),
                    status=ReconciliationStatus.UNRESOLVABLE,
                    resolved=False,
                )

            record = self._record_for(
                outcome.payment, view, ReconciliationStatus.AUTO_RESOLVED, resolved=True
            )
            stored = uow.reconciliations.append(uow.txn, outcome.payment.merchant_id, record)
            audit = self._audit_for(
                outcome.payment,
                ReconciliationStatus.AUTO_RESOLVED,
                details={
                    "verdict": MismatchKind.LOCAL_BEHIND.value,
                    "from": current.status.value,
                    "to": target.value,
                    "reason": reason,
                },
            )
            uow.audit_events.append(uow.txn, outcome.payment.merchant_id, audit)
            uow.commit()

        return ReconciliationOutcome(
            payment_id=outcome.payment.payment_id,
            kind=MismatchKind.LOCAL_BEHIND,
            local_status=current.status,
            provider_status=target,
            repaired=True,
            record=stored,
            audit=audit,
            payment=outcome.payment,
            reason=reason,
        )

    def _write_verdict(
        self,
        payment: Payment,
        view: ProviderView,
        kind: MismatchKind,
        reason: str,
        *,
        status: ReconciliationStatus,
        resolved: bool,
    ) -> ReconciliationOutcome:
        """Persist a non-repair verdict (match, or flagged for human review)."""
        with self._uow_factory() as uow:
            record = self._record_for(payment, view, status, resolved=resolved)
            stored = uow.reconciliations.append(uow.txn, payment.merchant_id, record)
            audit = self._audit_for(
                payment,
                status,
                details={"verdict": kind.value, "reason": reason},
            )
            uow.audit_events.append(uow.txn, payment.merchant_id, audit)
            uow.commit()
        return ReconciliationOutcome(
            payment_id=payment.payment_id,
            kind=kind,
            local_status=payment.status,
            provider_status=view.status,
            repaired=False,
            record=stored,
            audit=audit,
            payment=payment,
            reason=reason,
        )

    # ------------------------------------------------------------------
    def _record_for(
        self,
        payment: Payment,
        view: ProviderView,
        status: ReconciliationStatus,
        *,
        resolved: bool,
    ) -> ReconciliationRecord:
        return ReconciliationRecord(
            record_id=uuid4(),
            # Reconciliation is always against a provider; fall back to the
            # payment's own id so the record is never unattributable.
            provider_id=payment.provider_id or payment.payment_id,
            provider_amount=view.amount or payment.amount,
            internal_amount=payment.amount,
            status=status,
            payment_id=payment.payment_id,
            provider_transaction_id=view.provider_transaction_id or payment.provider_payment_id,
            discrepancy=(
                None
                if status in (ReconciliationStatus.MATCHED, ReconciliationStatus.AUTO_RESOLVED)
                else f"local={payment.status.value} provider="
                f"{view.status.value if view.status else 'UNKNOWN'}"
            ),
            checked_at=self._now(),
            resolved_at=self._now() if resolved else None,
        )

    def _audit_for(
        self,
        payment: Payment,
        status: ReconciliationStatus,
        *,
        details: dict[str, str],
    ) -> AuditEvent:
        """Build the reconciliation audit record through the Task 19 service.

        Going through the service means the detail values are redacted and the
        correlation id is attached here as everywhere else, rather than this being
        the one writer that forgot.
        """
        from dataclasses import replace as _replace

        event = self._audit.reconciliation(
            payment_id=payment.payment_id,
            verdict=details.get("verdict", status.value),
            local_state=payment.status,
            provider_state=details.get("to") or details.get("provider_state"),
            repaired=status is ReconciliationStatus.AUTO_RESOLVED,
            reason=details.get("reason"),
        )
        merged = {
            "reconciliation_status": status.value,
            **{k: str(v) for k, v in details.items()},
            **dict(event.details),
        }
        return _replace(
            event,
            actor_id=self.config.actor,
            previous_state=payment.previous_status.value if payment.previous_status else None,
            details=merged,
        )

    # ==================================================================
    # Step 6 — the scheduling hook (a plain callable)
    # ==================================================================
    def run_batch(self, *, tenant_id: UUID | None = None) -> ReconciliationBatchReport:
        """Reconcile one bounded batch. This is what a worker schedules.

        One candidate's failure never aborts the batch: it is recorded as its own
        outcome and the loop continues, so a single bad payment cannot stall
        reconciliation for everyone else.
        """
        candidates = self.scan(tenant_id=tenant_id)
        self._metrics.add(MetricName.RECONCILIATION_SCANNED, value=len(candidates))
        outcomes: list[ReconciliationOutcome] = []
        for payment in candidates:
            try:
                outcomes.append(self.reconcile_payment(payment))
            except Exception as error:
                outcomes.append(
                    ReconciliationOutcome(
                        payment_id=payment.payment_id,
                        kind=MismatchKind.PROVIDER_UNREACHABLE,
                        local_status=payment.status,
                        reason=f"reconciliation raised and was skipped: {error!r}",
                    )
                )
        report = ReconciliationBatchReport(scanned=len(candidates), outcomes=tuple(outcomes))
        self._metrics.add(MetricName.RECONCILIATION_REPAIRED, value=len(report.repaired))
        self._metrics.add(MetricName.RECONCILIATION_NEEDS_REVIEW, value=len(report.needs_review))
        for outcome in report.outcomes:
            if outcome.kind is MismatchKind.AMOUNT_MISMATCH:
                self._metrics.add(MetricName.RECONCILIATION_MISMATCH)
        return report


def run_reconciliation_batch(
    *,
    uow_factory: Callable[[], UnitOfWork],
    provider: PaymentProvider,
    config: ReconciliationConfig | None = None,
    tenant_id: UUID | None = None,
    now_fn: Callable[[], datetime] = utcnow,
) -> ReconciliationBatchReport:
    """Module-level entry point for schedulers (Tasks 16/17).

    Deliberately a plain function with plain arguments: ARQ and Celery each wrap
    *this*, so neither worker system leaks into ``payment_core``.
    """
    engine = ReconciliationEngine(
        uow_factory=uow_factory, provider=provider, config=config, now_fn=now_fn
    )
    return engine.run_batch(tenant_id=tenant_id)
