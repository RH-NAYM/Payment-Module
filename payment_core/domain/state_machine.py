"""Payment state machine — the ONLY legitimate way a payment's status changes.

This module is the single source of truth for *if* a payment may move from one
status to another. It exists so an API consumer (FastAPI/Django/webhook
handler) can **never** directly set ``Payment.status``. A status change is only
allowed by calling :meth:`PaymentStateMachine.transition`, which validates the
move against the *explicit* transition table and otherwise raises
:exc:`InvalidStateTransitionError`.

Constraints that are enforced here (see also ``docs/02_STATE_MACHINE.md`` and
master spec Section 8 / Section 9):

- **Explicit table only.** Every transition is looked up in ``TRANSITIONS``.
  There are no wildcard / catch-all edges and no implicit "clamp to nearest
  valid state". If it is not in the table it is illegal, full stop.
- **No unvalidated external status input.** This module never accepts a status
  coming straight from a client request payload. ``transition(...)`` takes an
  enum member that callers must *derive* from verified provider/webhook data
  (signature + timestamp + replay verified, per Task 12) — never from a
  client-supplied ``status`` field. That discipline is the responsibility of
  the application layer, but it is documented here so the boundary is explicit.
- **Framework/database free.** This module imports no HTTP library, no
  provider SDK, and no ORM. It operates purely on in-memory domain objects and
  is therefore trivially unit-testable and safe to run inside a DB transaction
  owned by a higher layer (see ``GLOBAL_RULES.md``).
- **Audited.** Every successful ``transition`` returns a *new* immutable
  ``Payment`` (the old object is never mutated) and appends an ``AuditEvent``,
  so every money-moving state change is traceable (who / when / from / to).
"""

from __future__ import annotations

from dataclasses import replace
from uuid import uuid4

from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.clock import utcnow
from payment_core.domain.enums import AuditAction, PaymentStatus
from payment_core.domain.payment import Payment
from payment_core.exceptions import InvalidStateTransitionError

__all__ = [
    "PaymentStateMachine",
    "TRANSITIONS",
    "TERMINAL_STATES",
    "ALL_STATES",
]
# ---------------------------------------------------------------------------
# Explicit transition table
# ---------------------------------------------------------------------------
# The complete, exhaustive graph. Every edge listed here is intentional and
# documented in docs/02_STATE_MACHINE.md; there is intentionally NO catch-all.
# Values are frozensets so the table is immutable and hashable (safe to share
# across threads and to expose in can_transition/allowed_transitions).
TRANSITIONS: dict[PaymentStatus, frozenset[PaymentStatus]] = {
    # CREATED is the origin: initiation, or an early hard stop.
    PaymentStatus.CREATED: frozenset(
        {
            PaymentStatus.INITIATED,  # initiation accepted by the provider
            PaymentStatus.FAILED,  # validation / initiation rejected
            PaymentStatus.CANCELLED,  # cancelled before any initiation
            PaymentStatus.EXPIRED,  # abandoned at the payment page
        }
    ),
    # INITIATED: the payment has been handed to a provider; it may be awaited.
    PaymentStatus.INITIATED: frozenset(
        {
            PaymentStatus.PENDING,  # async authorization in flight
            PaymentStatus.AUTHORIZED,  # provider authorized synchronously
            PaymentStatus.COMPLETED,  # settled in one shot (authorize+capture)
            PaymentStatus.FAILED,
            PaymentStatus.CANCELLED,
            PaymentStatus.EXPIRED,
        }
    ),
    # PENDING: awaiting a provider/webhook decision.
    PaymentStatus.PENDING: frozenset(
        {
            PaymentStatus.AUTHORIZED,
            PaymentStatus.COMPLETED,  # one-shot completion from pending
            PaymentStatus.FAILED,
            PaymentStatus.CANCELLED,
            PaymentStatus.EXPIRED,
        }
    ),
    # AUTHORIZED: funds are on hold, not yet moved.
    PaymentStatus.AUTHORIZED: frozenset(
        {
            PaymentStatus.CAPTURED,  # funds pulled
            PaymentStatus.COMPLETED,  # authorize+settle fast path
            PaymentStatus.FAILED,  # authorization declined/revoked
            PaymentStatus.CANCELLED,  # authorization voided before capture
            PaymentStatus.EXPIRED,  # authorization hold lapsed
        }
    ),
    # CAPTURED: funds moved into merchant's pending/available balance.
    PaymentStatus.CAPTURED: frozenset(
        {
            PaymentStatus.COMPLETED,  # capture confirms settlement
            PaymentStatus.REFUND_PENDING,  # post-capture refund requested
            PaymentStatus.DISPUTED,  # chargeback on captured funds
            PaymentStatus.FAILED,  # capture reversed / settlement failed
        }
    ),
    # COMPLETED: funds settled/credited. Not terminal — a completed payment
    # can still be refunded or disputed.
    PaymentStatus.COMPLETED: frozenset(
        {
            PaymentStatus.REFUND_PENDING,
            PaymentStatus.PARTIALLY_REFUNDED,  # a refund completes partially
            PaymentStatus.REFUNDED,  # fully refunded (provider-verified)
            PaymentStatus.DISPUTED,  # chargeback / dispute filed
        }
    ),
    # REFUND_PENDING: a refund is in progress; outcomes below.
    PaymentStatus.REFUND_PENDING: frozenset(
        {
            PaymentStatus.PARTIALLY_REFUNDED,  # only part returned
            PaymentStatus.REFUNDED,  # fully returned
            PaymentStatus.FAILED,  # refund could not be fulfilled
        }
    ),
    # PARTIALLY_REFUNDED: some money returned; further refunds possible until
    # the full amount has been returned (REFUNDED).
    PaymentStatus.PARTIALLY_REFUNDED: frozenset(
        {
            PaymentStatus.REFUND_PENDING,  # another refund requested
            PaymentStatus.REFUNDED,  # remaining balance fully returned
        }
    ),
    # DISPUTED: only dispute-resolution exits are legal.
    PaymentStatus.DISPUTED: frozenset(
        {
            PaymentStatus.REFUNDED,  # dispute lost / chargeback honoured
            PaymentStatus.COMPLETED,  # dispute resolved in merchant's favour
        }
    ),
    # Terminal (absorbing) states — no legal outgoing transitions.
    PaymentStatus.REFUNDED: frozenset(),
    PaymentStatus.CANCELLED: frozenset(),
    PaymentStatus.EXPIRED: frozenset(),
    PaymentStatus.FAILED: frozenset(),
}

# States from which NO further transition is legal. Used for explicit guards
# and to make the terminal-state rule readable/testable.
TERMINAL_STATES: frozenset[PaymentStatus] = frozenset(
    {
        PaymentStatus.REFUNDED,
        PaymentStatus.CANCELLED,
        PaymentStatus.EXPIRED,
        PaymentStatus.FAILED,
    }
)

# Complete set of states this machine knows about (the 13 Section 8 states).
ALL_STATES: frozenset[PaymentStatus] = frozenset(PaymentStatus)
assert ALL_STATES == frozenset(TRANSITIONS.keys()), (
    "TRANSITIONS must cover exactly the PaymentStatus states — every state "
    "represented, none undocumented."
)
class PaymentStateMachine:
    """Validates and performs explicit payment state transitions."""

    # -- query APIs ----------------------------------------------------------
    def can_transition(self, current: PaymentStatus, target: PaymentStatus) -> bool:
        """Return True iff ``current -> target`` is explicitly allowed.

        Returns False (never raises) for unknown/non-enum input, so callers can
        use it freely in guards. Only enum members can possibly be legal.
        """
        if not isinstance(current, PaymentStatus):
            return False
        if not isinstance(target, PaymentStatus):
            return False
        return target in TRANSITIONS[current]

    def allowed_transitions(self, current: PaymentStatus) -> frozenset[PaymentStatus]:
        """Return the explicit set of states reachable from ``current``."""
        if not isinstance(current, PaymentStatus):
            raise TypeError(
                f"current must be a PaymentStatus, got {type(current).__name__}"
            )
        return TRANSITIONS[current]

    def is_terminal(self, state: PaymentStatus) -> bool:
        """Return True iff ``state`` is a terminal (absorbing) state."""
        return state in TERMINAL_STATES

    # -- the single mutating API (the ONLY way status changes) ---------------
    def transition(
        self,
        payment: Payment,
        target: PaymentStatus,
        *,
        reason: str | None = None,
        actor: str | None = None,
    ) -> Payment:
        """Transition ``payment`` to ``target`` and return a new signed Payment.

        :param payment: the current immutable :class:`Payment`.
        :param target: the *derived* target state. MUST be derived by the caller
            from verified provider/webhook data, never taken verbatim from a
            client-supplied field.
        :param reason: optional human/audit reason for the transition.
        :param actor: optional actor id (user / service / system) to record.

        :returns: a NEW :class:`Payment` in ``target`` state with
            ``previous_status`` set to the old status, ``updated_at`` stamped,
            and an :class:`AuditEvent` appended to ``audit_events``. The input
            object is never mutated.

        :raises TypeError: if ``target`` (or the payment's current status) is not
            a ``PaymentStatus``.
        :raises InvalidStateTransitionError: if ``current -> target`` is not in
            the explicit transition table.
        """
        current = payment.status

        if not isinstance(current, PaymentStatus):
            raise TypeError(
                f"payment.status must be a PaymentStatus, got {type(current).__name__}"
            )
        if not isinstance(target, PaymentStatus):
            raise TypeError(
                f"target must be a PaymentStatus, got {type(target).__name__}. "
                "Target must be derived from verified provider/webhook data, "
                "never taken from unvalidated client input."
            )
        if not self.can_transition(current, target):
            raise InvalidStateTransitionError(current, target, reason=reason)

        # Task 19: the audit event is built by the one audit service, so it picks up
        # the ambient actor, tenant, correlation id and IP, and every detail value is
        # redacted — without the state machine knowing anything about requests. An
        # explicit ``actor`` argument still wins over the ambient one, because a
        # background repair names itself.
        from payment_core.services.audit import AuditService, current_audit_context

        context = current_audit_context()
        audit = AuditService().state_transition(
            payment_id=payment.payment_id,
            previous=current,
            current=target,
            reason=reason,
            context=context.merged(actor_id=actor) if actor else context,
        )

        return replace(
            payment,
            status=target,
            previous_status=current,
            updated_at=utcnow(),
            audit_events=(*payment.audit_events, audit),
        )