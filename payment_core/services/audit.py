"""The audit service (master spec §27, §67, Task 19).

One place where audit events are created, so every money-moving operation in the
platform produces a record with the same fields, the same redaction, and the same
correlation id — rather than each service assembling its own and one of them
quietly omitting the actor.

What an audit record must answer
--------------------------------
"Who did what to which thing, when, from where, why, and what was the result" —
plus enough identifiers to reconstruct the whole payment lifecycle from one
correlation id (§67).

Properties enforced here
------------------------
* **Immutable and append-only.** :class:`~payment_core.domain.audit_event.AuditEvent`
  is a frozen dataclass and the repositories only append. An audit trail that can be
  edited is not an audit trail.
* **Redacted by construction.** Every detail value passes through
  :mod:`payment_core.security.redaction` inside :meth:`AuditService.record`, so a
  caller *cannot* write a secret into the trail even by passing one. This is the
  reason to funnel every writer through one service.
* **Correlation propagates.** The correlation id is read from the ambient context
  when the caller does not supply one, so an API request, its worker job, its
  provider call and the resulting reconciliation record all carry the same id.
* **Never the reason a transaction fails.** :meth:`record` builds an event; writing
  it is the caller's transaction. But :meth:`safe_record` exists for the paths where
  losing an audit row is preferable to failing the operation that produced it — and
  it logs loudly when that happens, because a missing audit row is a real problem
  even when it is the lesser one.

Framework-free: stdlib + ``payment_core`` only.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.clock import utcnow
from payment_core.domain.enums import AuditAction, PaymentStatus
from payment_core.ports.repositories import AuditEventRepository, Txn
from payment_core.security.redaction import redact_mapping, redact_text

__all__ = [
    "AuditContext",
    "AuditService",
    "audit_context",
    "current_audit_context",
    "set_audit_context",
]

logger = logging.getLogger(__name__)

# A ContextVar, not a thread-local: the FastAPI side is async, so one thread serves
# many concurrent requests and a thread-local would attribute one tenant's action to
# another.
_context: ContextVar[AuditContext | None] = ContextVar("audit_context", default=None)


@dataclass(frozen=True)
class AuditContext:
    """Who is acting and under what request. Established at the edge.

    :param actor_id: the authenticated principal (user id or API key id).
    :param tenant_id: the acting tenant.
    :param application_id: the application within the tenant, when known.
    :param correlation_id: ties every record of one lifecycle together (§67).
    :param request_id: the single HTTP request, narrower than the correlation id.
    :param ip_address: the caller's address, recorded where it is meaningful —
        on an authenticated API call, not on an internal worker job.
    :param user_agent: recorded for security review of API traffic.
    """

    actor_id: str | None = None
    tenant_id: UUID | None = None
    application_id: UUID | None = None
    correlation_id: str | None = None
    request_id: str | None = None
    ip_address: str | None = None
    user_agent: str | None = None

    def merged(self, **overrides: Any) -> AuditContext:
        from dataclasses import replace

        return replace(self, **{k: v for k, v in overrides.items() if v is not None})


def current_audit_context() -> AuditContext:
    """The context for the operation in flight.

    Returns an empty context rather than raising: an audit record with no actor is
    still worth having (a scheduled job legitimately has none), whereas refusing to
    record would lose the event entirely.
    """
    return _context.get() or AuditContext()


def set_audit_context(context: AuditContext) -> Token[AuditContext | None]:
    """Set the ambient context; returns a token for ``reset``."""
    return _context.set(context)


class audit_context:
    """Context manager establishing an :class:`AuditContext` for a block.

    Restores the previous context on exit, including on an exception, so a failed
    request cannot leave its actor attributed to the next one served.
    """

    def __init__(self, context: AuditContext) -> None:
        self._context = context
        self._token: Token[AuditContext | None] | None = None

    def __enter__(self) -> AuditContext:
        self._token = _context.set(self._context)
        return self._context

    def __exit__(self, *exc_info: object) -> None:
        if self._token is not None:
            _context.reset(self._token)


class AuditService:
    """Builds (and optionally writes) audit events. The single audit writer.

    :param repository: an ``AuditEventRepository``; optional, so the service can be
        used purely to *build* events that a caller commits inside its own
        transaction — which is what the state-transition path does, so the audit row
        and the state change are atomic.
    """

    def __init__(self, repository: AuditEventRepository | None = None) -> None:
        self._repository = repository

    # ------------------------------------------------------------------
    def record(
        self,
        *,
        action: AuditAction,
        entity_type: str,
        entity_id: UUID | None,
        previous_state: str | None = None,
        current_state: str | None = None,
        reason: str | None = None,
        result: str | None = None,
        details: Mapping[str, Any] | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """Build one immutable, fully-redacted audit event.

        Every value in ``details`` is redacted here — the caller cannot opt out, and
        cannot write a secret into the trail even by passing one. ``reason`` is
        scrubbed as free text, since it is often assembled from an exception message.
        """
        ctx = context or current_audit_context()
        safe_details: dict[str, str] = {}
        if details:
            for key, value in redact_mapping(dict(details)).items():
                safe_details[key] = _stringify(value)
        if reason:
            safe_details["reason"] = redact_text(str(reason))
        if result:
            safe_details["result"] = str(result)
        # §67: the identifiers that let one correlation id reconstruct a lifecycle.
        for name, value in (
            ("correlation_id", ctx.correlation_id),
            ("request_id", ctx.request_id),
            ("tenant_id", ctx.tenant_id),
            ("application_id", ctx.application_id),
            ("ip_address", ctx.ip_address),
            ("user_agent", ctx.user_agent),
        ):
            if value:
                safe_details.setdefault(name, str(value))

        return AuditEvent(
            audit_id=uuid4(),
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            occurred_at=utcnow(),
            actor_id=ctx.actor_id,
            previous_state=previous_state,
            current_state=current_state,
            details=safe_details,
            correlation_id=ctx.correlation_id,
        )

    def write(self, txn: Txn, tenant_id: UUID, event: AuditEvent) -> AuditEvent:
        """Append ``event`` through the repository.

        Raises if no repository was supplied: silently discarding an audit write
        would be worse than failing.
        """
        if self._repository is None:
            raise RuntimeError(
                "This AuditService has no repository. Either construct it with one, "
                "or use record() and append the event inside your own transaction."
            )
        return self._repository.append(txn, tenant_id, event)

    def record_and_write(self, txn: Txn, tenant_id: UUID, **kwargs: Any) -> AuditEvent:
        """Build and append in one step, inside the caller's transaction."""
        event = self.record(**kwargs)
        return self.write(txn, tenant_id, event)

    def safe_record_and_write(
        self, txn: object, tenant_id: UUID, **kwargs: Any
    ) -> AuditEvent | None:
        """Like :meth:`record_and_write`, but never propagates a write failure.

        For the narrow set of paths where losing an audit row is preferable to
        failing the operation that produced it — an authorization *denial*, say,
        where raising would turn a clean 403 into a 500.

        It logs at error level when it swallows, because a missing audit row is still
        a real problem. This method is deliberately *not* used for money-moving
        operations: there, the audit row and the state change must commit together.
        """
        try:
            return self.record_and_write(txn, tenant_id, **kwargs)
        except Exception as error:
            logger.error(
                "audit_write_failed",
                extra={
                    "event": "audit_write_failed",
                    "entity_type": kwargs.get("entity_type"),
                    "action": getattr(kwargs.get("action"), "value", None),
                    "error": type(error).__name__,
                },
            )
            return None

    # ------------------------------------------------------------------
    # Typed helpers for the operations that must always be audited
    # ------------------------------------------------------------------
    def state_transition(
        self,
        *,
        payment_id: UUID,
        previous: PaymentStatus,
        current: PaymentStatus,
        reason: str | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """Task 04: every money-moving state transition."""
        return self.record(
            action=AuditAction.STATE_TRANSITION,
            entity_type="Payment",
            entity_id=payment_id,
            previous_state=getattr(previous, "value", previous),
            current_state=getattr(current, "value", current),
            reason=reason,
            result="applied",
            context=context,
        )

    def refund(
        self,
        *,
        refund_id: UUID,
        payment_id: UUID,
        amount: object,
        refunded_total: object,
        captured: object,
        payment_state: object,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """Task 14: every refund, with the numbers that justify it."""
        return self.record(
            action=AuditAction.REFUNDED,
            entity_type="Refund",
            entity_id=refund_id,
            current_state=getattr(payment_state, "value", str(payment_state)),
            result="applied",
            details={
                "payment_id": str(payment_id),
                "amount": str(amount),
                "refunded_total": str(refunded_total),
                "captured": str(captured),
            },
            context=context,
        )

    def reconciliation(
        self,
        *,
        payment_id: UUID,
        verdict: str,
        local_state: object,
        provider_state: object | None,
        repaired: bool,
        reason: str | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """Task 13: every reconciliation verdict, repaired or flagged."""
        return self.record(
            action=AuditAction.RECONCILED,
            entity_type="Payment",
            entity_id=payment_id,
            current_state=getattr(local_state, "value", str(local_state)),
            reason=reason,
            result="repaired" if repaired else "flagged",
            details={
                "verdict": verdict,
                "provider_state": getattr(provider_state, "value", str(provider_state))
                if provider_state is not None
                else "unknown",
            },
            context=context,
        )

    def webhook(
        self,
        *,
        event_id: UUID,
        outcome: str,
        provider_event_id: str | None = None,
        reason: str | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """Task 12: every webhook decision, including rejections."""
        return self.record(
            action=AuditAction.VERIFIED,
            entity_type="WebhookEvent",
            entity_id=event_id,
            current_state=outcome,
            reason=reason,
            result=outcome,
            details={"provider_event_id": str(provider_event_id or "")},
            context=context,
        )

    def authorization_decision(
        self,
        *,
        actor_id: str,
        permission: str,
        granted: bool,
        resource_type: str | None = None,
        resource_id: UUID | None = None,
        context: AuditContext | None = None,
    ) -> AuditEvent:
        """Task 15: an authentication or authorization decision.

        Denials matter most — a run of them is what an attack looks like — but grants
        are recorded too, because "who was allowed to refund this" is a question an
        auditor will ask.
        """
        return self.record(
            action=AuditAction.VERIFIED,
            entity_type=resource_type or "Authorization",
            entity_id=resource_id,
            current_state="granted" if granted else "denied",
            result="granted" if granted else "denied",
            details={"permission": permission, "subject": actor_id},
            context=context,
        )


def _stringify(value: Any) -> str:
    """Audit details are a string→string mapping, so values are normalized here."""
    if isinstance(value, str):
        return value
    if isinstance(value, (dict, list, tuple)):
        import json

        return json.dumps(value, default=str, sort_keys=True, separators=(",", ":"))
    return str(value)
