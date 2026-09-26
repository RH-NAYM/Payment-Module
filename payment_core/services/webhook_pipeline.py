"""Webhook processing pipeline (master spec §13, Task 12).

The §13 pipeline, implemented as discrete, independently testable steps:

.. code-block:: text

    RECEIVE -> validate request -> validate signature -> validate timestamp ->
    check replay protection -> persist raw event -> idempotency check ->
    queue processing -> verify provider transaction -> apply state transition ->
    audit -> ACK

Each arrow above is a method on :class:`WebhookPipeline`, so a test can drive one
stage in isolation; :meth:`WebhookPipeline.process` runs them in order and is
what an HTTP endpoint (Tasks 16/17) calls.

Non-negotiables enforced here (GLOBAL_RULES, §13/§14):

* **A webhook never causes a state transition on its own authority.** The body
  is used only to learn *which* payment to ask about. The target state is
  derived from :meth:`PaymentProvider.verify_payment` — the provider's own
  answer — and applied through the Task 04 state machine via the Task 10
  ``execute_state_transition`` workflow (lock → validate → transition → audit →
  commit). A webhook body claiming ``COMPLETED`` proves nothing.
* **Duplicates short-circuit before business logic.** An event id already
  persisted is recorded ``DUPLICATE_IGNORED`` and no transition is attempted;
  the ``webhook_events`` unique constraint (Task 09) is the hard backstop, and
  the Task 07 idempotency service is a second gate keyed on the event id.
* **Signature and freshness are verified before anything is trusted or
  persisted as validated**, via Task 12's :class:`ReplayProtection`.
* **No secrets are persisted.** The raw body is hashed, and the retained copy is
  redacted key-by-key against a configurable deny-list before it ever reaches
  the repository.
* **No provider-name conditionals.** Everything provider-specific goes through
  the Task 06 port (``verify_webhook``/``parse_webhook``/``verify_payment``) and
  capability checks; the event-type → intent mapping is injected, not branched.
* **Nothing is swallowed.** Every rejection path records a status and a reason on
  the persisted event and returns an explicit :class:`WebhookOutcome`; genuine
  faults are classified by the Task 12 retry engine into retry / dead-letter.
* **Framework-free.** stdlib + ``payment_core`` only: no HTTP framework, no ORM,
  no queue client. "Queue processing" is an injected callable.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Mapping
from uuid import UUID, uuid4

from payment_core.domain.audit_event import AuditEvent
from payment_core.domain.clock import utcnow
from payment_core.domain.enums import AuditAction, PaymentStatus, WebhookEventStatus
from payment_core.domain.payment import Payment
from payment_core.domain.webhook_event import WebhookEvent
from payment_core.exceptions import InvalidStateTransitionError
from payment_core.ports.payment_provider import Capability, require_supported
from payment_core.ports.repositories import UnitOfWork
from payment_core.services.idempotency import IdempotencyService
from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.audit import AuditService
from payment_core.services.observability import MetricName, metrics as _metrics
from payment_core.services.replay_protection import (
    ReplayProtection,
    ReplayProtectionError,
    StaleWebhookError,
    WebhookSignatureError,
)
from payment_core.services.repository_workflows import execute_state_transition
from payment_core.services.retry_engine import (
    DEFAULT_POLICY,
    ErrorClass,
    RetryDecision,
    RetryEngine,
)

__all__ = [
    "WebhookRequest",
    "WebhookOutcome",
    "WebhookRejection",
    "WebhookPipeline",
    "WebhookIntent",
    "SENSITIVE_PAYLOAD_KEYS",
    "payload_hash",
    "redact_payload",
]


class WebhookIntent(str, Enum):
    """What kind of local change a provider notification is *asking* about.

    The pipeline never trusts the intent to decide an outcome — it decides which
    verification call to make. ``PAYMENT`` asks the provider about a payment;
    ``REFUND`` asks about a refund (Task 14 handles the refund side); ``UNKNOWN``
    is acknowledged and stored but applies nothing.
    """

    PAYMENT = "PAYMENT"
    REFUND = "REFUND"
    UNKNOWN = "UNKNOWN"


#: Keys whose values are never persisted, even inside an otherwise-retained
#: payload. Configurable per pipeline; these are the defaults (GLOBAL_RULES:
#: never store CVV/PAN/track data, never persist credentials).
SENSITIVE_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "cvv",
        "cvc",
        "cvv2",
        "card_number",
        "pan",
        "primary_account_number",
        "track_data",
        "track1",
        "track2",
        "magnetic_stripe",
        "pin",
        "password",
        "secret",
        "client_secret",
        "api_key",
        "app_key",
        "access_token",
        "refresh_token",
        "authorization",
        "signature",
        "private_key",
    }
)

_REDACTED = "[REDACTED]"


def _canonical(payload: object) -> str:
    """Stable textual form of a payload, for hashing."""
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload).decode("utf-8", errors="replace")
    if isinstance(payload, str):
        return payload
    if isinstance(payload, Mapping):
        return json.dumps(
            {str(k): payload[k] for k in sorted(payload, key=str)},
            sort_keys=True,
            default=str,
            separators=(",", ":"),
        )
    return json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))


def payload_hash(payload: object) -> str:
    """SHA-256 of the canonical payload — what we persist instead of the body."""
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def redact_payload(
    payload: object,
    *,
    sensitive_keys: frozenset[str] = SENSITIVE_PAYLOAD_KEYS,
) -> Mapping[str, object] | None:
    """Return a copy of ``payload`` with sensitive values replaced.

    Recurses into nested mappings and sequences. A non-mapping payload (raw
    string/bytes) is not retained at all — only its hash — because we cannot
    prove which parts of it are safe.
    """
    if not isinstance(payload, Mapping):
        return None

    def scrub(value: object) -> object:
        if isinstance(value, Mapping):
            return {
                str(k): (_REDACTED if str(k).lower() in sensitive_keys else scrub(v))
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [scrub(v) for v in value]
        return value

    return {
        str(k): (_REDACTED if str(k).lower() in sensitive_keys else scrub(v))
        for k, v in payload.items()
    }


@dataclass(frozen=True)
class WebhookRequest:
    """One inbound provider notification, as the transport handed it over.

    :param provider_name: registry name of the provider that sent it.
    :param tenant_id: the tenant (merchant) the notification is scoped to.
    :param payload: the raw body, exactly as received — the pipeline decides what
        may be persisted.
    :param signature: the provider's signature header value.
    :param timestamp: the provider's timestamp header value (ISO-8601).
    :param provider_id: local provider row id, for provenance on the event.
    :param headers: remaining transport headers, for diagnostics only.
    """

    provider_name: str
    tenant_id: UUID
    payload: object
    signature: str | None = None
    timestamp: str | None = None
    provider_id: UUID | None = None
    headers: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class WebhookOutcome:
    """Terminal result of running the pipeline for one notification.

    ``status`` is the persisted :class:`WebhookEventStatus`, i.e. one of
    received / validated / processing / applied / rejected / duplicate-ignored /
    failed / retrying / dead-lettered, so a caller can map it straight onto an
    HTTP response (§13's ACK step) without re-deriving it.
    """

    status: WebhookEventStatus
    event: WebhookEvent | None = None
    payment: Payment | None = None
    applied_transition: tuple[PaymentStatus, PaymentStatus] | None = None
    intent: WebhookIntent = WebhookIntent.UNKNOWN
    reason: str = ""
    error_class: ErrorClass | None = None
    retry: RetryDecision | None = None

    @property
    def acknowledged(self) -> bool:
        """Whether the provider should be ACKed (stop redelivering).

        A duplicate or an applied event is settled; a rejected event is settled
        too — redelivering an unverifiable event cannot help. Only ``FAILED`` /
        ``RETRYING`` ask the provider to try again.
        """
        return self.status in (
            WebhookEventStatus.APPLIED,
            WebhookEventStatus.DUPLICATE_IGNORED,
            WebhookEventStatus.REJECTED,
            WebhookEventStatus.VALIDATED,
            WebhookEventStatus.DEAD_LETTERED,
        )


class WebhookRejection(Exception):
    """A notification was refused at a validation stage (never swallowed)."""

    def __init__(self, reason: str, *, status: WebhookEventStatus) -> None:
        self.reason = reason
        self.status = status
        super().__init__(reason)


def _default_intent_resolver(event_type: str | None) -> WebhookIntent:
    """Map a provider event type onto an intent without provider conditionals.

    Purely lexical: an event type mentioning a refund is a refund notification,
    one mentioning a payment/charge is a payment notification. A provider whose
    vocabulary does not fit injects its own resolver (Task 18) rather than
    teaching this module its names.
    """
    text = (event_type or "").lower()
    if "refund" in text:
        return WebhookIntent.REFUND
    if any(word in text for word in ("payment", "charge", "transaction", "capture")):
        return WebhookIntent.PAYMENT
    return WebhookIntent.UNKNOWN


def _default_status_resolver(verified: object) -> PaymentStatus | None:
    """Derive the domain status from what ``verify_payment`` returned.

    Accepts a provider DTO exposing ``status`` (an enum or string whose value
    names a :class:`PaymentStatus`). Returns ``None`` when the provider's answer
    cannot be mapped — the pipeline then applies nothing rather than guessing.
    """
    raw = getattr(verified, "status", verified)
    value = getattr(raw, "value", raw)
    if isinstance(value, PaymentStatus):
        return value
    try:
        return PaymentStatus(str(value))
    except ValueError:
        return None


class WebhookPipeline:
    """The §13 pipeline. One instance per provider-agnostic processing context.

    :param uow_factory: zero-arg callable returning a fresh
        :class:`~payment_core.ports.repositories.UnitOfWork` (one DB transaction).
    :param provider: the Task 06 provider adapter the notification came from.
    :param idempotency: Task 07 service, keyed on the provider event id.
    :param replay: Task 12 :class:`ReplayProtection` (freshness + signature +
        event-id uniqueness).
    :param retry_engine: classifies genuine faults into retry / dead-letter.
    :param queue: optional ``(WebhookEvent) -> None`` hand-off to a background
        worker. When given, :meth:`process` stops after queueing and the worker
        later calls :meth:`process_queued`; when ``None``, processing continues
        inline (the default, which is what the tests drive).
    :param intent_resolver: event-type → :class:`WebhookIntent`.
    :param status_resolver: provider verification result → :class:`PaymentStatus`.
    :param refund_handler: optional ``(uow, event, parsed) -> WebhookOutcome``
        for ``REFUND`` intents; Task 14 supplies the refund service's handler.
    :param sensitive_keys: payload keys never persisted.
    :param actor: audit actor recorded for pipeline-driven transitions.
    """

    def __init__(
        self,
        *,
        uow_factory: Callable[[], UnitOfWork],
        provider,
        idempotency: IdempotencyService | None = None,
        replay: ReplayProtection | None = None,
        retry_engine: RetryEngine | None = None,
        queue: Callable[[WebhookEvent], None] | None = None,
        intent_resolver: Callable[[str | None], WebhookIntent] = _default_intent_resolver,
        status_resolver: Callable[[object], PaymentStatus | None] = _default_status_resolver,
        refund_handler: Callable[..., "WebhookOutcome"] | None = None,
        sensitive_keys: frozenset[str] = SENSITIVE_PAYLOAD_KEYS,
        actor: str = "webhook-pipeline",
    ) -> None:
        self._uow_factory = uow_factory
        self.provider = provider
        self.idempotency = idempotency
        self.replay = replay or ReplayProtection()
        self.retry_engine = retry_engine or RetryEngine(policy=DEFAULT_POLICY)
        self.queue = queue
        self.intent_resolver = intent_resolver
        self.status_resolver = status_resolver
        self.refund_handler = refund_handler
        self.sensitive_keys = sensitive_keys
        self.actor = actor
        self._audit = AuditService()
        self._metrics = _metrics

    # ==================================================================
    # Stage 1 — RECEIVE / validate request
    # ==================================================================
    def validate_request(self, request: WebhookRequest) -> object:
        """Structural validation, then parse via the provider's own parser.

        :returns: the provider's parsed webhook DTO (event id, event type,
            provider payment id, …).
        :raises WebhookRejection: if the transport did not supply the headers the
            §14 controls require, or the provider cannot parse the body.
        """
        if not isinstance(request, WebhookRequest):
            raise WebhookRejection(
                "malformed pipeline input: expected a WebhookRequest",
                status=WebhookEventStatus.REJECTED,
            )
        if request.payload is None:
            raise WebhookRejection(
                "empty webhook body", status=WebhookEventStatus.REJECTED
            )
        if not request.signature:
            raise WebhookRejection(
                "missing webhook signature header: an unsigned notification is "
                "never trusted",
                status=WebhookEventStatus.REJECTED,
            )
        if not request.timestamp:
            raise WebhookRejection(
                "missing webhook timestamp header: replay protection requires it",
                status=WebhookEventStatus.REJECTED,
            )

        require_supported(self.provider, Capability.WEBHOOK_PARSING)
        try:
            return self.provider.parse_webhook(request.payload)
        except Exception as exc:  # noqa: BLE001 - converted, never swallowed
            raise WebhookRejection(
                f"provider could not parse the webhook body: {type(exc).__name__}",
                status=WebhookEventStatus.REJECTED,
            ) from exc

    # ==================================================================
    # Stage 2 — validate signature
    # ==================================================================
    def validate_signature(self, request: WebhookRequest) -> None:
        """Verify the provider signature (§14). Raises on failure."""
        require_supported(self.provider, Capability.WEBHOOK_VERIFICATION)
        try:
            self.replay.verify_signature(
                self.provider,
                payload=request.payload,
                signature=request.signature or "",
                timestamp=request.timestamp or "",
            )
        except WebhookSignatureError as exc:
            raise WebhookRejection(
                "webhook signature verification failed",
                status=WebhookEventStatus.REJECTED,
            ) from exc

    # ==================================================================
    # Stage 3 — validate timestamp (freshness window)
    # ==================================================================
    def validate_timestamp(self, request: WebhookRequest) -> None:
        """Reject a stale or future-skewed notification (§14)."""
        try:
            self.replay.validate_timestamp(request.timestamp or "")
        except StaleWebhookError as exc:
            raise WebhookRejection(
                f"webhook outside freshness window: {exc}",
                status=WebhookEventStatus.REJECTED,
            ) from exc
        except (ValueError, ReplayProtectionError) as exc:
            raise WebhookRejection(
                f"unparseable webhook timestamp: {request.timestamp!r}",
                status=WebhookEventStatus.REJECTED,
            ) from exc

    # ==================================================================
    # Stage 4 — check replay protection (event-id uniqueness)
    # ==================================================================
    def check_replay(
        self, uow: UnitOfWork, provider_event_id: str | None
    ) -> WebhookEvent | None:
        """Return the already-stored event for this id, or ``None`` if it is new.

        Returning the *existing row* rather than a bare boolean matters: a
        duplicate delivery must not insert a second ``webhook_events`` row (the
        Task 09 unique constraint on ``provider_event_id`` forbids it), so the
        duplicate branch records its outcome against the row that is already
        there.
        """
        if not provider_event_id:
            raise WebhookRejection(
                "webhook carries no provider event id: replay protection "
                "cannot be enforced",
                status=WebhookEventStatus.REJECTED,
            )
        return uow.webhook_events.get_by_provider_event_id(uow.txn, provider_event_id)

    # ==================================================================
    # Stage 5 — persist raw event (hashed + redacted)
    # ==================================================================
    def persist_raw_event(
        self,
        uow: UnitOfWork,
        request: WebhookRequest,
        parsed: object | None,
        *,
        status: WebhookEventStatus,
        payment_id: UUID | None = None,
        error: str | None = None,
        signature_verified: bool | None = None,
        replay_checked: bool | None = None,
    ) -> WebhookEvent:
        """Append the event row: payload hash + redacted copy, never raw secrets."""
        event = WebhookEvent(
            event_id=uuid4(),
            provider_id=request.provider_id,
            payment_id=payment_id,
            provider_event_id=_attr(parsed, "event_id"),
            provider_payment_id=_attr(parsed, "provider_payment_id"),
            status=status,
            signature_verified=signature_verified,
            replay_checked=replay_checked,
            payload_hash=payload_hash(request.payload),
            error=error,
            payload=redact_payload(request.payload, sensitive_keys=self.sensitive_keys),
            # The signature itself is provenance, not payload; it is a MAC over a
            # body we already hashed, so it is not retained.
            signature=None,
            timestamp=request.timestamp,
        )
        return uow.webhook_events.append(uow.txn, request.tenant_id, event)

    # ==================================================================
    # Stage 6 — idempotency check
    # ==================================================================
    def idempotency_check(self, provider_event_id: str, *, scope: str = "webhooks") -> bool:
        """Claim the event id for processing. False = someone already owns it.

        A second gate behind :meth:`check_replay`: replay protection catches a
        redelivery that already *committed*, this catches one racing us right now.
        """
        if self.idempotency is None:
            return True
        result = self.idempotency.check_or_create(
            key=provider_event_id,
            scope=scope,
            request_fingerprint=provider_event_id,
            operation=IdempotentOperation.WEBHOOK_PROCESSING,
        )
        return result.kind == "new"

    # ==================================================================
    # Stage 7 — queue processing
    # ==================================================================
    def queue_processing(self, event: WebhookEvent) -> bool:
        """Hand the persisted event to a worker. False = process inline."""
        if self.queue is None:
            return False
        self.queue(event)
        return True

    # ==================================================================
    # Stage 8 — verify provider transaction (the authority)
    # ==================================================================
    def verify_with_provider(self, provider_payment_id: str) -> object:
        """Ask the provider what it believes. This — not the body — is truth."""
        require_supported(self.provider, Capability.VERIFY_PAYMENT)
        return self.provider.verify_payment(provider_payment_id)

    # ==================================================================
    # Stage 9/10 — apply state transition + audit (inside one transaction)
    # ==================================================================
    def apply_state_transition(
        self,
        uow: UnitOfWork,
        *,
        payment_id: UUID,
        target: PaymentStatus,
        reason: str,
    ) -> Payment:
        """Apply ``target`` via Task 10's locked workflow and Task 04's machine.

        This is the only place the pipeline changes financial state, and it never
        touches ``Payment.status`` directly.
        """
        outcome = execute_state_transition(
            uow=uow,
            payment_id=payment_id,
            target=target,
            actor=self.actor,
            reason=reason,
        )
        return outcome.payment

    def audit(
        self,
        uow: UnitOfWork,
        *,
        tenant_id: UUID,
        event: WebhookEvent,
        action: AuditAction,
        details: Mapping[str, str],
    ) -> AuditEvent:
        """Append a pipeline-level audit event for the notification itself.

        The state transition writes its own ``STATE_TRANSITION`` audit row; this
        records what the *webhook* did (verified, ignored as duplicate, rejected),
        so the trail explains why the transition happened.
        """
        # Task 19: built through the one audit service, so every detail value is
        # redacted and the correlation id is attached without this call site
        # remembering to do either.
        audit = self._audit.webhook(
            event_id=event.event_id,
            outcome=dict(details).get("outcome", event.status.value),
            provider_event_id=event.provider_event_id,
            reason=dict(details).get("reason"),
        )
        return uow.audit_events.append(uow.txn, tenant_id, audit)

    # ==================================================================
    # Orchestration
    # ==================================================================
    def process(self, request: WebhookRequest, *, attempt: int = 1) -> WebhookOutcome:
        """Run the full §13 pipeline for one notification.

        Never raises for an *expected* rejection — those are reported as an
        outcome whose ``status`` says what happened and whose ``reason`` says
        why, with a persisted event row to match. A genuine fault (provider
        unreachable, database error) is classified by the retry engine and
        reported as ``RETRYING`` or ``DEAD_LETTERED``; the original error is
        chained onto the outcome's ``reason`` and never swallowed silently.
        """
        # -- pre-persistence validation (stages 1-3) ----------------------
        self._metrics.add(
            MetricName.WEBHOOK_RECEIVED, attributes={"provider": request.provider_name}
        )
        try:
            parsed = self.validate_request(request)
            self.validate_signature(request)
            self.validate_timestamp(request)
        except WebhookRejection as rejection:
            return self._record_rejection(request, None, rejection)

        provider_event_id = _attr(parsed, "event_id")
        provider_payment_id = _attr(parsed, "provider_payment_id")
        intent = self.intent_resolver(_attr(parsed, "event_type"))

        with self._uow_factory() as uow:
            # -- stage 4: replay protection ------------------------------
            try:
                existing = self.check_replay(uow, provider_event_id)
            except WebhookRejection as rejection:
                return self._record_rejection(request, parsed, rejection, uow=uow)

            if existing is not None:
                # Short-circuit BEFORE business logic: no second row, no second
                # transition. Only the audit trail records that a replay arrived.
                self.audit(
                    uow,
                    tenant_id=request.tenant_id,
                    event=existing,
                    action=AuditAction.VERIFIED,
                    details={
                        "outcome": "duplicate_ignored",
                        "provider_event_id": str(provider_event_id),
                        "original_status": existing.status.value,
                    },
                )
                uow.commit()
                self._metrics.add(MetricName.WEBHOOK_DUPLICATE)
                return WebhookOutcome(
                    status=WebhookEventStatus.DUPLICATE_IGNORED,
                    event=existing,
                    intent=intent,
                    reason="duplicate delivery: no second state transition applied",
                )

            # -- stage 5: persist the (validated) raw event --------------
            event = self.persist_raw_event(
                uow,
                request,
                parsed,
                status=WebhookEventStatus.VALIDATED,
                signature_verified=True,
                replay_checked=True,
            )

            # -- stage 6: idempotency claim ------------------------------
            if not self.idempotency_check(str(provider_event_id)):
                uow.webhook_events.update_status(
                    uow.txn, event.event_id, WebhookEventStatus.DUPLICATE_IGNORED
                )
                uow.commit()
                return WebhookOutcome(
                    status=WebhookEventStatus.DUPLICATE_IGNORED,
                    event=event,
                    intent=intent,
                    reason="another worker already owns this event id",
                )

            # -- stage 7: queue hand-off ---------------------------------
            if self.queue_processing(event):
                uow.webhook_events.update_status(
                    uow.txn, event.event_id, WebhookEventStatus.PROCESSING
                )
                uow.commit()
                return WebhookOutcome(
                    status=WebhookEventStatus.PROCESSING,
                    event=event,
                    intent=intent,
                    reason="queued for background processing",
                )
            uow.commit()

        # -- stages 8-11 run in their own transaction --------------------
        return self._apply(
            request,
            parsed,
            event,
            intent=intent,
            provider_payment_id=provider_payment_id,
            attempt=attempt,
        )

    def process_queued(
        self,
        request: WebhookRequest,
        event: WebhookEvent,
        parsed: object,
        *,
        attempt: int = 1,
    ) -> WebhookOutcome:
        """Resume a notification a worker dequeued (stages 8-11 only)."""
        return self._apply(
            request,
            parsed,
            event,
            intent=self.intent_resolver(_attr(parsed, "event_type")),
            provider_payment_id=_attr(parsed, "provider_payment_id"),
            attempt=attempt,
        )

    # ------------------------------------------------------------------
    def _apply(
        self,
        request: WebhookRequest,
        parsed: object,
        event: WebhookEvent,
        *,
        intent: WebhookIntent,
        provider_payment_id: str | None,
        attempt: int,
    ) -> WebhookOutcome:
        """Stages 8-11: verify with the provider, transition, audit, ACK.

        The provider call happens *outside* any transaction, so no row lock is
        held across network I/O; the transition and the notification's outcome
        then commit together in one transaction (so a crash can never leave a
        payment moved with its webhook row still ``VALIDATED``).
        """
        if intent is WebhookIntent.REFUND and self.refund_handler is not None:
            with self._uow_factory() as uow:
                return self.refund_handler(
                    uow=uow, request=request, event=event, parsed=parsed
                )

        if not provider_payment_id:
            return self._mark(
                request,
                event,
                WebhookEventStatus.REJECTED,
                intent=intent,
                reason="webhook identifies no provider payment id to verify",
            )

        try:
            # -- resolve the local payment (no lock, no provider call yet) --
            with self._uow_factory() as uow:
                payment = uow.payments.get_by_provider_payment_id(
                    uow.txn, provider_payment_id
                )
            if payment is None:
                return self._mark(
                    request,
                    event,
                    WebhookEventStatus.REJECTED,
                    intent=intent,
                    reason=(
                        "no local payment matches the provider payment id; "
                        "nothing to apply"
                    ),
                )

            # -- stage 8: THE authority — what the provider itself says -----
            verified = self.verify_with_provider(provider_payment_id)
            target = self.status_resolver(verified)
            if target is None:
                return self._mark(
                    request,
                    event,
                    WebhookEventStatus.REJECTED,
                    intent=intent,
                    reason=(
                        "provider verification returned a status that maps to no "
                        "domain state; refusing to guess"
                    ),
                )

            # -- stages 9-11: transition + webhook outcome + audit, atomically
            with self._uow_factory() as uow:
                current = uow.payments.get_for_update(uow.txn, payment.payment_id)
                if current is None:
                    uow.rollback()
                    return self._mark(
                        request,
                        event,
                        WebhookEventStatus.REJECTED,
                        intent=intent,
                        reason="payment disappeared before the transition",
                    )

                if target == current.status:
                    # Re-read under the lock: another worker (or an earlier
                    # delivery) already moved it here. Nothing to apply.
                    uow.webhook_events.update_status(
                        uow.txn,
                        event.event_id,
                        WebhookEventStatus.APPLIED,
                        processed_at=utcnow(),
                    )
                    self.audit(
                        uow,
                        tenant_id=request.tenant_id,
                        event=event,
                        action=AuditAction.VERIFIED,
                        details={
                            "outcome": "already_in_target_state",
                            "state": target.value,
                        },
                    )
                    uow.commit()
                    return WebhookOutcome(
                        status=WebhookEventStatus.APPLIED,
                        event=event,
                        payment=current,
                        intent=intent,
                        reason=(
                            "provider-verified state already matches local state; "
                            "no transition needed"
                        ),
                    )

                previous = current.status
                try:
                    outcome = execute_state_transition(
                        uow=uow,
                        payment_id=payment.payment_id,
                        target=target,
                        actor=self.actor,
                        reason=f"provider-verified webhook {_attr(parsed, 'event_id')}",
                        commit=False,
                    )
                except InvalidStateTransitionError as exc:
                    uow.rollback()
                    return self._mark(
                        request,
                        event,
                        WebhookEventStatus.REJECTED,
                        intent=intent,
                        reason=(
                            "provider-verified target state is not a legal "
                            f"transition from the local state: {exc}"
                        ),
                    )

                uow.webhook_events.update_status(
                    uow.txn,
                    event.event_id,
                    WebhookEventStatus.APPLIED,
                    processed_at=utcnow(),
                )
                self.audit(
                    uow,
                    tenant_id=request.tenant_id,
                    event=event,
                    action=AuditAction.VERIFIED,
                    details={
                        "outcome": "applied",
                        "from": previous.value,
                        "to": target.value,
                    },
                )
                uow.commit()

            return WebhookOutcome(
                status=WebhookEventStatus.APPLIED,
                event=event,
                payment=outcome.payment,
                applied_transition=(previous, target),
                intent=intent,
                reason="provider-verified transition applied",
            )
        except Exception as error:  # noqa: BLE001 - classified, never swallowed
            return self._handle_fault(request, event, intent, error, attempt=attempt)

    # ------------------------------------------------------------------
    def _handle_fault(
        self,
        request: WebhookRequest,
        event: WebhookEvent,
        intent: WebhookIntent,
        error: BaseException,
        *,
        attempt: int,
    ) -> WebhookOutcome:
        """Classify a genuine fault into retry / dead-letter (§15)."""
        decision = self.retry_engine.decide(
            error,
            attempt=attempt,
            operation=IdempotentOperation.WEBHOOK_PROCESSING,
        )
        if decision.should_retry:
            status = WebhookEventStatus.RETRYING
        elif decision.dead_letter:
            status = WebhookEventStatus.DEAD_LETTERED
        else:
            status = WebhookEventStatus.FAILED

        self._metrics.add(
            MetricName.WEBHOOK_FAILED,
            attributes={
                "provider": request.provider_name,
                "error_class": decision.error_class.value,
            },
        )
        if status is WebhookEventStatus.DEAD_LETTERED:
            self._metrics.add(MetricName.DEAD_LETTERED, attributes={"kind": "webhook"})
        self._persist_status(request, event, status, reason=repr(error))
        return WebhookOutcome(
            status=status,
            event=event,
            intent=intent,
            reason=f"{decision.reason}: {error!r}",
            error_class=decision.error_class,
            retry=decision,
        )

    def _record_rejection(
        self,
        request: WebhookRequest,
        parsed: object | None,
        rejection: WebhookRejection,
        *,
        uow: UnitOfWork | None = None,
    ) -> WebhookOutcome:
        """Persist a rejected notification so the refusal is auditable."""
        def write(unit: UnitOfWork) -> WebhookEvent:
            stored = self.persist_raw_event(
                unit,
                request,
                parsed,
                status=rejection.status,
                error=rejection.reason,
                signature_verified=False if "signature" in rejection.reason else None,
                replay_checked=False,
            )
            self.audit(
                unit,
                tenant_id=request.tenant_id,
                event=stored,
                action=AuditAction.VERIFIED,
                details={"outcome": "rejected", "reason": rejection.reason},
            )
            unit.commit()
            return stored

        if uow is not None:
            event = write(uow)
        else:
            with self._uow_factory() as unit:
                event = write(unit)
        self._metrics.add(
            MetricName.WEBHOOK_REJECTED,
            attributes={"provider": request.provider_name},
        )
        return WebhookOutcome(
            status=rejection.status,
            event=event,
            reason=rejection.reason,
        )

    def _mark(
        self,
        request: WebhookRequest,
        event: WebhookEvent,
        status: WebhookEventStatus,
        *,
        intent: WebhookIntent,
        reason: str,
    ) -> WebhookOutcome:
        self._persist_status(request, event, status, reason=reason)
        return WebhookOutcome(status=status, event=event, intent=intent, reason=reason)

    def _persist_status(
        self,
        request: WebhookRequest,
        event: WebhookEvent,
        status: WebhookEventStatus,
        *,
        reason: str,
    ) -> None:
        with self._uow_factory() as uow:
            uow.webhook_events.update_status(uow.txn, event.event_id, status)
            self.audit(
                uow,
                tenant_id=request.tenant_id,
                event=event,
                action=AuditAction.VERIFIED,
                details={"outcome": status.value, "reason": reason},
            )
            uow.commit()


def _attr(obj: object, name: str) -> str | None:
    """Read ``name`` off a parsed-webhook DTO or mapping, tolerantly."""
    if obj is None:
        return None
    if isinstance(obj, Mapping):
        value = obj.get(name)
    else:
        value = getattr(obj, name, None)
    if value is None:
        return None
    return str(getattr(value, "value", value))
