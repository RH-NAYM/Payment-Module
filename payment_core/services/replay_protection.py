"""Replay protection for inbound webhooks (master spec §14, Task 12).

Generic, framework-free framework that provider adapters (Task 18) plug their
provider-specific schemes into. It enforces three controls before a webhook may
reach business logic:

1. **Timestamp freshness** — reject a webhook whose timestamp is outside the
   accepted window (too old = replay; too far in the future = clock skew).
2. **Signature verification** — via the provider's own ``verify_webhook``
   capability (which uses constant-time-comparison primitives from Task 08 /
   provider HMAC inside the adapter).
3. **Event-ID uniqueness** — a webhook whose ``provider_event_id`` was already
   persisted is a duplicate (replay) and must be short-circuited.

Nothing here trusts the webhook body. The pipeline uses this plus
``provider.verify_payment(...)`` before any state transition.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from payment_core.domain.clock import utcnow

if TYPE_CHECKING:  # pragma: no cover - annotations only
    from payment_core.ports.repositories import Txn, WebhookEventRepository

__all__ = [
    "ReplayProtection",
    "ReplayProtectionError",
    "StaleWebhookError",
    "WebhookSignatureError",
    "parse_timestamp",
]


class ReplayProtectionError(Exception):
    """Base for all replay-protection rejections."""


class StaleWebhookError(ReplayProtectionError):
    """The webhook timestamp is outside the accepted freshness window."""

    def __init__(self, timestamp: str, age_seconds: float, max_age_seconds: int) -> None:
        self.timestamp = timestamp
        self.age_seconds = age_seconds
        self.max_age_seconds = max_age_seconds
        super().__init__(
            f"Webhook timestamp is stale (age {age_seconds:.0f}s > "
            f"max {max_age_seconds}s): {timestamp}"
        )


class WebhookSignatureError(ReplayProtectionError):
    """The provider signature did not verify."""

    def __init__(self, reason: str = "signature verification failed") -> None:
        super().__init__(reason)


def parse_timestamp(value: str) -> datetime:
    """Parse an ISO-8601 timestamp (accepting a trailing ``Z``) as UTC-aware."""
    text = str(value)
    if text.upper().endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


class ReplayProtection:
    """Wraps the three §14 controls so the pipeline can call them in order."""

    def __init__(
        self,
        *,
        max_age_seconds: int = 300,
        now_fn: Callable[[], datetime] = utcnow,
        verify_signature_fn: Callable[..., bool] | None = None,
    ) -> None:
        """
        :param max_age_seconds: maximum accepted webhook age (freshness window).
        :param now_fn: clock provider (defaults to :func:`utcnow`), injectable for tests.
        :param verify_signature_fn: optional signature verifier
            ``(provider, *, payload, signature, timestamp) -> bool`` overriding the
            default provider capability call.
        """
        self.max_age_seconds = max_age_seconds
        self._now_fn = now_fn
        self._verify_signature_fn = verify_signature_fn

    def validate_timestamp(self, timestamp: str, *, now: datetime | None = None) -> None:
        """Reject a webhook whose timestamp is outside the freshness window.

        :raises StaleWebhookError: if ``|now - timestamp| > max_age_seconds``.
        """
        ts = parse_timestamp(timestamp)
        now = now or self._now_fn()
        age = abs((now - ts).total_seconds())
        if age > self.max_age_seconds:
            raise StaleWebhookError(timestamp, age, self.max_age_seconds)

    def verify_signature(
        self, provider: Any, *, payload: object, signature: str, timestamp: str
    ) -> None:
        """Verify the webhook signature via the provider's own scheme.

        :raises WebhookSignatureError: if verification fails.
        """
        if self._verify_signature_fn is not None:
            ok = self._verify_signature_fn(
                provider, payload=payload, signature=signature, timestamp=timestamp
            )
        else:
            ok = provider.verify_webhook(payload=payload, signature=signature, timestamp=timestamp)
        if not ok:
            raise WebhookSignatureError()

    def is_duplicate(
        self, repository: WebhookEventRepository, txn: Txn, provider_event_id: str
    ) -> bool:
        """True iff ``provider_event_id`` was already persisted (event-ID replay).

        Uses the ``WebhookEventRepository`` look-up; the DB unique constraint is
        a hard backstop behind this service-level check.
        """
        if not provider_event_id:
            return False
        return repository.get_by_provider_event_id(txn, provider_event_id) is not None
