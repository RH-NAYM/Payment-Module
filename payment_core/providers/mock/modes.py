"""Mock/Sandbox provider — simulation primitives (Task 11, master spec §56–§57).

Everything the ``MockProvider`` needs that is not provider logic lives here:
the enumeration of the ten simulation modes, the provider-side status values,
the adapter errors, the request/response DTOs, and the mapping from a
provider-side status to a ``payment_core`` :class:`PaymentStatus`.

Design notes (GLOBAL_RULES):
* **Deterministic.** Behaviour is selected explicitly by a ``SimulationMode``
  on the request (or an instance default), never random. Tests and scenario
  fixtures can reproduce a mode exactly.
* **Through the port.** These DTOs are the *mock adapter's* own request/response
  shapes; the adapter still satisfies the :class:`PaymentProvider` protocol and
  the rest of ``payment_core`` never depends on them.
* **Not a reverse-engineered clone.** This is a synthetic testing tool; it does
  not model any real provider's undocumented API (GLOBAL_RULES / §56).
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from uuid import UUID

from payment_core.domain import PaymentStatus
from payment_core.money import Money

__all__ = [
    "MockAuthorizeResponse",
    "MockCancelResponse",
    "MockCaptureResponse",
    "MockCreatePaymentRequest",
    "MockCreatePaymentResponse",
    "MockGetPaymentResponse",
    "MockGetRefundResponse",
    "MockParsedWebhook",
    "MockPaymentState",
    "MockProviderError",
    "MockProviderTimeoutError",
    "MockReconciliationResult",
    "MockRefundRequest",
    "MockRefundResponse",
    "MockWebhookPayload",
    "MockWebhookSignatureError",
    "ProviderStatus",
    "SimulationMode",
    "provider_status_to_payment_status",
    "sign_payload",
]


class SimulationMode(str, Enum):
    """The ten deterministic modes of the mock/sandbox provider (§56).

    A request carries one of these (explicitly or via a ``meta`` flag); refunds
    and reconciliation also use the adapter's instance default. Each mode maps
    to a scenario in ``payment_core/tests/providers/mock/scenarios.py``.
    """

    SUCCESS = "success"
    FAILURE = "failure"
    TIMEOUT = "timeout"
    PENDING = "pending"
    DUPLICATE_WEBHOOK = "duplicate_webhook"
    DELAYED_WEBHOOK = "delayed_webhook"
    REFUND_FULL = "refund_full"
    REFUND_PARTIAL = "refund_partial"
    PROVIDER_ERROR = "provider_error"
    RECONCILIATION_MISMATCH = "reconciliation_mismatch"


class ProviderStatus(str, Enum):
    """Provider-side statuses the mock reports (mirror of domain states)."""

    CREATED = "CREATED"
    INITIATED = "INITIATED"
    PENDING = "PENDING"
    AUTHORIZED = "AUTHORIZED"
    CAPTURED = "CAPTURED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    REFUND_PENDING = "REFUND_PENDING"
    PARTIALLY_REFUNDED = "PARTIALLY_REFUNDED"
    REFUNDED = "REFUNDED"
    DISPUTED = "DISPUTED"


def provider_status_to_payment_status(provider_status: ProviderStatus) -> PaymentStatus:
    """Map a provider-side status to the domain :class:`PaymentStatus`."""
    return PaymentStatus(provider_status.value)


# ---------------------------------------------------------------------------
# Adapter errors
# ---------------------------------------------------------------------------


class MockProviderError(Exception):
    """A deliberately simulated provider-side (5xx-equivalent) failure.

    ``http_status`` is only a label used by the mock to look like a real
    upstream; it is never treated as an actual network status by ``payment_core``.
    """

    def __init__(
        self,
        message: str,
        *,
        code: str = "PROVIDER_ERROR",
        http_status: int = 500,
    ) -> None:
        self.code = code
        self.http_status = http_status
        super().__init__(f"[mock:{code}] {message}")


class MockProviderTimeoutError(MockProviderError):
    """Simulated timeout: the provider did not respond within the window.

    Raised by the mock in ``TIMEOUT`` mode so caller-side timeout/retry policy
    is exercised for real (a shadow timeout would prove nothing).
    """

    def __init__(self, message: str = "Provider request timed out (simulated)") -> None:
        super().__init__(message, code="TIMEOUT", http_status=504)


class MockWebhookSignatureError(Exception):
    """Raised when a webhook's signature does not verify (mock verification)."""


# ---------------------------------------------------------------------------
# Requests / Responses
# ---------------------------------------------------------------------------


def _resolve_mode(
    mode: SimulationMode | None,
    meta: Mapping[str, str],
    default: SimulationMode,
) -> SimulationMode:
    """Pick the effective mode: explicit field, then ``meta['mode']``, else default."""
    if mode is not None:
        return mode
    meta_mode = meta.get("mode") if meta else None
    if meta_mode is not None:
        try:
            return SimulationMode(meta_mode)
        except ValueError as exc:  # pragma: no cover - invalid caller input
            raise ValueError(f"Unknown simulation mode in metadata: {meta_mode!r}") from exc
    return default


@dataclass(frozen=True)
class MockCreatePaymentRequest:
    """Input to ``MockProvider.create_payment``.

    ``mode`` (or ``meta={"mode": ...}``) selects the deterministic outcome. A
    special amount is not required — the mode is explicit — but is also accepted
    via ``meta`` so scenario writers can drive it from request headers/payload.
    """

    amount: Money
    merchant_id: UUID | None = None
    idempotency_key: str | None = None
    mode: SimulationMode | None = None
    meta: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class MockCreatePaymentResponse:
    provider_payment_id: str
    provider_transaction_id: str
    status: ProviderStatus
    mode: SimulationMode
    checkout_url: str | None = None


@dataclass(frozen=True)
class MockPaymentState:
    """Immutable snapshot of one provider-side payment the mock is tracking."""

    provider_payment_id: str
    provider_transaction_id: str
    amount: Money
    status: ProviderStatus
    refunded: Money | None = None
    mode: SimulationMode = SimulationMode.SUCCESS


@dataclass(frozen=True)
class MockGetPaymentResponse:
    provider_payment_id: str
    provider_transaction_id: str
    status: ProviderStatus
    amount: Money


@dataclass(frozen=True)
class MockAuthorizeResponse:
    provider_payment_id: str
    status: ProviderStatus = ProviderStatus.AUTHORIZED


@dataclass(frozen=True)
class MockCaptureResponse:
    provider_payment_id: str
    status: ProviderStatus = ProviderStatus.CAPTURED


@dataclass(frozen=True)
class MockCancelResponse:
    provider_payment_id: str
    status: ProviderStatus = ProviderStatus.FAILED  # cancelled looks failed upstream


@dataclass(frozen=True)
class MockRefundRequest:
    """Optional wrapper for refund tests that need an explicit mode."""

    amount: Money
    mode: SimulationMode | None = None
    meta: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class MockRefundResponse:
    provider_refund_id: str
    provider_payment_id: str
    refunded_amount: Money
    status: ProviderStatus  # REFUNDED (full) or PARTIALLY_REFUNDED


@dataclass(frozen=True)
class MockRefundState:
    provider_refund_id: str
    provider_payment_id: str
    amount: Money
    status: ProviderStatus


@dataclass(frozen=True)
class MockGetRefundResponse:
    provider_refund_id: str
    status: ProviderStatus
    amount: Money


@dataclass(frozen=True)
class MockReconciliationResult:
    """What the mock reports the provider believes for a transaction."""

    provider_transaction_id: str
    provider_amount: Money
    provider_status: ProviderStatus
    matched: bool


# ---------------------------------------------------------------------------
# Webhook simulation
# ---------------------------------------------------------------------------


def sign_payload(payload: Mapping[str, str], secret: bytes, timestamp: str) -> str:
    """Deterministic HMAC-SHA256 signature over a canonical payload + timestamp.

    Mirrors the shape a real provider webhook verification would use (the mock
    is a synthetic tool, so the exact scheme is ours to define).
    """
    message = "&".join(f"{k}={v}" for k, v in sorted(payload.items())) + f"&ts={timestamp}"
    return hmac.new(secret, message.encode("utf-8"), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class MockWebhookPayload:
    """A webhook the mock "delivers".

    ``event_id`` is deterministic for a given (provider_payment_id, event_type)
    so the *same* delivery can be reproduced — exactly what makes duplicate and
    delayed webhook simulations possible.
    """

    event_id: str
    event_type: str
    provider_payment_id: str
    payload: Mapping[str, str]
    signature: str
    timestamp: str
    delivered_at: str


@dataclass(frozen=True)
class MockParsedWebhook:
    """A webhook normalized into the shape the webhook pipeline consumes."""

    event_id: str
    event_type: str
    provider_payment_id: str
    provider_status: ProviderStatus
    payload: Mapping[str, str]
