"""Mock/Sandbox provider adapter package (Task 11).

Exposes the deterministic :class:`MockProvider` and the simulation vocabulary
(``SimulationMode``, ``ProviderStatus``, DTOs, errors) that later tasks and the
scenario/test modules import. ``Mock`` is kept as an alias of ``MockProvider``
for backward compatibility with the Task 06 skeleton.
"""

from __future__ import annotations

from payment_core.providers.mock.adapter import MockProvider
from payment_core.providers.mock.modes import (
    MockAuthorizeResponse,
    MockCancelResponse,
    MockCaptureResponse,
    MockCreatePaymentRequest,
    MockCreatePaymentResponse,
    MockGetPaymentResponse,
    MockGetRefundResponse,
    MockParsedWebhook,
    MockPaymentState,
    MockProviderError,
    MockProviderTimeoutError,
    MockReconciliationResult,
    MockRefundRequest,
    MockRefundResponse,
    MockRefundState,
    MockWebhookPayload,
    MockWebhookSignatureError,
    ProviderStatus,
    SimulationMode,
    provider_status_to_payment_status,
    sign_payload,
)

# Backward-compatible alias from the Task 06 skeleton re-export.
Mock = MockProvider

__all__ = [
    "Mock",
    "MockAuthorizeResponse",
    "MockCancelResponse",
    "MockCaptureResponse",
    "MockCreatePaymentRequest",
    "MockCreatePaymentResponse",
    "MockGetPaymentResponse",
    "MockGetRefundResponse",
    "MockParsedWebhook",
    "MockPaymentState",
    "MockProvider",
    "MockProviderError",
    "MockProviderTimeoutError",
    "MockReconciliationResult",
    "MockRefundRequest",
    "MockRefundResponse",
    "MockRefundState",
    "MockWebhookPayload",
    "MockWebhookSignatureError",
    "ProviderStatus",
    "SimulationMode",
    "provider_status_to_payment_status",
    "sign_payload",
]
