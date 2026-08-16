"""Payment core — Ports (interfaces / contracts).

The ``PaymentProvider`` port is the strict contract every provider adapter
implements. These are interfaces only — no concrete provider logic lives here.
Importing this package must NOT pull in any framework or provider SDK.
"""

from __future__ import annotations

from payment_core.ports.payment_provider import (
    Capability,
    NotSupportedError,
    PaymentProvider,
    require_supported,
)

__all__ = [
    "Capability",
    "NotSupportedError",
    "PaymentProvider",
    "require_supported",
]
