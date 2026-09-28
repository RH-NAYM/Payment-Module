"""Secret redaction helper.

``GLOBAL_RULES`` forbids a secret from ever being logged, printed, or included in
an exception message. Every module in ``payment_core.security`` routes error
messages / representation through :func:`redact` so a raw secret value can never
leak, and tests can assert no security code path emits a real secret.

This module is deliberately trivial and dependency-free (stdlib only).
"""

from __future__ import annotations

#: Value substituted for any secret in logs, error messages, or reprs.
REDACTED = "[REDACTED]"


def redact(value: object) -> str:
    """Return the safe placeholder — never ``value`` itself.

    Even when ``value`` is metadata and not actually secret, routing it through
    :func:`redact` keeps the guarantee simple and auditable.
    """
    return REDACTED


__all__ = ["REDACTED", "redact"]
