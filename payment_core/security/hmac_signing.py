"""Reusable constant-time HMAC request-signing primitives (Section 22).

Primitives only — wiring into API authentication and webhook signature
verification happens in Tasks 12/15. Implemented with stdlib ``hmac`` +
``hashlib``; never hand-rolled.

Verification uses :func:`hmac.compare_digest` for constant-time comparison so
timing cannot leak the digest.
"""

from __future__ import annotations

import hashlib
import hmac

__all__ = ["sign", "verify"]

_HASH = hashlib.sha256


def sign(payload: bytes, secret: bytes, *, key_id: str | None = None) -> str:
    """Return the hex HMAC-SHA256 of ``payload`` under ``secret``.

    When ``key_id`` is provided the result is prefixed ``<key_id>:<digest>`` so
    a verifier can resolve the correct secret — handy during key rotation.

    :raises TypeError: if ``payload`` or ``secret`` is not ``bytes``.
    """
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    if not isinstance(secret, bytes):
        raise TypeError("secret must be bytes")
    digest = hmac.new(secret, payload, _HASH).hexdigest()
    return f"{key_id}:{digest}" if key_id else digest


def verify(payload: bytes, secret: bytes, signature: str) -> bool:
    """Return True iff ``signature`` matches HMAC-SHA256 of ``payload``.

    Uses constant-time comparison (:func:`hmac.compare_digest`). If ``signature``
    carries a ``key_id:`` prefix it is ignored here — the caller must pass the
    *matching* ``secret`` (resolve it from the ``key_id``).
    """
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    if not isinstance(secret, bytes):
        raise TypeError("secret must be bytes")
    if not isinstance(signature, str) or not signature:
        return False
    digest = signature.split(":", 1)[1] if ":" in signature else signature
    expected = hmac.new(secret, payload, _HASH).hexdigest()
    return hmac.compare_digest(expected, digest)
