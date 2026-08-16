"""UTC clock helper shared by domain entities.

Centralising "now" here (and only here) makes time-based logic deterministic
to test — a test can monkeypatch ``utcnow`` without touching every entity.
Strictly stdlib, so ``payment_core`` stays framework-free.
"""

from __future__ import annotations

from datetime import datetime, timezone


def utcnow() -> datetime:
    """Return the current UTC time as a timezone-aware datetime."""
    return datetime.now(timezone.utc)