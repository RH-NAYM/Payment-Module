"""Payment core error surface (Task 04 stub, extended in Task 10).

The full, structured error hierarchy is built in Task 19. For now this package
defines the exceptions the payment state machine and the repository/idempotency
layer require so the domain can refuse illegal state changes and concurrent
idempotency claims with typed, meaningful errors instead of silently swallowing
them (``GLOBAL_RULES.md`` forbids silently swallowing exceptions).

Contract:
- Illegal transitions must RAISE ``InvalidStateTransitionError``. They must
  NEVER silently no-op or silently clamp to the nearest valid state.
- A concurrent identical idempotency claim must RAISE
  ``IdempotencyConflictError`` (the unique constraint on
  ``(tenant_id, idem_key, operation)`` was violated).
- ``payment_core`` still imports no framework: this stays pure stdlib.
"""

from __future__ import annotations


class InvalidStateTransitionError(Exception):
    """Raised when an explicit state transition is not permitted.

    Carries the source (``current``) and attempted ``target`` states so the
    caller and the eventual audit tooling can report exactly what was
    rejected. Avoids the lossy "just message text" pattern for a financial
    rule that must be introspectable/reportable.
    """

    def __init__(
        self,
        current,
        target,
        reason: str | None = None,
    ) -> None:
        self.current = current
        self.target = target
        base = f"Illegal payment state transition: {current} -> {target}"
        if reason:
            base = f"{base}: {reason}"
        super().__init__(base)


class IdempotencyConflictError(Exception):
    """A concurrent request already claimed this idempotency key.

    Raised by :class:`payment_core.ports.repositories.IdempotencyRepository`
    implementations when the ``(tenant_id, idem_key, operation)`` unique
    constraint is violated by an ``INSERT``. The caller (or the
    ``PostgresIdempotencyService``) treats this as "another request owns this
    key right now" and re-reads the existing record to decide whether it is
    ``in_flight`` or already ``completed``.
    """

    def __init__(self, tenant_id, key: str, operation: str) -> None:
        self.tenant_id = tenant_id
        self.key = key
        self.operation = operation
        super().__init__(
            f"Idempotency key conflict for operation={operation!r} key={key!r} "
            f"tenant={tenant_id}: a concurrent request already claimed it."
        )


__all__ = [
    "InvalidStateTransitionError",
    "IdempotencyConflictError",
]
