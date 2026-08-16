"""Payment core error surface (Task 04 stub).

The full, structured error hierarchy is built in Task 19. For now this package
defines exactly the exception the payment state machine requires so the domain
can refuse an illegal state change with a typed, meaningful error instead of
silently swallowing it (``GLOBAL_RULES.md`` forbids silently swallowing
exceptions).

Contract:
- Illegal transitions must RAISE ``InvalidStateTransitionError``. They must
  NEVER silently no-op or silently clamp to the nearest valid state.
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


__all__ = ["InvalidStateTransitionError"]
