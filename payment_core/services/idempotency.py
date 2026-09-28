"""IdempotencyService — framework-independent port.

All concrete backends (PostgreSQL in Task 10) must implement this interface.
The interface is deliberately SDK- and storage-agnostic; it does not assume
Redis is available or durable — PostgreSQL is the authoritative source of
truth (Section 11 of the master spec).

IdempotencyResult distinguishes three outcomes:
  * NEW          — this is the first time this (key, operation) has been seen;
    proceed with the operation.
  * IN_FLIGHT    — another request is in progress for the same key; return
    without repeating the operation (the caller should wait/retry).
  * COMPLETED    — this (key, operation) has been completed before; return
    the previously stored result rather than repeating the operation.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from payment_core.exceptions import ConfigurationError

if TYPE_CHECKING:  # import-time-free: the annotation is only needed by type checkers
    from payment_core.services.idempotent_operations import IdempotentOperation


class IdempotencyResult:
    """Result returned by :meth:`IdempotencyService.check_or_create`.

    Attributes
    ----------
    kind : str
        One of "new", "in_flight", "completed".
    result_ref : str | None
        If kind is "completed", the identifier of the previously stored
        result (e.g. payment_id, refund_id, transaction_id).
    """

    def __init__(self, kind: str, result_ref: str | None = None) -> None:
        self.kind = kind
        self.result_ref = result_ref

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, IdempotencyResult):
            return NotImplemented
        return (self.kind, self.result_ref) == (other.kind, other.result_ref)

    def __repr__(self) -> str:
        return f"IdempotencyResult(kind={self.kind!r}, result_ref={self.result_ref!r})"


class IdempotencyService:
    """Interface for idempotency check-or-create.

    All six :class:`~payment_core.services.idempotent_operations.IdempotentOperation`
    operations must be covered.  The interface must never allow a caller to
    bypass an idempotency check for these operations.

    Storage back-end note
    ---------------------
    * PostgreSQL is the authoritative source of truth (unique constraint on
      ``(idempotency_key, operation)``).
    * Redis may accelerate checks but is never the source of truth.
    * The in-memory fake implementation below is provided for testing only.
    """

    def check_or_create(
        self,
        *,
        key: str,
        scope: str,
        request_fingerprint: str,
        operation: IdempotentOperation,
    ) -> IdempotencyResult:
        """Inspect or create the idempotency record for a given key/operation.

        Parameters
        ----------
        key : str
            Client-submitted idempotency key (unique per consumer).
        scope : str
            A grouping label (e.g. ``"payments"``, ``"refunds"``, ``"webhooks"``).
        request_fingerprint : str
            A short hash of the request payload/signature; used to detect
            duplicate webhook deliveries.
        operation : IdempotentOperation
            One of the six idempotent operations.

        Returns
        -------
        IdempotencyResult
            ``kind`` is one of:

            - ``"new"`` — first time this (key, operation) is seen; the caller
              should proceed with the operation.
            - ``"in_flight"`` — another request is currently processing the same
              key; do NOT repeat the operation, just return without side-effects.
            - ``"completed"`` — this (key, operation) was completed before;
              ``result_ref`` identifies the prior result (payment_id, etc.) and
              the caller should return the previously stored response.
        """
        raise NotImplementedError

    def check_existing(self, *, key: str, operation: IdempotentOperation) -> str | None:
        """Quick check if a key already exists and is completed.

        Returns the result_ref if the key+operation is completed, or None if
        no record exists (or it is still in progress).

        Optional convenience, not part of the minimal interface — but a backend that
        does not implement it must say so rather than return ``None``, which a caller
        would read as "no prior request" and then process a duplicate.
        """
        raise NotImplementedError


def require_idempotency_service(
    service: IdempotencyService | None,
) -> IdempotencyService:
    """The configured idempotency service, refusing to run without one.

    Payment creation is only exactly-once because the idempotency record is claimed
    atomically first (see
    :func:`payment_core.services.repository_workflows.create_payment_idempotently`,
    which calls ``check_or_create`` unconditionally). A deployment that never
    registered a service would otherwise fail with an ``AttributeError`` on every
    request, or — worse, if the call were made conditional — silently create a second
    payment for a retried request.

    Both gateways read the service from their own application state, so the check
    lives here and is shared rather than re-derived on each side.

    :raises ConfigurationError: if no service is configured.
    """
    if service is None:
        raise ConfigurationError(
            "No idempotency service is configured; payment creation cannot be made "
            "exactly-once without one and will not proceed."
        )
    return service
