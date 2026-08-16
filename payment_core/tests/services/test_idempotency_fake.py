"""Unit tests for the IdempotencyService in-memory fake implementation.

These tests prove the interface contract is sound — each of the three outcomes
(new / in-flight-duplicate / completed-duplicate) is genuinely distinguishable
and reachable through the in-memory reference implementation, even though the
real PostgreSQL backend is not built until Task 10.

The fake exposes a precise lifecycle so the contract is testable:

    1. ``check_or_create`` for a fresh key  -> ``kind="new"`` (record in-flight)
    2. ``check_or_create`` again before completion -> ``kind="in_flight"``
    3. ``complete(...)`` marks the record completed with a stored result_ref
    4. ``check_or_create`` after completion  -> ``kind="completed"`` + result_ref
"""

from __future__ import annotations

import pytest

from payment_core.services.idempotent_operations import IdempotentOperation
from payment_core.services.idempotency import IdempotencyResult, IdempotencyService


class _InMemoryIdempotencyRecord:
    """A minimal record the fake backend stores for one (key, operation)."""

    __slots__ = ("state", "result_ref")

    def __init__(self, state: str, result_ref: str | None = None) -> None:
        self.state = state  # one of "in_flight" | "completed"
        self.result_ref = result_ref


class InMemoryIdempotencyService(IdempotencyService):
    """In-memory reference implementation of IdempotencyService for testing.

    This is NOT suitable for production — it only exists so the interface
    contract can be unit-tested before the PostgreSQL backend is wired in
    Task 10. It deliberately keeps a single process-wide dict so behaviour is
    deterministic and easy to reason about.
    """

    def __init__(self) -> None:
        self._store: dict[tuple[str, IdempotentOperation], _InMemoryIdempotencyRecord] = {}

    # -- IdempotencyService interface ------------------------------------

    def check_or_create(
        self,
        *,
        key: str,
        scope: str,
        request_fingerprint: str,
        operation: IdempotentOperation,
    ) -> IdempotencyResult:
        """Inspect the record for ``(key, operation)``, creating an in-flight
        record on first sight.

        - no record yet  -> ``new`` (a fresh in-flight record is created)
        - record in-flight (not yet completed) -> ``in_flight``
        - record completed -> ``completed`` with the previously stored result_ref
        """
        record_key = (key, operation)
        rec = self._store.get(record_key)

        if rec is None:
            self._store[record_key] = _InMemoryIdempotencyRecord("in_flight")
            return IdempotencyResult(kind="new")

        if rec.state == "completed":
            return IdempotencyResult(kind="completed", result_ref=rec.result_ref)
        return IdempotencyResult(kind="in_flight")

    def complete(
        self,
        *,
        key: str,
        operation: IdempotentOperation,
        result_ref: str,
    ) -> None:
        """Mark an in-flight record completed and store its result reference.

        This mirrors the caller ``commit`` step a real backend performs in the
        same DB transaction that produces the payment/refund etc.
        """
        record_key = (key, operation)
        rec = self._store.get(record_key)
        if rec is None:
            raise KeyError(
                "No idempotency record exists; call check_or_create first."
            )
        if rec.state == "completed":
            raise ValueError("Idempotency record is already completed.")
        rec.state = "completed"
        rec.result_ref = result_ref

    # -- Optional convenience: check_existing -----------------------------

    def check_existing(self, *, key: str, operation: IdempotentOperation) -> str | None:
        """Return the stored result_ref if the record is completed, else None."""
        rec = self._store.get((key, operation))
        if rec is not None and rec.state == "completed":
            return rec.result_ref
        return None


def _service() -> InMemoryIdempotencyService:
    return InMemoryIdempotencyService()


# ---------------------------------------------------------------------------
# The three outcomes: new / in-flight-duplicate / completed-duplicate
# ---------------------------------------------------------------------------


def test_new_request_returns_new() -> None:
    """A brand-new (key, operation) returns ``kind='new'`` and no result_ref."""
    result = _service().check_or_create(
        key="key-123",
        scope="payments",
        request_fingerprint="fp-abc",
        operation=IdempotentOperation.CREATE_PAYMENT,
    )
    assert result.kind == "new"
    assert result.result_ref is None


def test_duplicate_while_in_flight_returns_in_flight() -> None:
    """A second check before the first request completes returns ``in_flight``
    and must NOT repeat the operation (no new result is created)."""
    svc = _service()
    first = svc.check_or_create(
        key="key-456",
        scope="payments",
        request_fingerprint="fp-def",
        operation=IdempotentOperation.CREATE_PAYMENT,
    )
    assert first.kind == "new"

    second = svc.check_or_create(
        key="key-456",
        scope="payments",
        request_fingerprint="fp-def",
        operation=IdempotentOperation.CREATE_PAYMENT,
    )
    assert second.kind == "in_flight"
    assert second.result_ref is None  # no fabricated result


def test_completed_duplicate_returns_stored_result() -> None:
    """After the first request completes, a duplicate returns ``completed``
    with the *exact* previously stored result_ref — not a new one."""
    svc = _service()
    svc.check_or_create(
        key="key-789",
        scope="payments",
        request_fingerprint="fp-ghi",
        operation=IdempotentOperation.CREATE_PAYMENT,
    )
    svc.complete(
        key="key-789",
        operation=IdempotentOperation.CREATE_PAYMENT,
        result_ref="payment-1",
    )

    duplicate = svc.check_or_create(
        key="key-789",
        scope="payments",
        request_fingerprint="fp-ghi",
        operation=IdempotentOperation.CREATE_PAYMENT,
    )
    assert duplicate.kind == "completed"
    assert duplicate.result_ref == "payment-1"


def test_full_lifecycle_new_then_in_flight_then_completed() -> None:
    """Exercise the complete lifecycle for one key/operation."""
    svc = _service()
    key = "lifecycle-1"
    op = IdempotentOperation.REFUND

    # 1. first sight -> new
    assert svc.check_or_create(
        key=key, scope="refunds", request_fingerprint="fp-1", operation=op
    ).kind == "new"
    # 2. second concurrent request while first is still running -> in_flight
    assert svc.check_or_create(
        key=key, scope="refunds", request_fingerprint="fp-1", operation=op
    ).kind == "in_flight"
    # 3. first request completes with a real result_ref
    svc.complete(key=key, operation=op, result_ref="refund-42")
    # 4. third request after completion -> completed with the stored result
    final = svc.check_or_create(
        key=key, scope="refunds", request_fingerprint="fp-1", operation=op
    )
    assert final.kind == "completed"
    assert final.result_ref == "refund-42"


# ---------------------------------------------------------------------------
# The six idempotent operations are all enforced / accepted
# ---------------------------------------------------------------------------


def test_all_six_operations_are_accepted() -> None:
    """All six IdempotentOperation values are accepted without error."""
    svc = _service()
    ops = list(IdempotentOperation)
    assert len(ops) == 6
    for op in ops:
        result = svc.check_or_create(
            key=f"key-{op.value}",
            scope="payments",
            request_fingerprint="fp-xyz",
            operation=op,
        )
        assert result.kind == "new"


def test_interface_never_bypasses_an_operation() -> None:
    """Calling check_or_create must always require an IdempotentOperation;
    omitting it is a TypeError — the interface can't be bypassed for the six
    operations. Also, ``operation`` is always passed; the enum is closed."""
    svc = _service()
    with pytest.raises(TypeError):
        # operation is a required keyword-only argument on the silver interface.
        svc.check_or_create(key="k", scope="s", request_fingerprint="f")  # type: ignore[call-arg]

    # The six-member enum is the exhaustive, closed set of operations.
    assert {
        op.value
        for op in IdempotentOperation
    } == {
        "create_payment",
        "initiate_checkout",
        "capture",
        "refund",
        "cancel",
        "webhook_processing",
    }


def test_check_existing_returns_ref_when_completed() -> None:
    """check_existing returns the result_ref only once completed."""
    svc = _service()
    op = IdempotentOperation.REFUND
    # Nothing yet -> None
    assert svc.check_existing(key="key-abc", operation=op) is None

    svc.check_or_create(key="key-abc", scope="refunds", request_fingerprint="fp", operation=op)
    # Still in flight -> None
    assert svc.check_existing(key="key-abc", operation=op) is None

    svc.complete(key="key-abc", operation=op, result_ref="refund-7")
    # Completed -> the stored ref
    assert svc.check_existing(key="key-abc", operation=op) == "refund-7"


def test_completing_an_unknown_record_raises() -> None:
    """Guards against marking a fresh result over a key that was never checked."""
    svc = _service()
    with pytest.raises(KeyError):
        svc.complete(key="ghost", operation=IdempotentOperation.CAPTURE, result_ref="x")


def test_double_complete_raises() -> None:
    """A record can only transition in_flight -> completed once."""
    svc = _service()
    key, op = "key-double", IdempotentOperation.CANCEL
    svc.check_or_create(key=key, scope="payments", request_fingerprint="fp", operation=op)
    svc.complete(key=key, operation=op, result_ref="cancelled-1")
    with pytest.raises(ValueError):
        svc.complete(key=key, operation=op, result_ref="cancelled-2")


def test_result_kinds_are_exactly_three() -> None:
    """The contract exposes exactly three distinguishable outcomes."""
    svc = _service()
    kinds = set()
    key = "kinds"
    op = IdempotentOperation.WEBHOOK_PROCESSING

    kinds.add(svc.check_or_create(key=key, scope="webhooks", request_fingerprint="f", operation=op).kind)
    kinds.add(svc.check_or_create(key=key, scope="webhooks", request_fingerprint="f", operation=op).kind)
    svc.complete(key=key, operation=op, result_ref="evt-1")
    kinds.add(svc.check_or_create(key=key, scope="webhooks", request_fingerprint="f", operation=op).kind)

    assert kinds == {"new", "in_flight", "completed"}
