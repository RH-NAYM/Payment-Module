"""PostgreSQL-backed :class:`IdempotencyService` (Task 10).

The authoritative source of truth for idempotency is PostgreSQL (GLOBAL_RULES:
Redis is never the financial source of truth). This backend is the real
implementation of the interface defined in ``payment_core.services.idempotency``.

Concurrency story
-----------------
A **unique constraint** on ``idempotency_records(tenant_id, idem_key,
operation)`` (from the Task 09 schema) is what actually serializes concurrent
identical requests:

* ``check_or_create`` does ``INSERT ... ON CONFLICT (tenant_id, idem_key,
  operation) DO NOTHING RETURNING id``.
  - If a row is returned, **this** request owns the key → ``kind="new"``.
  - If no row is returned, a concurrent request won. The conflicting
    ``INSERT`` blocked on the unique index until that winner committed, so a
    follow-up ``SELECT ... FOR UPDATE`` reads the **committed** row: it is
    either ``COMPLETED`` (return the stored result) or ``IN_PROGRESS``
    (return ``"in_flight"``). No two callers can ever both observe ``new``.

Framework-freedom
-----------------
This module imports no ORM and no web framework. It talks to PostgreSQL only
through a **PEP 249 (DB-API 2.0)** connection supplied by the caller
(psycopg2 / SQLAlchemy ``raw_connection()`` / Django ``connection.connection``
all satisfy it), so the same backend is usable from the FastAPI and Django
sides and from the concurrency tests. SQL is written against the Task 09
logical schema.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, TypeAlias
from uuid import UUID, uuid4

from payment_core.services.idempotency import IdempotencyResult, IdempotencyService
from payment_core.services.idempotent_operations import IdempotentOperation

#: A PEP 249 database connection (``psycopg2``/``psycopg`` and equivalents).
#:
#: ``Any`` for the same reason as ``ports.repositories.Txn``: this module implements
#: the PostgreSQL backend but still lives inside ``payment_core``, which must not
#: import a driver (docs/DEPENDENCY_RULES.md). The connection is supplied by the
#: gateway that owns the driver, and only PEP 249 methods (``cursor``, ``commit``,
#: ``close``) are ever called on it.
DbConnection: TypeAlias = Any

__all__ = ["DbConnection", "PostgresIdempotencyService"]

# Column names follow the Task 09 schema (fastapi_gateway/django_gateway parity).
#
# ruff's S608 (SQL built by string formatting) is suppressed on each statement below.
# The only interpolated values are `_TABLE` and `_COLS`, module constants defined here
# and never derived from input; every caller-supplied value goes through a `%s`
# placeholder and is bound by the driver. Adding an interpolated value to one of these
# statements would make the suppression wrong, so keep new values as placeholders.
_TABLE = "idempotency_records"
_COLS = "id, tenant_id, idem_key, operation, scope, fingerprint, state, created_at"

_INSERT_SQL = f"""
    INSERT INTO {_TABLE} ({_COLS})
    VALUES (%s, %s, %s, %s, %s, %s, 'IN_PROGRESS', %s)
    ON CONFLICT (tenant_id, idem_key, operation) DO NOTHING
    RETURNING id
"""  # noqa: S608

_SELECT_FOR_UPDATE_SQL = f"""
    SELECT state, result_ref FROM {_TABLE}
    WHERE tenant_id = %s AND idem_key = %s AND operation = %s
    FOR UPDATE
"""  # noqa: S608

_COMPLETE_SQL = f"""
    UPDATE {_TABLE}
    SET state = 'COMPLETED', result_ref = %s, entity_id = %s::uuid, completed_at = %s
    WHERE tenant_id = %s AND idem_key = %s AND operation = %s
      AND state = 'IN_PROGRESS'
"""  # noqa: S608

_SELECT_RESULT_SQL = f"""
    SELECT result_ref FROM {_TABLE}
    WHERE tenant_id = %s AND idem_key = %s AND operation = %s
      AND state = 'COMPLETED'
"""  # noqa: S608


class PostgresIdempotencyService(IdempotencyService):
    """Atomic, unique-constraint-backed idempotency backend for PostgreSQL.

    :param connect: zero-arg callable returning a :data:`DbConnection`. A fresh
        connection is opened per operation and closed afterwards, making the
        service safe to share across threads.
    :param tenant_id: the tenant (merchant) whose idempotency namespace this
        service instance owns. Keys are unique *per tenant*, which is the
        Task 15 isolation boundary.
    """

    def __init__(
        self,
        connect: Callable[[], DbConnection],
        tenant_id: UUID,
    ) -> None:
        self._connect = connect
        self.tenant_id = tenant_id

    def check_or_create(
        self,
        *,
        key: str,
        scope: str,
        request_fingerprint: str,
        operation: IdempotentOperation,
    ) -> IdempotencyResult:
        conn = self._connect()
        try:
            cur = conn.cursor()
            now = datetime.now(UTC)
            cur.execute(
                _INSERT_SQL,
                (
                    str(uuid4()),
                    str(self.tenant_id),
                    key,
                    operation.value,
                    scope,
                    request_fingerprint,
                    now,
                ),
            )
            row = cur.fetchone()
            if row is not None:
                # We won the claim -> this is the first time the key is seen.
                conn.commit()
                return IdempotencyResult(kind="new")

            # A concurrent request owns the key. SELECT ... FOR UPDATE blocks
            # until that winner's transaction commits, so we observe the
            # committed outcome: completed (reuse result) or in_flight.
            cur.execute(
                _SELECT_FOR_UPDATE_SQL,
                (str(self.tenant_id), key, operation.value),
            )
            row = cur.fetchone()
            conn.commit()
            if row is not None and row[0] == "COMPLETED":
                return IdempotencyResult(kind="completed", result_ref=row[1])
            return IdempotencyResult(kind="in_flight")
        finally:
            conn.close()

    def check_existing(self, *, key: str, operation: IdempotentOperation) -> str | None:
        """Return the stored result_ref if ``(key, operation)`` is COMPLETED."""
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(
                _SELECT_RESULT_SQL,
                (str(self.tenant_id), key, operation.value),
            )
            row = cur.fetchone()
            conn.commit()
            return row[0] if row is not None else None
        finally:
            conn.close()

    def complete(
        self,
        *,
        key: str,
        operation: IdempotentOperation,
        result_ref: str,
    ) -> None:
        """Mark an IN_PROGRESS record COMPLETED with its result reference.

        Runs in the same durable transaction that produced the result (the
        caller is responsible for opening it), so a crash before this call
        leaves the record IN_PROGRESS (never a phantom COMPLETED).

        :raises ValueError: if no IN_PROGRESS record exists (unknown key, or
            the record was already completed — mirrors the in-memory fake's
            ``double-complete`` guard).
        """
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(
                _COMPLETE_SQL,
                (
                    result_ref,
                    result_ref,
                    datetime.now(UTC),
                    str(self.tenant_id),
                    key,
                    operation.value,
                ),
            )
            if cur.rowcount == 0:
                raise ValueError(
                    "Idempotency record is not IN_PROGRESS for "
                    f"operation={operation.value!r} key={key!r}; cannot mark "
                    "it completed (unknown key or already completed)."
                )
            conn.commit()
        finally:
            conn.close()
