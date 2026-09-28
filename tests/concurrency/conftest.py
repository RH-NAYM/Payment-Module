"""Test fixtures for the Task 10 concurrency suite.

The two required acceptance tests — (1) N concurrent identical payment creations
with the same idempotency key produce exactly one payment, and (2) concurrent
state-transition attempts on the same payment serialize correctly — must run
against **real PostgreSQL** to be meaningful (Section 11/12, Task 07/10). A
docker-backed ``testcontainers.PostgresContainer`` is used when available;
otherwise the suite falls back to a real PostgreSQL pointed at by
``TEST_DATABASE_URL`` (or ``DATABASE_URL``). If neither is available the tests
``pytest.skip`` with an actionable message (see ``tests/concurrency/README.md``).

The repository stack exercised here is the framework-independent one:

* SQLAlchemy schema from ``fastapi_gateway.app.infrastructure.db.models``
  (Task 09), created with ``Base.metadata.create_all`` — a fast, schema-faithful
  equivalent of the Alembic migration.
* ``SqlAlchemyUnitOfWork`` + the SQLAlchemy repositories (Task 10) — the
  reference implementations of ``payment_core.ports.repositories``.
* ``PostgresIdempotencyService`` (Task 10) driving the unique constraint on
  ``idempotency_records(tenant_id, idem_key, operation)``.
* The shared workflows ``create_payment_idempotently`` /
  ``execute_state_transition`` from ``payment_core.services.repository_workflows``,
  which both frameworks drive identically.

The Django-side repositories satisfy the *same* ports (verified by
``test_repository_contract.py``) and are deliberately not re-tested against a
second cluster here — the logic under test is the shared, framework-agnostic
core, not the thin ORM mapper.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timezone
from typing import Optional
from uuid import uuid4

import pytest

# ---------------------------------------------------------------------------
# Backend resolution (env URL -> Testcontainers -> skip)
# ---------------------------------------------------------------------------


@dataclass
class DbBackend:
    """A real PostgreSQL endpoint plus an optional stop callable."""

    url: str
    stop: Callable[[], None] | None = None


def _from_env() -> DbBackend | None:
    url = os.environ.get("TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")
    return DbBackend(url) if url else None


def _from_testcontainers() -> DbBackend | None:
    try:
        from testcontainers.postgres import PostgresContainer
    except Exception:  # testcontainers not installed
        return None
    try:
        container = PostgresContainer("postgres:15-alpine", driver="psycopg2")
        container.start()
        return DbBackend(container.get_connection_url(), stop=container.stop)
    except Exception:
        return None


_BACKEND: DbBackend | None = None
_BACKEND_RESOLVED = False
_BACKEND_WE_OWN = False


def _get_backend() -> DbBackend | None:
    """Resolve the database backend exactly once (lazy) and cache it."""
    global _BACKEND, _BACKEND_RESOLVED, _BACKEND_WE_OWN
    if not _BACKEND_RESOLVED:
        _BACKEND_RESOLVED = True
        _BACKEND = _from_env()
        _BACKEND_WE_OWN = False
        if _BACKEND is None:
            _BACKEND = _from_testcontainers()
            _BACKEND_WE_OWN = _BACKEND is not None
    return _BACKEND


@pytest.fixture(scope="session", autouse=True)
def _teardown_owned_backend():
    """Stop a separately-started Testcontainers DB at the end of the session."""
    yield
    global _BACKEND, _BACKEND_WE_OWN
    if _BACKEND_WE_OWN and _BACKEND is not None:
        # Best-effort: a container that already died must not fail the test session.
        with contextlib.suppress(Exception):
            _BACKEND.stop()
        _BACKEND = None
        _BACKEND_WE_OWN = False


# ---------------------------------------------------------------------------
# Database / repository fixtures
# ---------------------------------------------------------------------------


@dataclass
class DbEnv:
    """Bundled handles used by the concurrency tests."""

    url: str
    engine: object
    session_factory: object
    raw_connect: Callable[[], object]  # PEP 249 connection factory
    tenant_id: object


@pytest.fixture
def db():
    """A throwaway schema on a real PostgreSQL + one tenant row.

    Returns a :class:`DbEnv` with an engine, a ``sessionmaker``, a PEP 249
    ``raw_connection`` factory (for ``PostgresIdempotencyService``) and the
    tenant id used as the idempotency/tenant scope for the test.
    """
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session, sessionmaker

    import fastapi_gateway.app.infrastructure.db.models as _models
    from fastapi_gateway.app.infrastructure.db.base import Base
    from fastapi_gateway.app.infrastructure.db.models import Currency, Tenant

    backend = _get_backend()
    if backend is None:
        pytest.skip(
            "Real PostgreSQL required for concurrency tests. Install testcontainers "
            "(+ Docker), or point TEST_DATABASE_URL / DATABASE_URL at a running "
            "PostgreSQL. See tests/concurrency/README.md."
        )

    engine = create_engine(backend.url, future=True, pool_pre_ping=True)
    Base.metadata.create_all(engine)

    session_factory = sessionmaker(
        bind=engine, class_=Session, autoflush=False, expire_on_commit=False
    )

    tenant_id = uuid4()
    now = datetime.now(UTC)
    session = session_factory()
    session.add(
        Currency(
            code="BDT",
            name="Bangladeshi Taka",
            precision=2,
            is_active=True,
        )
    )
    session.add(
        Tenant(
            id=tenant_id,
            name="Concurrency Test Merchant",
            code=f"ctst{uuid4().hex[:8]}",
            status="ACTIVE",
            created_at=now,
        )
    )
    session.commit()
    session.close()

    env = DbEnv(
        url=backend.url,
        engine=engine,
        session_factory=session_factory,
        raw_connect=engine.raw_connection,
        tenant_id=tenant_id,
    )
    yield env

    Base.metadata.drop_all(engine)
    engine.dispose()
