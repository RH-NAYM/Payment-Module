"""SQLAlchemy engine/session wiring for the FastAPI gateway (Task 10).

``DATABASE_URL`` wins (matching ``alembic/env.py``); otherwise a dev default
that mirrors ``alembic.ini`` is used. A fresh :class:`Session` per operation
and a PEP 249 ``raw_connection`` factory are both exposed so the repositories
and the ``PostgresIdempotencyService`` can share one database.
"""

from __future__ import annotations

import os

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

DEFAULT_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql+psycopg2://gateway:gateway@localhost:5432/payment_gateway",
)


def create_session_factory(url: str | None = None) -> sessionmaker[Session]:
    """Build a ``sessionmaker`` bound to the resolved database URL."""
    engine = create_engine(url or DEFAULT_URL, pool_pre_ping=True, future=True)
    return sessionmaker(bind=engine, class_=Session, autoflush=False, expire_on_commit=False)


#: Default session factory for the application (configurable via DATABASE_URL).
session_factory = create_session_factory()


def raw_connection_factory():
    """Return a zero-arg callable yielding a PEP 249 connection.

    Suitable for ``PostgresIdempotencyService`` so it shares the same engine
    as the repositories. Uses SQLAlchemy's ``raw_connection()`` so no extra
    driver import is needed here.
    """
    engine = session_factory.kw["bind"]
    return engine.raw_connection
