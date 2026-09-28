"""SQLAlchemy declarative base + shared conventions.

Naming conventions keep index/constraint names deterministic and consistent, so
schema-parity checks (docs/06_SCHEMA_PARITY.md) can reason about structure.
"""

from __future__ import annotations

import uuid

from sqlalchemy import MetaData
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import DeclarativeBase, mapped_column


class Base(DeclarativeBase):
    """Declarative base for all gateway ORM models."""

    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            # NOTE: no "ck" scheme — every CheckConstraint here is given an
            # explicit `ck_<table>_...` name, and SQLAlchemy's convention would
            # otherwise double-prefix it (ck_table_ck_...).
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )


def uuid_pk():
    """A Postgres-native UUID primary key with an app-side default."""
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
