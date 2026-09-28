"""Django model field helpers that keep PostgreSQL type parity with the
SQLAlchemy side (docs/06_SCHEMA_PARITY.md).
"""

from django.db import models


class FixedCharField(models.CharField):
    """A fixed-length ``CHAR(n)`` column (Django has no native CHARField).

    Used for ISO-4217 currency codes so the column type matches the SQLAlchemy
    ``CHAR(3)`` on the FastAPI side.
    """

    def db_type(self, connection) -> str:
        return f"char({self.max_length})"
