"""Root pytest configuration.

Re-exports the FastAPI gateway's test harness so the cross-cutting suites under
``tests/`` (security, failure, cross-framework) can drive the real application
without each one rebuilding the wiring.

Imported rather than registered via ``pytest_plugins``: pytest also auto-loads
``fastapi_gateway/tests/conftest.py`` as a conftest for that directory, and
registering the same module as a plugin too makes pytest refuse to start.
"""
from __future__ import annotations

from fastapi_gateway.tests.conftest import harness  # noqa: F401  (a fixture)

__all__ = ["harness"]
