"""HTTP error mapping for the FastAPI gateway (§38, Task 16).

The mapping table itself is **not** here: it lives in
:mod:`payment_core.contracts.http_errors`, because deciding which failure becomes
which status and which stable code is a property of the API contract, not of
FastAPI. Both gateways import the same table so they cannot answer the same
failure differently.

This module is the thin re-export the rest of the FastAPI app imports from.
"""

from __future__ import annotations

from payment_core.contracts.checkout import ProviderNotEnabledError
from payment_core.contracts.http_errors import (
    ERROR_MAP,
    GENERIC_500,
    ErrorMapping,
    map_exception,
)

__all__ = [
    "ERROR_MAP",
    "GENERIC_500",
    "ErrorMapping",
    "ProviderNotEnabledError",
    "map_exception",
]
