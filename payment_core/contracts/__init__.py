"""Payment core — shared contracts consumed by both gateways.

Anything both the FastAPI and the Django application need, which is not a domain
concept and not framework-specific, lives here so it exists exactly once
(``GLOBAL_RULES``: no duplicated logic between the two frameworks):

* :mod:`payment_core.contracts.api_v1` — the v1 response shapes, money encoding
  and route classification.
* :mod:`payment_core.contracts.http_errors` — the exception → HTTP status/code
  mapping, so both APIs answer a given failure identically.
* :mod:`payment_core.contracts.checkout` — the §65 trusted-order contract.

Still framework-free: importing this package pulls in no web framework, ORM or
provider SDK.
"""

from __future__ import annotations

from payment_core.contracts.api_v1 import (
    PUBLIC_PATH_PREFIXES,
    WEBHOOK_PATH_MARKER,
    category_for_path,
    is_public_path,
    money_to_dict,
    payment_to_dict,
    reconciliation_report_to_dict,
    refund_to_dict,
    webhook_ack_to_dict,
)
from payment_core.contracts.checkout import (
    PAYABLE_ORDER_STATUSES,
    OrderNotFoundError,
    OrderNotPayableError,
    OrderRepository,
    ProviderNotEnabledError,
    TrustedOrder,
)
from payment_core.contracts.http_errors import (
    ERROR_MAP,
    GENERIC_500,
    ErrorMapping,
    map_exception,
)

__all__ = [
    "ERROR_MAP",
    "GENERIC_500",
    "PAYABLE_ORDER_STATUSES",
    "PUBLIC_PATH_PREFIXES",
    "WEBHOOK_PATH_MARKER",
    "ErrorMapping",
    "OrderNotFoundError",
    "OrderNotPayableError",
    "OrderRepository",
    "ProviderNotEnabledError",
    "TrustedOrder",
    "category_for_path",
    "is_public_path",
    "map_exception",
    "money_to_dict",
    "payment_to_dict",
    "reconciliation_report_to_dict",
    "refund_to_dict",
    "webhook_ack_to_dict",
]
