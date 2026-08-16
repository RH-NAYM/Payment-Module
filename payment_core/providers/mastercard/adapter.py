"""Mastercard provider adapter — placeholder (no real logic).

Real logic (authentication, request signing, request/response mapping, status
mapping, webhook verification, error translation, retry & timeout policy)
belongs inside this adapter ONLY — never in business logic. See
docs/03_PROVIDER_ABSTRACTION.md for the adapter contract.
"""

from __future__ import annotations

from payment_core.ports import Capability
from payment_core.providers.base import BasePaymentProvider


class Mastercard(BasePaymentProvider):
    NAME = "mastercard"

    # TODO(Task 18): declare/populate SUPPORTED_CAPABILITIES. Adapters must
    # report a truthful subset; invoking an unsupported capability raises
    # NotSupportedError (see payment_core.ports.payment_provider).
    SUPPORTED_CAPABILITIES: frozenset[Capability] = frozenset()
