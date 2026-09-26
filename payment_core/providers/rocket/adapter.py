"""Rocket (Dutch-Bangla Bank) provider adapter — skeleton (Task 18, §55).

**No official Rocket (Dutch-Bangla Bank) API documentation or sandbox credentials are available in
this environment, so nothing about its wire protocol is implemented or guessed.**
Every capability method raises :exc:`NotImplementedError` carrying
``TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)``, naming exactly what a developer with
real credentials must supply. Per Task 18's non-negotiable rules, this adapter
never invents an endpoint, a signing scheme, or an authentication flow, and never
returns a fabricated success.

What *is* implemented here, because it does not depend on the provider's protocol:

* the adapter's identity and its truthful capability declaration, so the registry
  and the capability checks in business logic work today;
* its configuration model — the fields a real integration will need, all empty,
  with :exc:`ProviderNotConfiguredError` raised if the adapter is used unconfigured;
* request/response DTOs describing the *shape* a caller will hand over, marked
  unverified;
* its timeout and retry policy, so the safety properties are in place before the
  protocol is.

## What is known, and how reliably

Rocket is a bank-operated mobile financial service. Public technical detail is
    thinner than for the larger wallets, and merchant integration appears to be
    arranged per-merchant with the bank rather than through a self-service developer
    portal.

    That makes guessing *especially* inappropriate here: there may not be a single
    public API surface to guess at, and the real integration may differ per
    merchant agreement.

## Best-effort, UNVERIFIED expectations

The DTOs below model what public, non-authoritative sources suggest. They are a
starting point for a developer holding the real documentation, **not** a
specification:

    - a merchant authentication step (scheme unknown: bearer token or signed
      request);
    - a payment initiation call returning a provider reference;
    - a status query used by verification and reconciliation;
    - a refund call, which may be out-of-band (a support process rather than an
      API) — if so, ``REFUND`` must be removed from this adapter's declared
      capabilities rather than faked.

See ``docs/09_PROVIDER_INTEGRATION.md`` for the full list of what must be filled
in, and ``docs/03_PROVIDER_ABSTRACTION.md`` for the adapter contract.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from payment_core.domain import Payment
from payment_core.money import Money
from payment_core.ports import Capability
from payment_core.providers.base import BasePaymentProvider
from payment_core.providers.config import (
    ProviderConfig,
    TimeoutPolicy,
    config_from_env,
)
from payment_core.services.retry_engine import RetryPolicy

__all__ = ["RocketProvider", "RocketProviderConfig", "RocketProviderCreateRequest", "Rocket"]

_TODO = "TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)"

#: Credential names a real integration will need. Values always come from the
#: environment or a secret store — never from source.
CREDENTIAL_NAMES: tuple[str, ...] = ("merchant_id", "api_key", "api_secret",)


def RocketProviderConfig(**overrides: object) -> ProviderConfig:
    """Build this adapter's configuration from the environment.

    Reads ``ROCKET_BASE_URL``, ``ROCKET_ENVIRONMENT`` and one variable per
    credential name. Nothing is defaulted to a guess: with no environment set, the
    returned config reports itself unconfigured rather than half-working.
    """
    config = config_from_env(
        "rocket",
        required_credentials=("merchant_id", "api_key", "api_secret",),
        credential_names=CREDENTIAL_NAMES,
        # A mobile-wallet authorization can wait on the payer entering a PIN in
        # their wallet app, so the read timeout is longer than a card call's —
        # still bounded, never infinite.
        timeouts=TimeoutPolicy(connect_seconds=5.0, read_seconds=30.0),
        retry_policy=RetryPolicy(max_attempts=3, base_delay_seconds=1.0),
    )
    for key, value in overrides.items():
        config = config.__class__(**{**config.__dict__, key: value})
    return config


@dataclass(frozen=True)
class RocketProviderCreateRequest:
    """Input shape for a Rocket (Dutch-Bangla Bank) payment. **UNVERIFIED** — see the module docstring.

    Deliberately expressed in ``payment_core`` terms (:class:`Money`, plain ids)
    rather than in a guessed provider vocabulary, so that when the real field names
    are known only the mapping inside this adapter changes.
    """

    amount: Money
    merchant_invoice_number: str
    #: Where the payer returns after authorizing in the wallet.
    callback_url: str | None = None
    payer_reference: str | None = None
    #: Non-sensitive extras. A wallet flow never carries card data.
    meta: Mapping[str, str] = field(default_factory=dict)


class RocketProvider(BasePaymentProvider):
    """Rocket (Dutch-Bangla Bank) adapter. Capability-complete in *declaration*, unimplemented in *protocol*.

    The capability set below is what a Rocket (Dutch-Bangla Bank) integration is expected to offer. It
    is declared now so that business logic and the registry are already correct; the
    base class raises :exc:`NotImplementedError` for any declared capability whose
    method is not overridden, so nothing here can silently pretend to succeed.

    Should the real integration turn out **not** to support one of these (a wallet
    with no refund API, say), the correct fix is to remove it from this set — never
    to implement it with a fabricated call.
    """

    NAME = "rocket"

    SUPPORTED_CAPABILITIES: frozenset[Capability] = frozenset(
        {
        Capability.AUTHENTICATE,
        Capability.CREATE_PAYMENT,
        Capability.INITIATE_CHECKOUT,
        Capability.GET_PAYMENT,
        Capability.VERIFY_PAYMENT,
        Capability.CAPTURE,
        Capability.CANCEL,
        Capability.REFUND,
        Capability.GET_REFUND,
        Capability.WEBHOOK_VERIFICATION,
        Capability.WEBHOOK_PARSING,
        Capability.RECONCILIATION,
        }
    )

    def __init__(self, config: ProviderConfig | None = None, http_client: object = None) -> None:
        """
        :param config: this adapter's configuration. Defaults to the environment.
        :param http_client: the **shared** async HTTP client (§35). Injected rather
            than constructed here, so every provider shares one connection pool,
            one set of bounded timeouts, and one circuit breaker.
        """
        super().__init__()
        self.config = config or RocketProviderConfig()
        self.http = http_client

    def ensure_configured(self) -> None:
        """Validate configuration. The first thing a real implementation calls.

        Kept separate from the capability methods because an *unimplemented* method
        must report exactly that: raising a configuration error first would imply
        the call would otherwise have worked.
        """
        self.config.validate()

    # ------------------------------------------------------------------
    # AUTHENTICATE
    # ------------------------------------------------------------------
    def ensure_configured(self) -> None:
        """Validate configuration. The first thing a real implementation calls."""
        self.config.validate()

    def authenticate(self, credentials: object) -> None:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown and therefore not written: the token-grant endpoint path, the exact
        request body, the response field holding the token, the token's lifetime and
        refresh semantics, and which header subsequent calls must carry it in.

        A guess here would be worse than nothing: it would fail against the real
        sandbox in a way that looks like a credential problem.
        """
        self.require_supported(Capability.AUTHENTICATE)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) authentication flow (token grant endpoint, request "
            "and response shape, token lifetime, and the header carrying it) is not "
            "published in this environment and must not be guessed."
        )

    # ------------------------------------------------------------------
    # CREATE_PAYMENT / INITIATE_CHECKOUT
    # ------------------------------------------------------------------
    def create_payment(self, request: object) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the create endpoint, its request schema, and which response field
        carries the provider payment id.
        """
        self.require_supported(Capability.CREATE_PAYMENT)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) create-payment endpoint and request/response schema."
        )

    def initiate_checkout(self, request: object) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: whether checkout is a hosted redirect, a deep link into the wallet
        app, or both, and what the response carries.
        """
        self.require_supported(Capability.INITIATE_CHECKOUT)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) checkout initiation (hosted redirect vs. app deep "
            "link) and its response shape."
        )

    # ------------------------------------------------------------------
    # GET_PAYMENT / VERIFY_PAYMENT
    # ------------------------------------------------------------------
    def get_payment(self, provider_payment_id: str) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the status query endpoint and the provider's status vocabulary.

        This one matters beyond convenience: the reconciliation engine (Task 13) and
        the webhook pipeline (Task 12) both depend on it as the *authority* on what
        actually happened. Until it is implemented, this provider cannot be
        reconciled and its webhooks cannot be verified — which is exactly why the
        method raises rather than returning an optimistic guess.
        """
        self.require_supported(Capability.GET_PAYMENT)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) payment status query endpoint and the mapping from "
            "its status values onto payment_core PaymentStatus."
        )

    def verify_payment(self, provider_payment_id: str) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        The pipeline's source of truth. Must be a *fresh* server-to-server query,
        never a re-read of the webhook body.
        """
        self.require_supported(Capability.VERIFY_PAYMENT)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) server-to-server verification query. It must not be "
            "satisfied from a webhook payload."
        )

    # ------------------------------------------------------------------
    # CAPTURE / CANCEL
    # ------------------------------------------------------------------
    def capture(self, payment: Payment, amount: Money | None = None) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        ``capture`` maps to whatever finalization step the real flow uses.

        Unknown: the endpoint, whether partial capture is supported, and the
        idempotency mechanism. The last is critical: without knowing how the
        provider dedupes, a retried capture could charge twice, so Task 12's retry
        engine must be given a provider-specific idempotency key here.
        """
        self.require_supported(Capability.CAPTURE)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) capture/execute endpoint, partial-capture support, "
            "and its idempotency mechanism."
        )

    def cancel(self, payment: Payment) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the void endpoint and until what point a payment may be cancelled.
        """
        self.require_supported(Capability.CANCEL)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) cancel/void endpoint and the window in which it is "
            "permitted."
        )

    # ------------------------------------------------------------------
    # REFUND / GET_REFUND
    # ------------------------------------------------------------------
    def refund(self, payment: Payment, amount: Money) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the refund endpoint, whether partial refunds are supported, and how
        the provider dedupes a retried refund.

        The local ceiling rule (Task 14) applies regardless and is enforced before
        this method is ever called, so an unimplemented refund cannot lead to an
        over-refund — it simply cannot lead to a refund at all.
        """
        self.require_supported(Capability.REFUND)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) refund endpoint, partial-refund support, and refund "
            "idempotency."
        )

    def get_refund(self, provider_refund_id: str) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the refund status query and its status vocabulary.
        """
        self.require_supported(Capability.GET_REFUND)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) refund status query endpoint."
        )

    # ------------------------------------------------------------------
    # WEBHOOKS
    # ------------------------------------------------------------------
    def verify_webhook(
        self, *, payload: object, signature: str, timestamp: str
    ) -> bool:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown, and unguessable: the signature algorithm, the canonical string it
        covers, the header names, and the encoding of the digest.

        Note this returns ``bool`` in the port, which makes a wrong implementation
        especially dangerous — a stub returning ``True`` would accept forged
        webhooks. It therefore *raises* instead. Task 12's pipeline treats the
        raised error as a rejection, so an unimplemented verifier fails closed.
        """
        self.require_supported(Capability.WEBHOOK_VERIFICATION)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) webhook signature scheme (algorithm, canonical "
            "payload, header names, digest encoding). Returning True here would "
            "accept forged webhooks, so this fails closed instead."
        )

    def parse_webhook(self, payload: object) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the event envelope, the event-type vocabulary, and which field
        carries the event id that replay protection depends on.
        """
        self.require_supported(Capability.WEBHOOK_PARSING)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) webhook envelope, event-type vocabulary, and the "
            "field carrying the unique event id."
        )

    # ------------------------------------------------------------------
    # RECONCILIATION
    # ------------------------------------------------------------------
    def reconcile_transaction(self, provider_transaction_id: str) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: whether reconciliation is a per-transaction query, a settlement
        report file, or both.
        """
        self.require_supported(Capability.RECONCILIATION)
        raise NotImplementedError(
            f"{_TODO}: Rocket (Dutch-Bangla Bank) reconciliation interface (per-transaction query "
            "and/or settlement report), including its amount and status fields."
        )


#: Backward-compatible alias from the Task 06 skeleton.
Rocket = RocketProvider
