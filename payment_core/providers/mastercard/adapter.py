"""Mastercard card adapter — PCI-aware skeleton (Task 18, §26, §55).

Two things are true of this module at once, and both matter:

1. **No Mastercard acquirer documentation or sandbox credentials are available here**,
   so no endpoint, authentication scheme or message format is implemented or
   guessed. Every capability raises :exc:`NotImplementedError` carrying
   ``TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)``.
2. **The PCI-aware architecture (§26) *is* implemented**, because it is
   architectural rather than protocol-dependent — and because it determines what
   this system is ever capable of holding.

## The card architecture (implemented, not deferred)

The payer never sends card data here. :meth:`initiate_checkout` is designed to
return a :class:`~payment_core.providers.cards.HostedCheckoutSession` — a redirect
to the acquirer's own page — and what comes back is a
:class:`~payment_core.providers.cards.CardTokenReference`: a provider token, the
brand, the last four digits, and an expiry. That is the entire storable field set,
fixed at the type level.

Every inbound payload this adapter accepts is passed through
:func:`~payment_core.providers.cards.assert_no_card_data` first, so a provider or a
misconfigured client that sends us a PAN or a CVV is **rejected at the boundary**
rather than having the field quietly dropped. Dropping it would hide a broken
integration; raising fixes it at the source.

There is no code path in this adapter — or anywhere in ``payment_core``, or in
either gateway's schema — that accepts, stores, logs, or transmits a PAN, a
CVV/CVC, a PIN, or magnetic-stripe data. ``payment_core/tests/providers/test_real_provider_adapters.py``
asserts this against the source of every module in the package.

## Compliance language

Staying outside PCI scope by never receiving card data is a *technical* property of
this design. It is **not** a claim of PCI DSS compliance, of Mastercard certification,
or of any regulatory approval; those require assessment of the entire environment
by a qualified assessor. See ``GLOBAL_RULES.md``.

## Note on what a real integration looks like

A merchant does not integrate with Mastercard directly: card acceptance goes through
an acquiring bank or a payment service provider that is certified on the network.
So the "Mastercard adapter" in a real deployment is an adapter for *an acquirer's*
API, and its endpoints, authentication and message format come from that acquirer,
not from the network. This is recorded here because it changes what a developer
should go looking for: an acquirer contract, not a public network API.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from payment_core.domain import Payment
from payment_core.money import Money
from payment_core.ports import Capability
from payment_core.providers.base import BasePaymentProvider
from payment_core.providers.cards import (
    CardBrand,
    CardTokenReference,
    HostedCheckoutSession,
    assert_no_card_data,
)
from payment_core.providers.config import (
    ProviderConfig,
    TimeoutPolicy,
    config_from_env,
)
from payment_core.services.retry_engine import RetryPolicy

__all__ = [
    "MastercardProvider",
    "MastercardProviderConfig",
    "MastercardProviderCheckoutRequest",
    "Mastercard",
]

_TODO = "TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)"

#: Credential names a real acquirer integration will need. Values always come from
#: the environment or a secret store — never from source.
CREDENTIAL_NAMES: tuple[str, ...] = (
    "acquirer_merchant_id",
    "api_key",
    "api_secret",
    "webhook_secret",
)

#: The brand this adapter routes. Display and routing metadata only — never
#: derived from a PAN, because no PAN is ever present.
BRAND = CardBrand.MASTERCARD


def MastercardProviderConfig(**overrides: object) -> ProviderConfig:
    """Build this adapter's configuration from the environment.

    Reads ``MASTERCARD_BASE_URL``, ``MASTERCARD_ENVIRONMENT`` and one variable per
    credential name. Nothing is defaulted to a guess.
    """
    config = config_from_env(
        "mastercard",
        required_credentials=("acquirer_merchant_id", "api_key", "api_secret"),
        credential_names=CREDENTIAL_NAMES,
        # Card authorization is synchronous and fast; a long read timeout here
        # would hold a connection while the payer has already given up. Bounded
        # either way — never infinite.
        timeouts=TimeoutPolicy(connect_seconds=5.0, read_seconds=15.0),
        retry_policy=RetryPolicy(max_attempts=2, base_delay_seconds=0.5),
    )
    for key, value in overrides.items():
        config = config.__class__(**{**config.__dict__, key: value})
    return config


@dataclass(frozen=True)
class MastercardProviderCheckoutRequest:
    """Input for a hosted card checkout. **UNVERIFIED shape.**

    Note what this cannot express: there is no card number, expiry-with-PAN, or
    security-code field, and there is nowhere to add one. The payer enters those on
    the acquirer's page. ``meta`` is validated on construction to carry no
    cardholder fields, so it cannot be used as a back door.
    """

    amount: Money
    order_reference: str
    return_url: str
    cancel_url: str | None = None
    #: An existing token, to charge a saved card without a new checkout.
    token: str | None = None
    meta: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # The boundary check, on the way in.
        assert_no_card_data(self.meta)


class MastercardProvider(BasePaymentProvider):
    """Mastercard adapter: capability declaration + PCI-aware shape, protocol unimplemented."""

    NAME = "mastercard"

    SUPPORTED_CAPABILITIES: frozenset[Capability] = frozenset(
        {
        Capability.AUTHENTICATE,
        Capability.CREATE_PAYMENT,
        Capability.INITIATE_CHECKOUT,
        Capability.GET_PAYMENT,
        Capability.VERIFY_PAYMENT,
        Capability.AUTHORIZE,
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
        :param http_client: the **shared** async HTTP client (§35), injected so every
            provider shares one pool, one set of bounded timeouts, and one breaker.
        """
        super().__init__()
        self.config = config or MastercardProviderConfig()
        self.http = http_client

    # ------------------------------------------------------------------
    # PCI-aware helpers (implemented — architecture, not protocol)
    # ------------------------------------------------------------------
    @staticmethod
    def token_reference(
        *,
        token: str,
        last_four: str | None = None,
        expiry_month: int | None = None,
        expiry_year: int | None = None,
        provider_transaction_id: str | None = None,
        metadata: Mapping[str, str] | None = None,
    ) -> CardTokenReference:
        """Build the only card record this system keeps.

        Implemented now, ahead of the protocol, because it is the architectural
        guarantee: the return type has no field for a PAN or a CVV, so once the real
        integration is written it will have nowhere to put one even by accident.
        """
        if metadata is not None:
            assert_no_card_data(metadata)
        return CardTokenReference(
            provider=MastercardProvider.NAME,
            token=token,
            brand=BRAND,
            last_four=last_four,
            expiry_month=expiry_month,
            expiry_year=expiry_year,
            provider_transaction_id=provider_transaction_id,
            metadata=metadata,
        )

    @staticmethod
    def reject_card_data(payload: object) -> None:
        """Refuse any inbound payload carrying cardholder data.

        Called on every inbound payload — tokenization callback, webhook body — so a
        provider or client sending card data fails loudly here instead of having it
        persisted. A hard failure, not a redaction: the integration is wrong and
        must be fixed at the source.
        """
        assert_no_card_data(payload)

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

        Unknown: the acquirer's authentication scheme. Acquirers differ widely —
        mutual TLS with a client certificate, an OAuth2 client-credentials grant, or
        request signing with a shared secret are all common, and they are not
        interchangeable.
        """
        self.require_supported(Capability.AUTHENTICATE)
        raise NotImplementedError(
            f"{_TODO}: Mastercard acquirer authentication scheme (mutual TLS, OAuth2 "
            "client credentials, or request signing) and its credential material."
        )

    # ------------------------------------------------------------------
    # CREATE_PAYMENT / INITIATE_CHECKOUT (the §26 hosted flow)
    # ------------------------------------------------------------------
    def create_payment(self, request: object) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the authorization request endpoint and message format.
        """
        self.require_supported(Capability.CREATE_PAYMENT)
        raise NotImplementedError(
            f"{_TODO}: Mastercard acquirer authorization endpoint and message format."
        )

    def initiate_checkout(self, request: object) -> HostedCheckoutSession:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        The §26 flow: this must return a redirect to the **acquirer's** hosted page,
        so the payer's card details go there and never here.

        Unknown: the session-creation endpoint, and which response field carries the
        redirect URL and the session id. The *shape* of the answer is already fixed
        by :class:`HostedCheckoutSession`, so implementing this is a mapping job —
        and there is no variant of it that routes card data through us.
        """
        self.require_supported(Capability.INITIATE_CHECKOUT)
        self.config.validate()
        if request is not None:
            self.reject_card_data(getattr(request, "meta", None))
        raise NotImplementedError(
            f"{_TODO}: Mastercard hosted-checkout session endpoint and the response "
            "fields carrying the redirect URL and session id. The hosted flow itself "
            "is mandatory: card data must never reach this system."
        )

    # ------------------------------------------------------------------
    # GET_PAYMENT / VERIFY_PAYMENT
    # ------------------------------------------------------------------
    def get_payment(self, provider_payment_id: str) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the transaction-inquiry endpoint and the acquirer's response-code
        vocabulary, which is what must be mapped onto the Task 04 state machine.
        """
        self.require_supported(Capability.GET_PAYMENT)
        raise NotImplementedError(
            f"{_TODO}: Mastercard transaction inquiry endpoint and the mapping from "
            "acquirer response codes onto payment_core PaymentStatus."
        )

    def verify_payment(self, provider_payment_id: str) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        The webhook pipeline's authority. Must be a fresh server-to-server inquiry.
        """
        self.require_supported(Capability.VERIFY_PAYMENT)
        raise NotImplementedError(
            f"{_TODO}: Mastercard server-to-server verification inquiry."
        )

    # ------------------------------------------------------------------
    # AUTHORIZE / CAPTURE / CANCEL
    # ------------------------------------------------------------------
    def authorize(self, payment: Payment, amount: Money | None = None) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Cards genuinely separate authorization from capture, which is why this
        adapter declares ``AUTHORIZE`` where the wallet adapters do not.

        Unknown: the endpoint, and how long an authorization hold remains valid —
        the latter matters to the state machine, because an expired hold must become
        ``EXPIRED`` rather than being captured.
        """
        self.require_supported(Capability.AUTHORIZE)
        raise NotImplementedError(
            f"{_TODO}: Mastercard authorization endpoint and the hold validity period."
        )

    def capture(self, payment: Payment, amount: Money | None = None) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the capture endpoint, partial-capture support, and the idempotency
        mechanism — without which a retried capture could charge twice.
        """
        self.require_supported(Capability.CAPTURE)
        raise NotImplementedError(
            f"{_TODO}: Mastercard capture endpoint, partial-capture support, and its "
            "idempotency mechanism."
        )

    def cancel(self, payment: Payment) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the void endpoint and the cut-off after which a void becomes a
        refund instead.
        """
        self.require_supported(Capability.CANCEL)
        raise NotImplementedError(
            f"{_TODO}: Mastercard void endpoint and the void-versus-refund cut-off."
        )

    # ------------------------------------------------------------------
    # REFUND / GET_REFUND
    # ------------------------------------------------------------------
    def refund(self, payment: Payment, amount: Money) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the refund endpoint and its idempotency mechanism. The local
        ceiling rule (Task 14) applies regardless and runs before this is called.
        """
        self.require_supported(Capability.REFUND)
        raise NotImplementedError(
            f"{_TODO}: Mastercard refund endpoint, partial-refund support, and refund "
            "idempotency."
        )

    def get_refund(self, provider_refund_id: str) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)"""
        self.require_supported(Capability.GET_REFUND)
        raise NotImplementedError(
            f"{_TODO}: Mastercard refund inquiry endpoint."
        )

    # ------------------------------------------------------------------
    # WEBHOOKS
    # ------------------------------------------------------------------
    def verify_webhook(
        self, *, payload: object, signature: str, timestamp: str
    ) -> bool:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Raises rather than returning ``False``, and certainly rather than ``True``:
        a stub returning ``True`` would accept forged notifications. Task 12's
        pipeline treats the raised error as a rejection, so this fails closed.

        Card data is refused here too, before any verification is attempted — an
        acquirer that includes a PAN in a webhook is a problem to fix, not to
        redact.
        """
        self.require_supported(Capability.WEBHOOK_VERIFICATION)
        self.reject_card_data(payload)
        raise NotImplementedError(
            f"{_TODO}: Mastercard acquirer webhook signature scheme. Returning True "
            "here would accept forged webhooks, so this fails closed instead."
        )

    def parse_webhook(self, payload: object) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the event envelope and the field carrying the unique event id that
        replay protection depends on.
        """
        self.require_supported(Capability.WEBHOOK_PARSING)
        self.reject_card_data(payload)
        raise NotImplementedError(
            f"{_TODO}: Mastercard acquirer webhook envelope and its unique event id "
            "field."
        )

    # ------------------------------------------------------------------
    # RECONCILIATION
    # ------------------------------------------------------------------
    def reconcile_transaction(self, provider_transaction_id: str) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: card reconciliation is usually a settlement *file* rather than a
        per-transaction query, and its format is acquirer-specific.
        """
        self.require_supported(Capability.RECONCILIATION)
        raise NotImplementedError(
            f"{_TODO}: Mastercard settlement/reconciliation interface (file format or "
            "query endpoint) and its amount and status fields."
        )


#: Backward-compatible alias from the Task 06 skeleton.
Mastercard = MastercardProvider
