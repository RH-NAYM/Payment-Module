"""Generic banking adapter — skeleton (Task 18, §55).

Covers bank transfer, internet banking and bank-hosted mobile banking. Unlike the
named wallets and card acquirers, this one is deliberately **generic**: there is no
single "banking API" in Bangladesh or anywhere else. Each bank exposes its own
interface, many of them are batch or file-based rather than real-time, and some are
not APIs at all — a merchant is given a virtual account number and reconciles
against a statement.

That shape has one important consequence for the capability declaration below:

**This adapter does not declare ``REFUND``, ``CAPTURE``, ``AUTHORIZE`` or
``CANCEL``.** A completed bank transfer generally cannot be reversed through an
API; returning the money is a fresh outbound payment, often arranged manually. So
rather than declaring those capabilities and raising ``NotImplementedError``,
they are honestly reported as *unsupported* — ``provider.supports(Capability.REFUND)``
returns ``False`` and business logic routes around it, which is exactly what the
Task 06 capability discovery mechanism exists for.

This is the distinction Task 18 asks for: "not implemented yet" and "this channel
genuinely cannot do that" are different facts, and the capability set is where the
second one is recorded.

**No specific bank's documentation or credentials are available in this
environment**, so every declared capability raises :exc:`NotImplementedError`
carrying ``TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)``. No endpoint,
authentication scheme, or file format is invented.

## Best-effort, UNVERIFIED expectations

Common patterns across bank integrations, offered as orientation rather than
specification:

* a merchant-authenticated API (often mutual TLS or IP-allowlisted basic auth)
  that initiates a transfer or issues a payment instruction;
* a redirect into the bank's own internet-banking login for payer authorization;
* **asynchronous, sometimes slow settlement** — hours or a next-business-day cycle
  rather than seconds. This is the most consequential difference from a wallet: the
  Task 13 reconciliation threshold for a banking payment must be measured in hours,
  not the default fifteen minutes, or every in-flight transfer looks stuck;
* reconciliation by **statement or settlement file** rather than a per-transaction
  query.

See ``docs/09_PROVIDER_INTEGRATION.md``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Mapping

from payment_core.money import Money
from payment_core.ports import Capability
from payment_core.providers.base import BasePaymentProvider
from payment_core.providers.config import (
    ProviderConfig,
    TimeoutPolicy,
    config_from_env,
)
from payment_core.services.retry_engine import RetryPolicy

__all__ = [
    "BankingProvider",
    "BankingProviderConfig",
    "BankTransferRequest",
    "SUGGESTED_RECONCILIATION_THRESHOLD",
    "Banking",
]

_TODO = "TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)"

#: Credential names a real bank integration will need. Values always come from the
#: environment or a secret store — never from source.
CREDENTIAL_NAMES: tuple[str, ...] = (
    "bank_code",
    "merchant_account",
    "api_key",
    "api_secret",
    "client_certificate_path",
    "webhook_secret",
)

#: Bank settlement is slow. A deployment routing bank transfers must raise the
#: Task 13 staleness threshold to something like this, or reconciliation will
#: "find" every perfectly healthy in-flight transfer.
SUGGESTED_RECONCILIATION_THRESHOLD = timedelta(hours=24)


def BankingProviderConfig(**overrides: object) -> ProviderConfig:
    """Build this adapter's configuration from the environment.

    Reads ``BANKING_BASE_URL``, ``BANKING_ENVIRONMENT`` and one variable per
    credential name. Nothing is defaulted to a guess.
    """
    config = config_from_env(
        "banking",
        required_credentials=("bank_code", "merchant_account"),
        credential_names=CREDENTIAL_NAMES,
        # Bank endpoints are often slower than wallet or card APIs, so the read
        # timeout is the longest of the adapters here — still bounded and finite.
        timeouts=TimeoutPolicy(connect_seconds=10.0, read_seconds=45.0),
        # Bank operations are frequently non-idempotent and slow. A tight retry
        # loop against a transfer instruction risks duplicating a payment, so the
        # budget is deliberately minimal and the real integration must supply a
        # provider idempotency key before this is widened.
        retry_policy=RetryPolicy(max_attempts=2, base_delay_seconds=2.0),
    )
    for key, value in overrides.items():
        config = config.__class__(**{**config.__dict__, key: value})
    return config


@dataclass(frozen=True)
class BankTransferRequest:
    """Input for a bank transfer / internet-banking payment. **UNVERIFIED shape.**

    Note there is no account-number field for the *payer*: in a redirect flow the
    payer authenticates with their own bank and we never learn their account
    details. Where a bank integration does return payer account information, only a
    masked form may be stored — the same principle the card adapters apply.
    """

    amount: Money
    reference: str
    #: Where the payer returns after authorizing in internet banking.
    return_url: str | None = None
    #: The merchant's own settlement account identifier, not the payer's.
    settlement_account: str | None = None
    meta: Mapping[str, str] = field(default_factory=dict)


class BankingProvider(BasePaymentProvider):
    """Generic bank-channel adapter.

    The capability set is deliberately **narrower** than the wallet and card
    adapters, and that narrowness is a truthful statement about the channel rather
    than an omission — see the module docstring.
    """

    NAME = "banking"

    SUPPORTED_CAPABILITIES: frozenset[Capability] = frozenset(
        {
            Capability.AUTHENTICATE,
            Capability.CREATE_PAYMENT,
            Capability.INITIATE_CHECKOUT,
            Capability.GET_PAYMENT,
            Capability.VERIFY_PAYMENT,
            Capability.WEBHOOK_VERIFICATION,
            Capability.WEBHOOK_PARSING,
            Capability.RECONCILIATION,
            # Deliberately ABSENT — a bank transfer cannot generally be reversed,
            # captured, authorized-then-captured, or cancelled through an API:
            #   Capability.AUTHORIZE, Capability.CAPTURE,
            #   Capability.CANCEL,    Capability.REFUND, Capability.GET_REFUND
            # Business logic checks supports() and routes around them, which is why
            # reporting this honestly is better than raising NotImplementedError.
        }
    )

    def __init__(
        self, config: ProviderConfig | None = None, http_client: object = None
    ) -> None:
        """
        :param config: this adapter's configuration. Defaults to the environment.
        :param http_client: the **shared** async HTTP client (§35), injected so every
            provider shares one pool, one set of bounded timeouts, and one breaker.
        """
        super().__init__()
        self.config = config or BankingProviderConfig()
        self.http = http_client

    # ------------------------------------------------------------------
    def ensure_configured(self) -> None:
        """Validate configuration. The first thing a real implementation calls."""
        self.config.validate()

    def authenticate(self, credentials: object) -> None:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the bank's authentication scheme. Bank channels commonly use mutual
        TLS with an issued client certificate, or IP-allowlisted credentials — which
        means the *deployment* (certificate provisioning, source IPs) is part of the
        integration, not just the code.
        """
        self.require_supported(Capability.AUTHENTICATE)
        raise NotImplementedError(
            f"{_TODO}: bank authentication scheme (mutual TLS client certificate, "
            "IP-allowlisted credentials, or signed requests) and the deployment "
            "requirements that come with it."
        )

    def create_payment(self, request: object) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the payment-instruction endpoint and message format, and crucially
        whether the instruction is **idempotent**. Without a provider-side
        idempotency key, a retried transfer instruction can move money twice — which
        is why this adapter's retry budget is set to the minimum until that is known.
        """
        self.require_supported(Capability.CREATE_PAYMENT)
        raise NotImplementedError(
            f"{_TODO}: bank payment-instruction endpoint, message format, and its "
            "idempotency mechanism. A retried transfer without one can duplicate a "
            "payment."
        )

    def initiate_checkout(self, request: object) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: whether the bank offers an internet-banking redirect, and what it
        returns.
        """
        self.require_supported(Capability.INITIATE_CHECKOUT)
        raise NotImplementedError(
            f"{_TODO}: bank internet-banking redirect flow and its response shape."
        )

    def get_payment(self, provider_payment_id: str) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the status-inquiry interface, and whether one exists at all in
        real time. Some bank channels offer no synchronous status query — settlement
        is only visible on the next statement. If that is the case here, the
        reconciliation path must be file-based and the staleness threshold raised to
        :data:`SUGGESTED_RECONCILIATION_THRESHOLD` or beyond.
        """
        self.require_supported(Capability.GET_PAYMENT)
        raise NotImplementedError(
            f"{_TODO}: bank status-inquiry interface, or confirmation that none "
            "exists and reconciliation must be statement-based."
        )

    def verify_payment(self, provider_payment_id: str) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        The webhook pipeline's authority. Must be a fresh server-to-server inquiry,
        never a re-read of the notification.
        """
        self.require_supported(Capability.VERIFY_PAYMENT)
        raise NotImplementedError(
            f"{_TODO}: bank server-to-server verification inquiry."
        )

    def verify_webhook(
        self, *, payload: object, signature: str, timestamp: str
    ) -> bool:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Raises rather than returning ``True``, which would accept forged
        notifications. Task 12's pipeline treats the raised error as a rejection, so
        this fails closed.

        Many bank channels do not push webhooks at all and expect polling or file
        collection instead; if that is the case, ``WEBHOOK_VERIFICATION`` and
        ``WEBHOOK_PARSING`` should be removed from the capability set rather than
        left declared.
        """
        self.require_supported(Capability.WEBHOOK_VERIFICATION)
        raise NotImplementedError(
            f"{_TODO}: bank notification signature scheme, or confirmation that the "
            "channel does not push notifications at all (in which case the webhook "
            "capabilities must be removed from this adapter)."
        )

    def parse_webhook(self, payload: object) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the notification envelope and the field carrying a unique event id
        for replay protection.
        """
        self.require_supported(Capability.WEBHOOK_PARSING)
        raise NotImplementedError(
            f"{_TODO}: bank notification envelope and its unique event id field."
        )

    def reconcile_transaction(self, provider_transaction_id: str) -> object:
        """TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)

        Unknown: the statement or settlement-file format, its delivery mechanism
        (SFTP, portal download, API), and its cycle. This is likely to be the
        *primary* reconciliation path for a bank channel rather than a fallback.
        """
        self.require_supported(Capability.RECONCILIATION)
        raise NotImplementedError(
            f"{_TODO}: bank statement/settlement file format, delivery mechanism and "
            "cycle, including its amount and status fields."
        )


#: Backward-compatible alias from the Task 06 skeleton.
Banking = BankingProvider
