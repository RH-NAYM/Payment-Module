"""PCI-aware card architecture (§26, Task 18).

Implemented regardless of credential availability, because the *architecture* is
the point: it determines what this system is ever able to hold.

The rule
--------
**Card data never enters this system.** The payer enters their card on the
provider's hosted page or into the provider's client-side SDK, which returns a
token. Only that token reaches us. There is therefore no field anywhere in this
module — or in the domain, or in the database schema — for a PAN, a CVV, an expiry
plus PAN pair, or magnetic-stripe data. This is enforced structurally rather than
by policy: :class:`CardTokenReference` is a frozen dataclass with a fixed field
set, and :func:`assert_no_card_data` refuses any mapping that looks like it carries
card data.

What may be stored (§26)
------------------------
* the provider's **token** (useless without the provider),
* the provider's **transaction reference**,
* the card **brand** (Visa/Mastercard/…), for display and routing,
* the **last four digits** and a masked display form,
* the expiry **month and year** — permitted because, without a PAN, they identify
  nothing and are needed to warn a customer about an expiring saved card.

Deliberately absent, and never to be added: PAN, CVV/CVC/CVV2, track 1/2 data,
PIN, PIN block, full magnetic stripe, or any field that could be concatenated back
into one.

Compliance language
-------------------
This is a *technically* PCI-aware design: by never receiving card data, the system
stays outside the scope that would otherwise apply. That is an architectural
property, **not** a compliance claim. Nothing here asserts PCI DSS compliance,
provider certification, or any regulatory approval; achieving compliance requires
an audit of the whole environment by a qualified assessor, which no code can
deliver.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Mapping

__all__ = [
    "CardBrand",
    "CardTokenReference",
    "HostedCheckoutSession",
    "CardDataRejected",
    "FORBIDDEN_CARD_FIELDS",
    "assert_no_card_data",
    "mask_last_four",
]


class CardBrand(str, Enum):
    """Card brands this platform can route. Display/routing metadata only."""

    VISA = "VISA"
    MASTERCARD = "MASTERCARD"
    AMEX = "AMEX"
    UNIONPAY = "UNIONPAY"
    UNKNOWN = "UNKNOWN"


#: Field names that must never appear in anything we persist, log, or accept.
#: Matched case-insensitively and with separators ignored, so ``card_number``,
#: ``cardNumber`` and ``CARD-NUMBER`` are all caught.
FORBIDDEN_CARD_FIELDS: frozenset[str] = frozenset(
    {
        "pan",
        "cardnumber",
        "ccnumber",
        "creditcardnumber",
        "primaryaccountnumber",
        "accountnumber",
        "cvv",
        "cvc",
        "cvv2",
        "cvc2",
        "cid",
        "cav2",
        "securitycode",
        "cardsecuritycode",
        "track1",
        "track2",
        "track1data",
        "track2data",
        "trackdata",
        "magstripe",
        "magneticstripe",
        "pin",
        "pinblock",
        "encryptedpin",
        "dukpt",
    }
)

_SEPARATORS = re.compile(r"[\s_\-.]+")


def _normalize(name: str) -> str:
    return _SEPARATORS.sub("", str(name)).lower()


class CardDataRejected(Exception):
    """Something carrying card data was about to enter the system.

    A hard failure, not a warning and not a redaction: if card data reached this
    boundary, the integration is wrong and must be fixed at the source rather than
    scrubbed on the way past.
    """

    def __init__(self, fields: tuple[str, ...]) -> None:
        self.fields = fields
        super().__init__(
            "Refusing data carrying cardholder fields "
            + ", ".join(sorted(fields))
            + ". This system never receives PAN, CVV, PIN or track data: the payer "
            "enters card details on the provider's hosted page and only a token "
            "reaches us. Fix the integration rather than stripping the fields."
        )


def assert_no_card_data(payload: object, *, path: str = "") -> None:
    """Raise :exc:`CardDataRejected` if ``payload`` carries cardholder fields.

    Recurses through mappings and sequences. Called by the card adapters on every
    inbound payload — a tokenization callback, a webhook body — so a provider (or a
    misconfigured client) sending us card data fails loudly at the boundary instead
    of having it quietly persisted.
    """
    if isinstance(payload, Mapping):
        offenders = tuple(
            f"{path}{key}"
            for key in payload
            if _normalize(key) in FORBIDDEN_CARD_FIELDS
        )
        if offenders:
            raise CardDataRejected(offenders)
        for key, value in payload.items():
            assert_no_card_data(value, path=f"{path}{key}.")
    elif isinstance(payload, (list, tuple)):
        for index, item in enumerate(payload):
            assert_no_card_data(item, path=f"{path}{index}.")


def mask_last_four(last_four: str, *, brand: CardBrand = CardBrand.UNKNOWN) -> str:
    """A display string built *from the last four alone*.

    Takes the last four digits rather than a PAN, precisely so that no caller can
    pass a full number here "just to mask it" — there is no code path in this
    system that has a PAN to pass.
    """
    digits = "".join(ch for ch in str(last_four) if ch.isdigit())
    if len(digits) != 4:
        raise ValueError(
            "mask_last_four takes exactly the last four digits. It never accepts a "
            "full card number: this system does not handle one."
        )
    label = brand.value.title() if brand is not CardBrand.UNKNOWN else "Card"
    return f"{label} •••• {digits}"


@dataclass(frozen=True)
class CardTokenReference:
    """Everything this system may hold about a card. The whole field set.

    A frozen dataclass rather than a dict, so the set of storable facts is fixed at
    the type level: there is no place to put a PAN even if someone tried.
    """

    provider: str
    token: str
    brand: CardBrand = CardBrand.UNKNOWN
    last_four: str | None = None
    expiry_month: int | None = None
    expiry_year: int | None = None
    #: The provider's own reference for the tokenization/authorization event.
    provider_transaction_id: str | None = None
    #: Free-form, provider-supplied, non-sensitive labels (issuer country, funding
    #: type). Validated on construction to carry no cardholder fields.
    metadata: Mapping[str, str] | None = None

    def __post_init__(self) -> None:
        if not self.token:
            raise ValueError("a card reference must carry the provider's token")
        if self.last_four is not None:
            digits = "".join(ch for ch in self.last_four if ch.isdigit())
            if len(digits) != 4:
                raise ValueError(
                    "last_four must be exactly four digits. A longer value suggests a "
                    "PAN, which this system must never hold."
                )
        if self.expiry_month is not None and not 1 <= self.expiry_month <= 12:
            raise ValueError("expiry_month must be 1-12")
        if self.metadata is not None:
            assert_no_card_data(self.metadata)

    @property
    def display(self) -> str:
        """A safe display string for a receipt or a saved-card list."""
        if not self.last_four:
            return f"{self.brand.value.title()} card"
        return mask_last_four(self.last_four, brand=self.brand)


@dataclass(frozen=True)
class HostedCheckoutSession:
    """The §26 flow's output: where to send the payer.

    The payer goes to ``redirect_url`` (the provider's page) and enters their card
    *there*. We never see it. What comes back is a token, via the return URL or a
    webhook, both of which are verified before use.
    """

    provider: str
    session_id: str
    redirect_url: str
    expires_at: str | None = None
    #: Provider-supplied, non-sensitive extras (e.g. a client-side SDK key that is
    #: publishable by design). Validated to carry no cardholder fields.
    metadata: Mapping[str, str] | None = None

    def __post_init__(self) -> None:
        if not self.redirect_url:
            raise ValueError(
                "a hosted checkout session must carry the provider's redirect URL"
            )
        if self.metadata is not None:
            assert_no_card_data(self.metadata)
