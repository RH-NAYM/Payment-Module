"""Centralized redaction (master spec §28, §30, Task 19).

**One** implementation, used by structured logging, the audit service, and webhook
payload persistence. Redaction duplicated per call site is redaction that will
eventually be forgotten at one of them, and the one that is forgotten is the one
that leaks.

What is redacted, and how
-------------------------
A field is redacted when its *name* matches a sensitive key — compared with
separators and case ignored, so ``api_key``, ``apiKey``, ``API-KEY`` and
``Api.Key`` are all caught — or when its *value* matches a known secret shape
(a bearer token, a PEM block, something that looks like a card number).

Both checks matter. Name-matching alone misses a secret stored under an innocuous
key (``{"header": "Bearer eyJ…"}``); value-matching alone misses a secret that
looks ordinary (a four-digit PIN). Together they catch the realistic cases.

Redaction is **structure-preserving**: the key stays, the value becomes
``[REDACTED]``. A log line that silently dropped the field would hide the fact that
a secret was present, which is exactly what an auditor needs to see.

What this module is *not*
-------------------------
Not a substitute for not collecting the data. Card data never enters this system at
all (see :mod:`payment_core.providers.cards`), and the card patterns here are a
backstop against an unexpected provider payload, not a licence to accept one.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from payment_core.security.redact import REDACTED

__all__ = [
    "DEFAULT_RETENTION",
    "REDACTED",
    "SECRET_VALUE_PATTERNS",
    "SENSITIVE_KEYS",
    "RetentionCategory",
    "RetentionPolicy",
    "is_sensitive_key",
    "redact_mapping",
    "redact_text",
    "redact_value",
]

# ---------------------------------------------------------------------------
# Sensitive field names
# ---------------------------------------------------------------------------
#: Field names whose values are never logged, audited, or persisted.
#: Compared with separators stripped and case folded.
SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        # credentials
        "password",
        "passwd",
        "pwd",
        "secret",
        "clientsecret",
        "appsecret",
        "apisecret",
        "apikey",
        "appkey",
        "privatekey",
        "secretkey",
        "signingkey",
        "encryptionkey",
        "credentials",
        "credential",
        # tokens / sessions
        "token",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "bearertoken",
        "authtoken",
        "sessiontoken",
        "sessionid",
        "jwt",
        "authorization",
        "proxyauthorization",
        "cookie",
        "setcookie",
        "csrftoken",
        # signatures and nonces (a signature is a MAC over data we already hash)
        "signature",
        "hmac",
        "hmacsignature",
        "xsignature",
        # card data — never present, kept as a backstop (§26)
        "pan",
        "cardnumber",
        "ccnumber",
        "primaryaccountnumber",
        "cvv",
        "cvc",
        "cvv2",
        "cvc2",
        "securitycode",
        "cardsecuritycode",
        "track1",
        "track2",
        "trackdata",
        "magstripe",
        "magneticstripe",
        "pin",
        "pinblock",
        # personal identifiers that have no business in a log line
        "nid",
        "nationalid",
        "passportnumber",
        "taxid",
        "dateofbirth",
        "dob",
    }
)

#: Value shapes that are secret regardless of the key they arrive under.
SECRET_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # "Bearer <token>" / "Basic <base64>"
    ("authorization_header", re.compile(r"^(?:bearer|basic)\s+\S+", re.IGNORECASE)),
    # PEM key material
    ("pem_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    # Common secret-key prefixes used by payment platforms
    ("secret_key_prefix", re.compile(r"^(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}")),
    # 13-19 consecutive digits, optionally separated: a possible card number.
    # Deliberately cautious: a false positive redacts a harmless long number,
    # which is a far better outcome than logging a PAN.
    ("card_like", re.compile(r"^(?:\d[ -]?){13,19}$")),
    # JWTs, which carry claims we do not want in logs
    ("jwt", re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.")),
)

#: Unanchored variants for scrubbing free-form text. The patterns above are
#: anchored because they test a whole *value*; inside a sentence a secret sits
#: mid-string, so text scrubbing needs its own set. Each consumes the secret
#: *including* what follows the scheme word, so redacting "Bearer" alone cannot
#: leave the token behind.
_TEXT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]+"),
    # Matches a full PEM block, and also a truncated one: a log line that got cut
    # off mid-key still leaked the beginning of the key, so the header alone is
    # enough to redact from.
    re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|[\s\S]*)"
    ),
    re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"),
    re.compile(r"\b(?:\d[ -]?){13,19}\b"),
)

_SEPARATORS = re.compile(r"[\s_\-.]+")

#: How deep to recurse before giving up. A payload nested beyond this is either
#: malicious or broken; either way we redact the remainder rather than recursing
#: without bound.
_MAX_DEPTH = 12


def _normalize_key(name: object) -> str:
    return _SEPARATORS.sub("", str(name)).lower()


def is_sensitive_key(name: object) -> bool:
    """True iff ``name`` names a field whose value must never be recorded."""
    return _normalize_key(name) in SENSITIVE_KEYS


def _looks_secret(value: object) -> bool:
    """True iff the *value* matches a known secret shape."""
    if not isinstance(value, str) or len(value) < 8:
        return False
    return any(pattern.search(value) for _, pattern in SECRET_VALUE_PATTERNS)


def redact_value(value: Any, *, _depth: int = 0) -> Any:
    """Redact ``value``, recursing through mappings and sequences.

    Structure is preserved: a redacted field keeps its key and gets the
    ``[REDACTED]`` placeholder, so the fact that a secret was present stays visible
    while the secret itself does not.
    """
    if _depth >= _MAX_DEPTH:
        return REDACTED
    if isinstance(value, Mapping):
        return redact_mapping(value, _depth=_depth + 1)
    if isinstance(value, (list, tuple, set)):
        redacted = [redact_value(item, _depth=_depth + 1) for item in value]
        return type(value)(redacted) if isinstance(value, (list, tuple)) else redacted
    if _looks_secret(value):
        return REDACTED
    return value


def redact_mapping(
    payload: Mapping[Any, Any],
    *,
    extra_keys: Iterable[str] = (),
    _depth: int = 0,
) -> dict[str, Any]:
    """Return a copy of ``payload`` with every sensitive value replaced.

    :param extra_keys: additional key names to treat as sensitive, for a caller that
        knows its own domain (a provider adapter aware of a field name this module
        has never heard of).
    """
    if _depth >= _MAX_DEPTH:
        return {"_": REDACTED}
    additional = {_normalize_key(key) for key in extra_keys}
    result: dict[str, Any] = {}
    for key, value in payload.items():
        if _normalize_key(key) in SENSITIVE_KEYS or _normalize_key(key) in additional:
            result[str(key)] = REDACTED
        else:
            result[str(key)] = redact_value(value, _depth=_depth + 1)
    return result


def redact_text(text: str) -> str:
    """Redact secret-shaped substrings inside a free-form string.

    For messages assembled before anyone thought about redaction — an exception
    message that interpolated a header, say.

    **Weaker than structured redaction, unavoidably.** It can catch a secret that has
    a recognizable *shape* (a bearer token, a PEM block, a key prefix, a card-length
    digit run) or that is *labelled* (``password=…``, ``cvv: …``). It cannot catch a
    bare value with neither — the string ``hunter2`` or ``123`` in running prose is
    indistinguishable from ordinary text, and a redactor aggressive enough to catch
    it would destroy every log line.

    That is the argument for structured fields everywhere: :func:`redact_mapping`
    knows a value is a password because of the key it arrived under. Use this only as
    the backstop for text that already exists.
    """
    if not isinstance(text, str):
        return text
    redacted = text
    for pattern in _TEXT_PATTERNS:
        redacted = pattern.sub(REDACTED, redacted)
    # "key=value" / "key: value" pairs naming a sensitive field.
    redacted = re.sub(
        r"(?i)\b("
        + "|".join(
            re.escape(key)
            for key in (
                "password",
                "secret",
                "api_key",
                "apikey",
                "token",
                "authorization",
                "signature",
                "cvv",
                "pin",
            )
        )
        + r")\b(\s*[=:]\s*)(?:\S+)(?:\s+\S+)?",
        lambda match: f"{match.group(1)}{match.group(2)}{REDACTED}",
        redacted,
    )
    return redacted


# ---------------------------------------------------------------------------
# Data retention (§28)
# ---------------------------------------------------------------------------
class RetentionCategory:
    """The categories of data this platform holds, for retention purposes."""

    #: Financial records. Retention is driven by legal and tax obligations, which
    #: vary by jurisdiction — so this is deliberately long and not a code decision.
    FINANCIAL_RECORD = "financial_record"
    #: The audit trail. Append-only and retained at least as long as the financial
    #: records it explains; an audit trail shorter than its subject is useless.
    AUDIT_TRAIL = "audit_trail"
    #: Raw-ish webhook payloads (redacted). Operational debugging value decays fast.
    WEBHOOK_PAYLOAD = "webhook_payload"
    #: Idempotency records. Needed only as long as a client might retry.
    IDEMPOTENCY_RECORD = "idempotency_record"
    #: Structured application logs.
    APPLICATION_LOG = "application_log"
    #: Personal data, whose retention is governed by privacy obligations rather
    #: than accounting ones.
    PERSONAL_DATA = "personal_data"


class RetentionPolicy:
    """Retention periods per category, and the hook a retention job calls.

    The *policy* is expressed here; the *job* that enforces it is deliberately not
    implemented:

    ``TODO(REQUIRES INFRASTRUCTURE DECISION)`` — actually deleting or archiving
    financial data requires decisions this codebase cannot make on its own: the
    applicable retention obligations in each jurisdiction of operation, whether
    expired records are deleted or moved to cold archive, who authorizes a deletion
    run, and how it is itself audited. Implementing a delete-by-default job without
    those answers would be the single most destructive thing in this repository.

    What exists instead is the interface: categories, periods, and
    :meth:`expired_before`, so a retention job can be written against a defined
    contract once those decisions are made.
    """

    def __init__(self, periods: Mapping[str, int] | None = None) -> None:
        """:param periods: category → retention period in days."""
        self._periods = dict(periods or DEFAULT_RETENTION)

    def period_days(self, category: str) -> int:
        """Retention period for ``category``, in days.

        An unknown category returns the *longest* configured period rather than the
        shortest. Failing safe here means over-retaining, which is recoverable;
        under-retaining destroys evidence.
        """
        if category in self._periods:
            return self._periods[category]
        return max(self._periods.values())

    def expired_before(self, category: str, *, now: datetime | None = None) -> datetime:
        """The cutoff datetime before which records of ``category`` have expired."""
        from datetime import timedelta

        from payment_core.domain.clock import utcnow

        return (now or utcnow()) - timedelta(days=self.period_days(category))

    def describe(self) -> dict[str, int]:
        return dict(self._periods)


#: Default periods in days. **Starting points, not legal advice** — each must be
#: reviewed against the retention obligations of every jurisdiction of operation
#: before a retention job is switched on.
DEFAULT_RETENTION: Mapping[str, int] = {
    # Long, because financial records are typically subject to multi-year
    # accounting and tax retention requirements.
    RetentionCategory.FINANCIAL_RECORD: 365 * 7,
    # At least as long as the records it explains.
    RetentionCategory.AUDIT_TRAIL: 365 * 7,
    # Debugging value decays quickly; these are the largest and least useful rows.
    RetentionCategory.WEBHOOK_PAYLOAD: 90,
    # Only useful while a client might still retry.
    RetentionCategory.IDEMPOTENCY_RECORD: 30,
    RetentionCategory.APPLICATION_LOG: 90,
    # Shorter than financial records on purpose: privacy obligations generally
    # push toward minimizing how long personal data is kept.
    RetentionCategory.PERSONAL_DATA: 365 * 2,
}
