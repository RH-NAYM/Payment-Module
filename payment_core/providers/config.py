"""Provider configuration models (Task 18, §39, §55).

Every adapter needs the same shape of configuration: a base URL, credentials, a
sandbox/production toggle, and its own timeout and retry policy. That shape lives
here so each adapter declares *its* fields rather than re-inventing the plumbing.

Two deliberate decisions:

**No fabricated values.** Every credential field defaults to empty. An adapter
asked to authenticate without configuration raises
:exc:`ProviderNotConfiguredError` rather than attempting a call with a placeholder.
A real-looking fake key in source would eventually be tried against a real sandbox
and waste somebody's afternoon — or worse, be mistaken for a working default.

**Base URLs are not guessed.** ``base_url`` defaults to empty, not to an invented
endpoint. Task 18's rule is absolute: never invent endpoints. A deployment supplies
the URL from the provider's own documentation.

A note on the implementation: Task 18 suggests Pydantic Settings. These are stdlib
dataclasses instead, because ``payment_core`` is deliberately dependency-free —
adding Pydantic here would make the domain core depend on a third-party library
that the gateways, not the core, should own. The validation Pydantic would have
provided is written out explicitly in :meth:`ProviderConfig.validate`. The gateway
settings modules (which *do* use Pydantic) construct these.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, replace

from payment_core.security.redact import REDACTED
from payment_core.services.retry_engine import RetryPolicy

__all__ = [
    "Environment",
    "ProviderConfig",
    "ProviderNotConfiguredError",
    "TimeoutPolicy",
    "config_from_env",
]


class ProviderNotConfiguredError(Exception):
    """An adapter was used before its configuration was supplied.

    Raised instead of attempting a call with placeholder credentials, which would
    either fail confusingly or — worse — be mistaken for a working default.
    """

    def __init__(self, provider: str, missing: tuple[str, ...]) -> None:
        self.provider = provider
        self.missing = missing
        super().__init__(
            f"Provider {provider!r} is not configured; missing: "
            + ", ".join(missing)
            + ". Supply these from the environment or secret store. There are no "
            "defaults, and no endpoint or credential is ever invented."
        )


class Environment:
    """The two environments an adapter may target. Strings, not a bool.

    A boolean ``sandbox=True`` reads ambiguously at the call site and inverts
    badly; naming the environment makes ``environment == "production"`` explicit
    wherever it matters.
    """

    SANDBOX = "sandbox"
    PRODUCTION = "production"


@dataclass(frozen=True)
class TimeoutPolicy:
    """Per-provider timeouts. Bounded and finite, always (§35).

    Separate from the HTTP client's defaults because providers genuinely differ:
    a mobile-wallet authorization that waits on a customer's PIN entry needs a
    longer read timeout than a card authorization.
    """

    connect_seconds: float = 5.0
    read_seconds: float = 15.0
    write_seconds: float = 10.0

    def __post_init__(self) -> None:
        import math

        for name in ("connect_seconds", "read_seconds", "write_seconds"):
            value = getattr(self, name)
            if value is None or not math.isfinite(value) or value <= 0:
                raise ValueError(
                    f"{name} must be positive and finite — an infinite timeout on a "
                    "payment call is never permitted."
                )


@dataclass(frozen=True)
class ProviderConfig:
    """Configuration common to every provider adapter.

    :param provider: the adapter's registry name.
    :param environment: ``sandbox`` or ``production``.
    :param base_url: the provider's API root. **Never defaulted to a guess.**
    :param credentials: name → value. Empty by default; supplied from the
        environment or a secret store (Task 08's ``SecretsProvider``).
    :param required_credentials: which credential names must be present before the
        adapter may be used.
    :param timeouts: per-provider timeout policy.
    :param retry_policy: per-provider retry policy (Task 12's engine).
    :param webhook_secret_name: which credential holds the webhook signing secret.
    """

    provider: str
    environment: str = Environment.SANDBOX
    base_url: str = ""
    credentials: dict[str, str] = field(default_factory=dict)
    required_credentials: tuple[str, ...] = ()
    timeouts: TimeoutPolicy = field(default_factory=TimeoutPolicy)
    retry_policy: RetryPolicy = field(default_factory=RetryPolicy)
    # The lookup *name* of the secret in the secret store, not the secret itself.
    webhook_secret_name: str = "webhook_secret"  # noqa: S105

    def __post_init__(self) -> None:
        if self.environment not in (Environment.SANDBOX, Environment.PRODUCTION):
            raise ValueError(
                f"environment must be {Environment.SANDBOX!r} or "
                f"{Environment.PRODUCTION!r}, got {self.environment!r}"
            )

    @property
    def is_production(self) -> bool:
        return self.environment == Environment.PRODUCTION

    @property
    def is_configured(self) -> bool:
        """True iff a base URL and every required credential are present."""
        return not self.missing()

    def missing(self) -> tuple[str, ...]:
        """Which required settings are absent."""
        absent = [] if self.base_url else ["base_url"]
        absent += [name for name in self.required_credentials if not self.credentials.get(name)]
        return tuple(absent)

    def validate(self) -> ProviderConfig:
        """Raise :exc:`ProviderNotConfiguredError` unless fully configured."""
        absent = self.missing()
        if absent:
            raise ProviderNotConfiguredError(self.provider, absent)
        return self

    def credential(self, name: str) -> str:
        """Read one credential, or raise.

        Never returns an empty string as if it were a value: an empty credential
        would produce a signature that verifies against nothing.
        """
        value = self.credentials.get(name, "")
        if not value:
            raise ProviderNotConfiguredError(self.provider, (name,))
        return value

    def with_credentials(self, **values: str) -> ProviderConfig:
        """Return a copy with additional credentials merged in."""
        merged = dict(self.credentials)
        merged.update({k: v for k, v in values.items() if v})
        return replace(self, credentials=merged)

    def __repr__(self) -> str:
        """Never render credential values.

        A config object ends up in log lines and exception context, so its repr
        must be safe by construction rather than by everyone remembering.
        """
        names = ",".join(sorted(self.credentials))
        return (
            f"ProviderConfig(provider={self.provider!r}, "
            f"environment={self.environment!r}, "
            f"base_url={self.base_url!r}, "
            f"credentials={{{names}: {REDACTED}}})"
        )


def config_from_env(
    provider: str,
    *,
    required_credentials: tuple[str, ...] = (),
    credential_names: tuple[str, ...] = (),
    prefix: str | None = None,
    timeouts: TimeoutPolicy | None = None,
    retry_policy: RetryPolicy | None = None,
) -> ProviderConfig:
    """Build a config from environment variables, with no invented defaults.

    Reads ``<PREFIX>_BASE_URL``, ``<PREFIX>_ENVIRONMENT`` and one variable per
    credential name (e.g. ``BKASH_APP_KEY``). Absent values stay absent, so the
    resulting config reports itself unconfigured instead of half-working.
    """
    prefix = (prefix or provider).upper().replace("-", "_")
    names = tuple(dict.fromkeys(credential_names + required_credentials))
    credentials = {name: os.environ.get(f"{prefix}_{name.upper()}", "") for name in names}
    return ProviderConfig(
        provider=provider,
        environment=os.environ.get(f"{prefix}_ENVIRONMENT", Environment.SANDBOX),
        base_url=os.environ.get(f"{prefix}_BASE_URL", ""),
        credentials={k: v for k, v in credentials.items() if v},
        required_credentials=required_credentials,
        timeouts=timeouts or TimeoutPolicy(),
        retry_policy=retry_policy or RetryPolicy(),
    )
