"""Per-provider credential management (Section 19).

Design
------
* Callers never touch a raw secret from config directly — they go through a
  :class:`ProviderCredentialStore`.
* Credentials are scoped per **provider** AND per **environment**
  (:class:`CredentialScope` — SANDBOX / PRODUCTION) so a sandbox secret can
  never be mistaken for a production one.
* The env-backed store *sources* secrets through a :class:`SecretsProvider`
  and stores them **encrypted at rest** with an :class:`EncryptionService`;
  plaintext exists only transiently inside ``get_credential``. Persistence of
  the encrypted blobs to PostgreSQL is Task 10; here they stay in memory.
* No secret value is ever logged, printed, or embedded in an exception.

This module imports no framework, no ORM, and no provider SDK.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol

from payment_core.security.encryption import EncryptedPayload, EncryptionService
from payment_core.security.redact import REDACTED
from payment_core.security.secrets_provider import (
    SecretNotFoundError,
    SecretsProvider,
)

__all__ = [
    "CredentialScope",
    "EnvProviderCredentialStore",
    "ProviderCredential",
    "ProviderCredentialNotFoundError",
    "ProviderCredentialRotateError",
    "ProviderCredentialStore",
]


class CredentialScope(str, Enum):
    """Environment in which a credential is valid."""

    SANDBOX = "sandbox"
    PRODUCTION = "production"


class ProviderCredentialNotFoundError(KeyError):
    """Raised when a requested provider credential is not resolvable.

    Carries only identifiers (provider/scope/key) — never the secret value.
    """


class ProviderCredentialRotateError(NotImplementedError):
    """Raised when a store cannot rotate a credential (needs a real backend)."""


@dataclass(frozen=True)
class ProviderCredential:
    """A non-secret descriptor of a stored credential.

    Deliberately holds NO secret value — only the metadata needed to address a
    credential and to write it to an audit/access key.
    """

    provider: str
    scope: CredentialScope
    key: str
    credential_id: str | None = None  # non-secret reference (source name / row id)


class ProviderCredentialStore(Protocol):
    """Port: resolve/rotate a per-provider, per-environment credential.

    Implementations MUST:
    * never log, print, or embed a secret value,
    * source secrets through a :class:`SecretsProvider`,
    * encrypt values at rest via an :class:`EncryptionService`.
    """

    def get_credential(self, provider: str, scope: CredentialScope, key: str) -> str: ...

    def has_credential(self, provider: str, scope: CredentialScope, key: str) -> bool: ...

    def rotate_credential(self, provider: str, scope: CredentialScope, key: str) -> None: ...


class EnvProviderCredentialStore:
    """Env-backed, in-memory implementation of :class:`ProviderCredentialStore`.

    Sources raw values from a :class:`SecretsProvider` (env vars for dev/local)
    and stores them encrypted at rest with an :class:`EncryptionService`. The
    plaintext is produced transiently and only within ``get_credential``.

    .. warning::
        NOT production ready on its own. Durable, authenticated storage is
        wired in Task 10 (PostgreSQL) using a Vault/KMS secret source. This
        class is a test/dev harness.
    """

    def __init__(self, secrets: SecretsProvider, encryption: EncryptionService) -> None:
        self._secrets = secrets
        self._encryption = encryption
        # (provider, scope, key) -> (ProviderCredential, EncryptedPayload)
        self._store: dict[
            tuple[str, CredentialScope, str], tuple[ProviderCredential, EncryptedPayload]
        ] = {}

    def _source_name(self, provider: str, scope: CredentialScope, key: str) -> str:
        # Use the enum *value* (e.g. "sandbox"), never its str representation.
        return f"{provider}_{scope.value}.{key}"

    def _resolve(self, provider: str, scope: CredentialScope, key: str) -> None:
        source_name = self._source_name(provider, scope, key)
        try:
            raw = self._secrets.get_secret(source_name)
        except SecretNotFoundError as exc:
            raise ProviderCredentialNotFoundError(
                f"No credential ({REDACTED}) is configured for "
                f"{provider}/{scope.value}/{key} in the secret source."
            ) from exc
        credential = ProviderCredential(
            provider=provider, scope=scope, key=key, credential_id=source_name
        )
        encrypted = self._encryption.encrypt(raw.encode("utf-8"))
        self._store[(provider, scope, key)] = (credential, encrypted)

    def get_credential(self, provider: str, scope: CredentialScope, key: str) -> str:
        entry = self._store.get((provider, scope, key))
        if entry is None:
            self._resolve(provider, scope, key)
            entry = self._store[(provider, scope, key)]
        _, encrypted = entry
        try:
            return self._encryption.decrypt(encrypted).decode("utf-8")
        except Exception as exc:  # noqa: BLE001
            raise ProviderCredentialNotFoundError(
                f"No credential ({REDACTED}) could be resolved for "
                f"{provider}/{scope}/{key}."
            ) from exc

    def has_credential(self, provider: str, scope: CredentialScope, key: str) -> bool:
        if (provider, scope, key) in self._store:
            return True
        try:
            self._secrets.get_secret(self._source_name(provider, scope, key))
        except SecretNotFoundError:
            return False
        return True

    def rotate_credential(self, provider: str, scope: CredentialScope, key: str) -> None:
        raise ProviderCredentialRotateError(
            "Credential rotation requires a Vault/KMS-backed secret source; "
            "the env-backed store does not support rotation for "
            f"{provider}/{scope}/{key}."
        )