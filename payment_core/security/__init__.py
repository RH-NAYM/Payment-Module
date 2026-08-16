"""Payment core — Security abstractions (Task 08).

Framework-independent security primitives the rest of the platform builds on:
secrets, encryption, credential management, and HMAC request signing. Importing
this package never imports FastAPI, Django, an ORM, Redis, or a provider SDK.
"""

from __future__ import annotations

from payment_core.security.encryption import (
    EncryptedPayload,
    EncryptionError,
    EncryptionService,
    UnknownKeyVersionError,
)
from payment_core.security.hmac_signing import sign, verify
from payment_core.security.provider_credentials import (
    CredentialScope,
    EnvProviderCredentialStore,
    ProviderCredential,
    ProviderCredentialNotFoundError,
    ProviderCredentialRotateError,
    ProviderCredentialStore,
)
from payment_core.security.redact import REDACTED, redact
from payment_core.security.secrets_provider import (
    EnvSecretsProvider,
    SecretNotFoundError,
    SecretRotationNotSupportedError,
    SecretsProvider,
    VaultSecretsProvider,
)

__all__ = [
    "EncryptedPayload",
    "EncryptionError",
    "EncryptionService",
    "UnknownKeyVersionError",
    "sign",
    "verify",
    "CredentialScope",
    "EnvProviderCredentialStore",
    "ProviderCredential",
    "ProviderCredentialNotFoundError",
    "ProviderCredentialRotateError",
    "ProviderCredentialStore",
    "REDACTED",
    "redact",
    "EnvSecretsProvider",
    "SecretNotFoundError",
    "SecretRotationNotSupportedError",
    "SecretsProvider",
    "VaultSecretsProvider",
]
