"""Payment core — Security abstractions (Task 08).

Framework-independent security primitives the rest of the platform builds on:
secrets, encryption, credential management, and HMAC request signing (Task 08),
plus tenancy isolation, authentication, RBAC and rate limiting (Task 15).
Importing this package never imports FastAPI, Django, an ORM, Redis, or a
provider SDK.
"""

from __future__ import annotations

from payment_core.security.auth import (
    ApiKeyRecord,
    ApiKeyStore,
    AuthenticationError,
    HmacRequestAuthenticator,
    InMemoryApiKeyStore,
    InMemoryNonceStore,
    InvalidTokenError,
    JwtService,
    NonceStore,
    ReplayedNonceError,
    SignatureVerificationError,
    SignedRequest,
    StaleRequestError,
    TokenClaims,
    TokenExpiredError,
    TokenRevokedError,
    UnknownApiKeyError,
    canonical_request,
    generate_api_key,
    hash_api_key,
)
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
from payment_core.security.rate_limit import (
    DEFAULT_PROFILE,
    Dimension,
    EndpointCategory,
    InMemoryRateLimiterBackend,
    RateLimitBackend,
    RateLimitConfig,
    RateLimitDecision,
    RateLimiter,
    RateLimitExceeded,
    RateLimitRule,
    RequestIdentity,
)
from payment_core.security.rbac import (
    ROLE_PERMISSIONS,
    Actor,
    Permission,
    PermissionDeniedError,
    Role,
    has_permission,
    permissions_for,
    require_permission,
)
from payment_core.security.redact import REDACTED, redact
from payment_core.security.secrets_provider import (
    EnvSecretsProvider,
    SecretNotFoundError,
    SecretRotationNotSupportedError,
    SecretsProvider,
    VaultSecretsProvider,
)
from payment_core.security.tenancy import (
    CrossTenantAccessError,
    Scope,
    TenantContext,
    TenantContextRequiredError,
    TenantScopedRepository,
    TenantScopedUnitOfWork,
    current_tenant,
    require_same_tenant,
    tenant_scope,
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
    # Task 15 — tenancy
    "Scope",
    "TenantContext",
    "TenantContextRequiredError",
    "CrossTenantAccessError",
    "TenantScopedRepository",
    "TenantScopedUnitOfWork",
    "current_tenant",
    "tenant_scope",
    "require_same_tenant",
    # Task 15 — authentication
    "AuthenticationError",
    "InvalidTokenError",
    "TokenExpiredError",
    "TokenRevokedError",
    "SignatureVerificationError",
    "StaleRequestError",
    "ReplayedNonceError",
    "UnknownApiKeyError",
    "TokenClaims",
    "JwtService",
    "ApiKeyRecord",
    "ApiKeyStore",
    "InMemoryApiKeyStore",
    "NonceStore",
    "InMemoryNonceStore",
    "SignedRequest",
    "HmacRequestAuthenticator",
    "canonical_request",
    "generate_api_key",
    "hash_api_key",
    # Task 15 — RBAC
    "Role",
    "Permission",
    "ROLE_PERMISSIONS",
    "Actor",
    "PermissionDeniedError",
    "has_permission",
    "require_permission",
    "permissions_for",
    # Task 15 — rate limiting
    "Dimension",
    "EndpointCategory",
    "RateLimitRule",
    "RateLimitConfig",
    "RateLimitDecision",
    "RateLimitExceeded",
    "RateLimitBackend",
    "InMemoryRateLimiterBackend",
    "RateLimiter",
    "RequestIdentity",
    "DEFAULT_PROFILE",
]
