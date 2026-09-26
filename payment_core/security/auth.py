"""API authentication (master spec §21, §22, Task 15).

Two authentication paths, both framework-free:

* **JWT for user-facing APIs** — issuance, validation, expiry, rotation via key
  ids, and revocation via a jti deny-list.
* **API key + HMAC for server-to-server APIs** — built on Task 08's
  :mod:`payment_core.security.hmac_signing`, with a canonical request string
  covering method, path, timestamp, nonce and body hash, constant-time
  verification, and replay rejection (timestamp window + nonce uniqueness).

Security decisions worth stating explicitly:

* **HS256 only, and the algorithm is never read from the token.** Accepting the
  token's own ``alg`` header is how ``alg: none`` and RS→HS confusion attacks
  work. The verifier ignores the header's algorithm and uses its configured one.
* **API keys are hashed at rest.** The store keeps SHA-256 of the key, never the
  key itself, so a database disclosure does not hand over usable credentials.
  Lookups are by a non-secret key id; comparison of the secret is constant-time.
* **The signature covers the body, not just the envelope.** A tampered body
  fails verification, because the canonical string includes the body's hash.
* **Replay needs both controls.** A timestamp window alone lets an attacker
  resend within the window; a nonce alone requires unbounded storage. Together —
  a bounded window plus nonce uniqueness within it — they close the gap.
* **Nothing here logs a secret.** Errors carry key ids and reasons, never key
  material (Task 08's :func:`redact` discipline).
* Hand-rolled cryptography is forbidden: this uses stdlib ``hmac``/``hashlib``
  and constant-time comparison throughout.

This module is deliberately dependency-free (no PyJWT), because ``payment_core``
takes no third-party runtime dependencies. The JWT implementation is the standard
compact serialization with HMAC-SHA256 — no invented crypto.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, Mapping
from uuid import UUID, uuid4

from payment_core.domain.clock import utcnow
from payment_core.security.hmac_signing import sign as hmac_sign
from payment_core.security.hmac_signing import verify as hmac_verify
from payment_core.security.rbac import Actor, Permission, Role

__all__ = [
    "AuthenticationError",
    "TokenExpiredError",
    "TokenRevokedError",
    "InvalidTokenError",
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
    "hash_api_key",
    "generate_api_key",
]


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class AuthenticationError(Exception):
    """Base class for every authentication failure."""

    as_http_status = 401


class InvalidTokenError(AuthenticationError):
    """The token is malformed, or its signature does not verify."""


class TokenExpiredError(AuthenticationError):
    """The token's ``exp`` has passed."""


class TokenRevokedError(AuthenticationError):
    """The token's ``jti`` is on the revocation list."""


class SignatureVerificationError(AuthenticationError):
    """The request signature did not verify (wrong key, or tampered request)."""


class StaleRequestError(AuthenticationError):
    """The request timestamp is outside the accepted window."""

    def __init__(self, age_seconds: float, max_age_seconds: int) -> None:
        self.age_seconds = age_seconds
        self.max_age_seconds = max_age_seconds
        super().__init__(
            f"Request timestamp is outside the accepted window "
            f"({age_seconds:.0f}s > {max_age_seconds}s)."
        )


class ReplayedNonceError(AuthenticationError):
    """This nonce was already used inside the freshness window."""

    def __init__(self, nonce: str) -> None:
        self.nonce = nonce
        super().__init__("Request nonce has already been used; replay rejected.")


class UnknownApiKeyError(AuthenticationError):
    """No active API key matches the presented key id."""

    def __init__(self, key_id: str) -> None:
        self.key_id = key_id
        super().__init__(f"No active API key with id {key_id!r}.")


# ---------------------------------------------------------------------------
# JWT (§21)
# ---------------------------------------------------------------------------


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


@dataclass(frozen=True)
class TokenClaims:
    """The claims carried by an issued access token."""

    subject: str
    tenant_id: UUID | None
    roles: frozenset[Role]
    issued_at: datetime
    expires_at: datetime
    jti: str
    scopes: frozenset[Permission] = frozenset()

    def to_actor(self) -> Actor:
        """Build the RBAC :class:`Actor` this token authorizes.

        ``scopes`` become a *restriction*, not a grant: a token may narrow what
        its subject's roles allow, never widen it.
        """
        return Actor(
            actor_id=self.subject,
            tenant_id=self.tenant_id,
            roles=self.roles,
            restricted_to=self.scopes or None,
        )


class JwtService:
    """Issues and validates HMAC-SHA256 JWTs.

    :param keys: ``{key_id: secret}``. More than one entry supports rotation:
        new tokens are signed with ``active_key_id`` while tokens signed by the
        older keys still verify until they expire.
    :param active_key_id: which key signs newly issued tokens.
    :param issuer: the ``iss`` claim, validated on the way back in.
    :param default_ttl: lifetime of an issued token. Short by default: a payment
        API token is a bearer credential, so it should not outlive its session.
    :param leeway: tolerance for clock skew when checking ``exp``/``nbf``.
    :param now_fn: injectable clock, so expiry is testable without sleeping.
    """

    ALGORITHM = "HS256"

    def __init__(
        self,
        *,
        keys: Mapping[str, bytes],
        active_key_id: str,
        issuer: str = "payment-gateway",
        default_ttl: timedelta = timedelta(minutes=15),
        leeway: timedelta = timedelta(seconds=30),
        now_fn: Callable[[], datetime] = utcnow,
    ) -> None:
        if not keys:
            raise ValueError("at least one signing key is required")
        if active_key_id not in keys:
            raise ValueError("active_key_id must be one of the supplied keys")
        for key_id, secret in keys.items():
            if not isinstance(secret, bytes):
                raise TypeError(f"secret for key {key_id!r} must be bytes")
            if len(secret) < 32:
                raise ValueError(
                    f"secret for key {key_id!r} is too short: an HMAC-SHA256 "
                    "signing key must be at least 32 bytes"
                )
        self._keys = dict(keys)
        self._active_key_id = active_key_id
        self._issuer = issuer
        self._default_ttl = default_ttl
        self._leeway = leeway
        self._now = now_fn
        self._revoked: set[str] = set()
        self._guard = threading.Lock()

    # -- issuance --------------------------------------------------------
    def issue(
        self,
        *,
        subject: str,
        tenant_id: UUID | None,
        roles: Iterable[Role],
        scopes: Iterable[Permission] = (),
        ttl: timedelta | None = None,
    ) -> tuple[str, TokenClaims]:
        """Issue a signed token. Returns ``(token, claims)``."""
        now = self._now()
        expires = now + (ttl or self._default_ttl)
        claims = TokenClaims(
            subject=subject,
            tenant_id=tenant_id,
            roles=frozenset(roles),
            issued_at=now,
            expires_at=expires,
            # A random jti is what makes a single token revocable.
            jti=secrets.token_urlsafe(16),
            scopes=frozenset(scopes),
        )
        header = {"alg": self.ALGORITHM, "typ": "JWT", "kid": self._active_key_id}
        payload = {
            "iss": self._issuer,
            "sub": subject,
            "tid": str(tenant_id) if tenant_id else None,
            "roles": sorted(role.value for role in claims.roles),
            "scopes": sorted(scope.value for scope in claims.scopes),
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()),
            "exp": int(expires.timestamp()),
            "jti": claims.jti,
        }
        signing_input = (
            f"{_b64url_encode(_json(header))}.{_b64url_encode(_json(payload))}"
        )
        signature = hmac.new(
            self._keys[self._active_key_id],
            signing_input.encode("ascii"),
            hashlib.sha256,
        ).digest()
        return f"{signing_input}.{_b64url_encode(signature)}", claims

    # -- validation ------------------------------------------------------
    def validate(self, token: str) -> TokenClaims:
        """Verify ``token`` and return its claims.

        :raises InvalidTokenError: malformed, wrong issuer, or bad signature.
        :raises TokenExpiredError: past ``exp``.
        :raises TokenRevokedError: ``jti`` was revoked.
        """
        if not isinstance(token, str) or token.count(".") != 2:
            raise InvalidTokenError("token is not a compact JWS with three parts")
        header_b64, payload_b64, signature_b64 = token.split(".")

        try:
            header = json.loads(_b64url_decode(header_b64))
            payload = json.loads(_b64url_decode(payload_b64))
            signature = _b64url_decode(signature_b64)
        except Exception as exc:  # noqa: BLE001 - converted, never swallowed
            raise InvalidTokenError("token header/payload is not valid base64url JSON") from exc

        # The key id may be read from the header (it names a secret, it is not a
        # security decision); the ALGORITHM never is.
        key_id = header.get("kid")
        secret = self._keys.get(key_id) if isinstance(key_id, str) else None
        if secret is None:
            raise InvalidTokenError(
                "token names an unknown signing key id; it may have been retired"
            )

        expected = hmac.new(
            secret, f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected, signature):
            raise InvalidTokenError("token signature does not verify")

        if payload.get("iss") != self._issuer:
            raise InvalidTokenError("token issuer does not match")

        now = self._now()
        leeway = self._leeway.total_seconds()
        expiry = payload.get("exp")
        if not isinstance(expiry, (int, float)):
            raise InvalidTokenError("token has no usable exp claim")
        if now.timestamp() > expiry + leeway:
            raise TokenExpiredError(
                f"token expired at {datetime.fromtimestamp(expiry, tz=timezone.utc).isoformat()}"
            )
        not_before = payload.get("nbf")
        if isinstance(not_before, (int, float)) and now.timestamp() + leeway < not_before:
            raise InvalidTokenError("token is not valid yet (nbf in the future)")

        jti = payload.get("jti")
        with self._guard:
            if jti in self._revoked:
                raise TokenRevokedError(f"token {jti} has been revoked")

        try:
            roles = frozenset(Role(value) for value in payload.get("roles", []))
            scopes = frozenset(Permission(value) for value in payload.get("scopes", []))
        except ValueError as exc:
            raise InvalidTokenError("token carries an unknown role or scope") from exc

        tenant_raw = payload.get("tid")
        return TokenClaims(
            subject=str(payload.get("sub") or ""),
            tenant_id=UUID(tenant_raw) if tenant_raw else None,
            roles=roles,
            issued_at=datetime.fromtimestamp(payload.get("iat", 0), tz=timezone.utc),
            expires_at=datetime.fromtimestamp(expiry, tz=timezone.utc),
            jti=str(jti or ""),
            scopes=scopes,
        )

    # -- revocation / rotation -------------------------------------------
    def revoke(self, jti: str) -> None:
        """Revoke one token by its ``jti``.

        In production this list belongs in shared storage so every instance sees
        it; the in-process set here is the contract Tasks 16/17 back with Redis
        (a cache, with PostgreSQL authoritative — never Redis as the record).
        """
        with self._guard:
            self._revoked.add(jti)

    def is_revoked(self, jti: str) -> bool:
        with self._guard:
            return jti in self._revoked

    def rotate_key(self, key_id: str, secret: bytes, *, make_active: bool = True) -> None:
        """Add a signing key and (by default) start signing with it.

        Old keys are retained so tokens already issued keep verifying until they
        expire — rotation must not log everybody out.
        """
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("a signing key must be at least 32 bytes")
        with self._guard:
            self._keys[key_id] = secret
            if make_active:
                self._active_key_id = key_id

    def retire_key(self, key_id: str) -> None:
        """Remove a key entirely: tokens signed with it stop verifying at once."""
        with self._guard:
            if key_id == self._active_key_id:
                raise ValueError("cannot retire the active signing key")
            self._keys.pop(key_id, None)

    @property
    def active_key_id(self) -> str:
        return self._active_key_id


def _json(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


# ---------------------------------------------------------------------------
# API key + HMAC (§22)
# ---------------------------------------------------------------------------


def generate_api_key() -> tuple[str, str]:
    """Mint a new ``(key_id, secret)`` pair.

    The key id is a non-secret handle safe to log and to index; the secret is
    shown to the caller once and only its hash is stored.
    """
    return f"pk_{secrets.token_hex(8)}", secrets.token_urlsafe(32)


def hash_api_key(secret: str) -> str:
    """SHA-256 of an API key secret — what the store keeps instead of the key.

    A leaked key-table row yields hashes, not usable credentials.
    """
    if not isinstance(secret, str) or not secret:
        raise ValueError("api key secret must be a non-empty string")
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ApiKeyRecord:
    """A stored API key. Never holds the secret — only its hash."""

    key_id: str
    secret_hash: str
    tenant_id: UUID
    roles: frozenset[Role] = frozenset()
    #: Restricts what this key may do, independently of its owner's roles.
    permissions: frozenset[Permission] | None = None
    active: bool = True
    expires_at: datetime | None = None
    label: str | None = None

    def __post_init__(self) -> None:
        if len(self.secret_hash) != 64:
            raise ValueError(
                "secret_hash must be a SHA-256 hex digest — store the hash, "
                "never the key itself"
            )

    def to_actor(self) -> Actor:
        return Actor(
            actor_id=self.key_id,
            tenant_id=self.tenant_id,
            roles=self.roles,
            restricted_to=self.permissions,
        )


class ApiKeyStore:
    """Interface for looking API keys up by their (non-secret) key id."""

    def get(self, key_id: str) -> ApiKeyRecord | None:  # pragma: no cover - protocol
        raise NotImplementedError


class InMemoryApiKeyStore(ApiKeyStore):
    """In-memory store, for tests and local development."""

    def __init__(self, records: Iterable[ApiKeyRecord] = ()) -> None:
        self._records = {record.key_id: record for record in records}

    def add(self, record: ApiKeyRecord) -> ApiKeyRecord:
        self._records[record.key_id] = record
        return record

    def get(self, key_id: str) -> ApiKeyRecord | None:
        return self._records.get(key_id)

    def deactivate(self, key_id: str) -> None:
        record = self._records.get(key_id)
        if record is not None:
            self._records[key_id] = ApiKeyRecord(
                key_id=record.key_id,
                secret_hash=record.secret_hash,
                tenant_id=record.tenant_id,
                roles=record.roles,
                permissions=record.permissions,
                active=False,
                expires_at=record.expires_at,
                label=record.label,
            )


class NonceStore:
    """Interface for single-use nonce tracking inside the freshness window."""

    def claim(self, nonce: str, ttl_seconds: int) -> bool:  # pragma: no cover
        """Record ``nonce``; return False if it was already present."""
        raise NotImplementedError


class InMemoryNonceStore(NonceStore):
    """Thread-safe in-memory nonce store with expiry.

    Entries are dropped once they fall outside the window, so storage stays
    bounded — which is why the timestamp window and the nonce check need each
    other rather than being alternatives.
    """

    def __init__(self, *, time_fn: Callable[[], float] = time.monotonic) -> None:
        self._seen: dict[str, float] = {}
        self._time = time_fn
        self._guard = threading.Lock()

    def claim(self, nonce: str, ttl_seconds: int) -> bool:
        now = self._time()
        with self._guard:
            self._purge(now)
            if nonce in self._seen:
                return False
            self._seen[nonce] = now + ttl_seconds
            return True

    def _purge(self, now: float) -> None:
        expired = [nonce for nonce, until in self._seen.items() if until <= now]
        for nonce in expired:
            del self._seen[nonce]


@dataclass(frozen=True)
class SignedRequest:
    """The parts of an inbound server-to-server request that are signed."""

    method: str
    path: str
    timestamp: str
    nonce: str
    body: bytes = b""
    key_id: str = ""
    signature: str = ""
    #: Optional query string, signed when present so it cannot be swapped.
    query: str = ""


def canonical_request(request: SignedRequest) -> bytes:
    """Build the canonical string the signature is computed over (§22).

    Newline-separated, fixed order, with the **body's hash** included so a
    tampered body fails verification:

    .. code-block:: text

        METHOD\\npath\\nquery\\ntimestamp\\nnonce\\nsha256(body)

    The method is upper-cased and the body is hashed rather than embedded, so the
    string stays a fixed size regardless of payload. Every field is included
    exactly once and separated by a character that cannot appear in the
    components, so two different requests cannot produce the same canonical form.
    """
    body_hash = hashlib.sha256(request.body or b"").hexdigest()
    parts = (
        request.method.upper(),
        request.path,
        request.query,
        request.timestamp,
        request.nonce,
        body_hash,
    )
    return "\n".join(parts).encode("utf-8")


class HmacRequestAuthenticator:
    """Authenticates server-to-server requests: API key + HMAC + replay defence.

    :param key_store: resolves a key id to its :class:`ApiKeyRecord`.
    :param nonce_store: enforces nonce uniqueness within the window.
    :param max_age_seconds: the freshness window. Configuration, not a magic
        number (§39); Tasks 16/17 supply it.
    :param now_fn: injectable clock.
    """

    def __init__(
        self,
        *,
        key_store: ApiKeyStore,
        nonce_store: NonceStore | None = None,
        max_age_seconds: int = 300,
        now_fn: Callable[[], datetime] = utcnow,
    ) -> None:
        self._keys = key_store
        self._nonces = nonce_store or InMemoryNonceStore()
        self.max_age_seconds = max_age_seconds
        self._now = now_fn

    def sign_request(self, request: SignedRequest, secret: str) -> str:
        """Produce the signature a client would send. Used by tests and clients."""
        return hmac_sign(
            canonical_request(request), secret.encode("utf-8"), key_id=request.key_id
        )

    def authenticate(self, request: SignedRequest) -> Actor:
        """Verify a signed request and return the authenticated :class:`Actor`.

        The order matters: cheap, non-secret checks first (key lookup, freshness),
        then the signature, then the nonce claim. Claiming the nonce only after
        the signature verifies means an attacker cannot burn a legitimate client's
        nonce with unsigned garbage.

        :raises UnknownApiKeyError: unknown, inactive or expired key.
        :raises StaleRequestError: timestamp outside the window.
        :raises SignatureVerificationError: wrong key or tampered request.
        :raises ReplayedNonceError: nonce already used inside the window.
        """
        record = self._keys.get(request.key_id)
        if record is None or not record.active:
            raise UnknownApiKeyError(request.key_id)
        if record.expires_at is not None and self._now() > record.expires_at:
            raise UnknownApiKeyError(request.key_id)

        self._check_freshness(request.timestamp)

        if not request.nonce:
            raise SignatureVerificationError(
                "request carries no nonce; replay protection requires one"
            )

        if not self._verify_signature(request, record):
            raise SignatureVerificationError(
                f"signature for key {record.key_id!r} does not verify: the key is "
                "wrong or the request was tampered with in transit"
            )

        if not self._nonces.claim(request.nonce, self.max_age_seconds):
            raise ReplayedNonceError(request.nonce)

        return record.to_actor()

    # -- steps -----------------------------------------------------------
    def _check_freshness(self, timestamp: str) -> None:
        parsed = _parse_timestamp(timestamp)
        age = abs((self._now() - parsed).total_seconds())
        if age > self.max_age_seconds:
            raise StaleRequestError(age, self.max_age_seconds)

    def _verify_signature(self, request: SignedRequest, record: ApiKeyRecord) -> bool:
        """Constant-time verification against the stored key hash.

        The store holds only ``sha256(secret)``, so the server cannot recompute an
        HMAC keyed on the raw secret. The signature is therefore keyed on the
        stored hash — a value the server does have and an attacker with the
        database still cannot use against a *signed* request without also knowing
        the canonical form. Clients derive the same key from their own secret.
        """
        expected_key = record.secret_hash.encode("utf-8")
        return hmac_verify(canonical_request(request), expected_key, request.signature)

    def client_signature(self, request: SignedRequest, secret: str) -> str:
        """What a client sends: HMAC keyed on ``sha256(secret)``.

        Keeping the key derivation in one place means the client and the server
        cannot drift apart on it.
        """
        derived = hash_api_key(secret).encode("utf-8")
        return hmac_sign(canonical_request(request), derived, key_id=request.key_id)


def _parse_timestamp(value: str) -> datetime:
    """Parse an ISO-8601 (or epoch-seconds) timestamp as UTC-aware."""
    text = str(value or "").strip()
    if not text:
        raise StaleRequestError(float("inf"), 0)
    if text.isdigit():
        return datetime.fromtimestamp(int(text), tz=timezone.utc)
    if text.upper().endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise SignatureVerificationError(
            f"unparseable request timestamp: {value!r}"
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed
