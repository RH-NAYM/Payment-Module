"""Encryption service built on audited AEAD primitives (``cryptography``).

We never hand-roll a cipher, hash, or MAC. AES-GCM (``cryptography``'s
``AESGCM``) provides authenticated encryption with integrity checking. Each
encryption uses a fresh random nonce, and the payload records the key version
used so rotating the *current* key never breaks decrypting older data.

Security properties / invariants
--------------------------------
* Keys are 256-bit (32-byte) AES keys, keyed by a version label.
* ``EncryptedPayload`` carries ``key_version`` + ``nonce`` + ``ciphertext``.
* Decryption always selects the key by the version recorded in the payload.
* Errors never expose keys, plaintext, or ciphertext.
* No framework, no provider SDK — only the audited ``cryptography`` library.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from payment_core.security.redact import REDACTED

__all__ = [
    "EncryptedPayload",
    "EncryptionError",
    "EncryptionService",
    "UnknownKeyVersionError",
]


class EncryptionError(Exception):
    """Base for encryption/decryption failures.

    The message must never carry key, plaintext, or ciphertext material.
    """


class UnknownKeyVersionError(EncryptionError):
    """Raised when a payload references a key version we no longer hold.

    Deliberately excludes the key and bytes; only the (non-secret) label is
    touched, and even that is kept minimal.
    """


@dataclass(frozen=True)
class EncryptedPayload:
    """Self-contained encrypted blob with its key version and nonce.

    ``to_bytes`` / ``from_bytes`` are a stable wire/storage format:
    ``[1-byte version length][version utf-8][12-byte nonce][ciphertext]``.
    """

    key_version: str
    nonce: bytes
    ciphertext: bytes

    def to_bytes(self) -> bytes:
        raw_version = self.key_version.encode("utf-8")
        if len(raw_version) > 255:
            raise ValueError("key version label is too long (max 255 bytes)")
        header = bytes([len(raw_version)]) + raw_version
        return header + self.nonce + self.ciphertext

    @classmethod
    def from_bytes(cls, raw: bytes) -> "EncryptedPayload":
        if not raw:
            raise ValueError("empty encrypted payload")
        version_len = raw[0]
        if version_len == 0:
            raise ValueError("malformed encrypted payload (empty version)")
        version_start = 1
        version_end = version_start + version_len
        if version_end > len(raw):
            raise ValueError("malformed encrypted payload (truncated version)")
        version = raw[version_start:version_end].decode("utf-8")
        nonce_start = version_end
        nonce = raw[nonce_start : nonce_start + 12]
        ciphertext = raw[nonce_start + 12 :]
        return cls(key_version=version, nonce=nonce, ciphertext=ciphertext)


class EncryptionService:
    """Key-versioned AES-GCM authenticated encryption.

    :param keys: ``{version_label: 32-byte AES-256 key}``. Multiple versions may
        coexist so decrypting old data keeps working after a rotation.
    :param current_key_version: the version used for new encryptions. Defaults
        to the max string label when omitted.
    """

    NONCE_SIZE = 12
    KEY_BYTES = 32

    def __init__(
        self,
        keys: Mapping[str, bytes],
        *,
        current_key_version: str | None = None,
    ) -> None:
        normalized: dict[str, bytes] = {}
        for version, key in keys.items():
            if not isinstance(version, str) or not version:
                raise ValueError("key version labels must be non-empty strings")
            if not isinstance(key, bytes) or len(key) != self.KEY_BYTES:
                raise ValueError(
                    f"key for version {version!r} must be exactly "
                    f"{self.KEY_BYTES} bytes"
                )
            normalized[version] = key
        if not normalized:
            raise ValueError("at least one encryption key is required")

        self._keys = normalized
        if current_key_version is None:
            current_key_version = max(normalized)
        if current_key_version not in normalized:
            raise ValueError("current_key_version is not present in the key set")
        self.current_key_version = current_key_version

    def public_versions(self) -> tuple[str, ...]:
        """Sorted tuple of held key version labels (metadata only)."""
        return tuple(sorted(self._keys))

    def encrypt(self, plaintext: bytes, key_version: str | None = None) -> EncryptedPayload:
        """Encrypt ``plaintext`` under ``key_version`` (or the current key)."""
        if not isinstance(plaintext, bytes):
            raise TypeError("plaintext must be bytes")
        version = key_version if key_version is not None else self.current_key_version
        if version not in self._keys:
            raise UnknownKeyVersionError(
                f"no encryption key is held for version ({REDACTED})."
            )
        nonce = os.urandom(self.NONCE_SIZE)
        ciphertext = AESGCM(self._keys[version]).encrypt(nonce, plaintext, None)
        return EncryptedPayload(key_version=version, nonce=nonce, ciphertext=ciphertext)

    def decrypt(self, payload: EncryptedPayload) -> bytes:
        """Decrypt ``payload``, selecting the key by its recorded version."""
        if not isinstance(payload, EncryptedPayload):
            raise TypeError("payload must be an EncryptedPayload")
        version = payload.key_version
        if version not in self._keys:
            raise UnknownKeyVersionError(
                f"no encryption key is held for version ({REDACTED})."
            )
        try:
            return AESGCM(self._keys[version]).decrypt(
                payload.nonce, payload.ciphertext, None
            )
        except Exception as exc:  # noqa: BLE001 - surface a safe, generic error
            raise EncryptionError(
                "decryption failed: the ciphertext failed integrity/authentication "
                "check or was malformed."
            ) from exc
