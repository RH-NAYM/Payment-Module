"""Secrets abstraction — the only sanctioned way modules obtain a secret.

The core reads secrets strictly through a :class:`SecretsProvider` port so no
module ever reaches into the environment directly or hard-codes a value.

Backends
--------
* :class:`EnvSecretsProvider` — **DEV/LOCAL-ONLY.** Reads from environment
  variables and/or a ``.env`` file. ``.env`` is loaded via **Pydantic Settings**
  (``pydantic_settings``) with a stdlib fallback for keys Pydantic cannot model
  (e.g. dotted secret names). It is NOT sufficient for production secret
  management and cannot rotate secrets.
* :class:`VaultSecretsProvider` — **STUB only** (integration deferred; see the
  ``TODO(REQUIRES INFRASTRUCTURE DECISION)`` marker).

Security rules (``GLOBAL_RULES``):
* Never log/print a secret value — use :func:`payment_core.security.redact`.
* Never include a secret value in an exception message.
* Prefer reading from official secrets backends over a fixed module constant.

This module imports no framework and no SDK.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping, Protocol

from payment_core.security.redact import REDACTED, redact

__all__ = [
    "EnvSecretsProvider",
    "SecretNotFoundError",
    "SecretRotationNotSupportedError",
    "SecretsProvider",
    "VaultSecretsProvider",
]


class SecretNotFoundError(Exception):
    """Raised when a named secret is absent from every configured source.

    Carries the secret *name* (never its value) so operators can identify what
    is missing without leaking anything.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(
            f"Secret {name!r} was not found in any configured secret source."
        )


class SecretRotationNotSupportedError(NotImplementedError):
    """Raised by a backend that cannot rotate a secret (e.g. environment vars)."""


class SecretsProvider(Protocol):
    """Port: obtain and rotate named secrets by a backend-agnostic label.

    Implementations MUST never log, print, or embed a secret value in an
    exception message (route any message construction through
    :func:`payment_core.security.redact`).
    """

    def get_secret(self, name: str) -> str:
        """Return the secret identified by ``name``.

        :raises SecretNotFoundError: if no source holds ``name``.
        """

    def rotate(self, name: str) -> None:
        """Rotate the secret identified by ``name``.

        Backends without rotation support must raise
        :exc:`SecretRotationNotSupportedError` rather than silently no-op.
        """


def _parse_dotenv(path: Path) -> dict[str, str]:
    """Minimal, stdlib-only ``KEY=VALUE`` parser for a ``.env`` file.

    Ignores blank lines and ``#`` comments; strips surrounding quotes. This is
    deliberately kept tiny and framework-free. Production secret management is
    out of scope for this backend regardless.
    """
    data: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        data[key.strip()] = value.strip().strip('"').strip("'")
    return data


class EnvSecretsProvider:
    """DEV/LOCAL-ONLY secret source backed by environment variables / ``.env``.

    ``.env`` values are loaded through **Pydantic Settings**
    (``pydantic_settings.BaseSettings`` with extra fields allowed). A stdlib
    fallback parser is applied as well so unusual keys Pydantic cannot model
    (e.g. dotted secret names) still load deterministically.

    Resolution order for ``get_secret(name)``:
    1. an explicit :class:`~typing.Mapping` injected at construction (used by
       tests so they never depend on the process environment), else
       ``os.environ``;
    2. overlaid with the configured ``.env`` file (via Pydantic Settings, with a
       stdlib fallback), when ``env_file`` is given and the file exists.

    .. warning::
        **Development / local testing only.** This backend is NOT secure enough
        for production: values live in plain text (process environment or on
        disk), are not encrypted, and cannot be rotated. Production must use a
        Vault / Cloud KMS backend (see :class:`VaultSecretsProvider`).
    """

    def __init__(
        self,
        env: Mapping[str, str] | None = None,
        env_file: str | None = ".env",
    ) -> None:
        self._base: dict[str, str] = dict(os.environ if env is None else env)
        self._env_file = env_file

    def _dotenv_via_pydantic(self, path: str) -> dict[str, str]:
        """Load a ``.env`` file using Pydantic Settings.

        ``extra="allow"`` lets arbitrary keys (beyond declared fields) be read.
        Lazy import keeps ``payment_core.security`` framework-free at import
        time; Pydantic is only touched when an env file is actually configured.
        """
        try:
            from pydantic_settings import BaseSettings, SettingsConfigDict
        except ImportError:  # pragma: no cover - optional dependency missing
            return {}

        class _Settings(BaseSettings):
            model_config = SettingsConfigDict(
                env_file=path,
                env_file_encoding="utf-8",
                extra="allow",
            )

        try:
            dump = _Settings().model_dump()
        except Exception:  # pragma: no cover - defensive
            return {}
        out: dict[str, str] = {}
        for key, value in dump.items():
            if value is not None and isinstance(value, (str, int, float, bool)):
                out[str(key)] = str(value)
        return out

    def _source(self) -> dict[str, str]:
        source = dict(self._base)
        if self._env_file:
            path = Path(self._env_file)
            if path.is_file():
                source.update(self._dotenv_via_pydantic(self._env_file))
                # Robust fallback for keys Pydantic Settings cannot model.
                source.update(_parse_dotenv(path))
        return source

    def get_secret(self, name: str) -> str:
        try:
            return self._source()[name]
        except KeyError:
            raise SecretNotFoundError(name) from None

    def rotate(self, name: str) -> None:
        # ``name`` is not a secret value; routing it through redact() is a
        # deliberate no-op that keeps the discipline obvious.
        raise SecretRotationNotSupportedError(
            "An environment-backed secret cannot be rotated "
            f"(requested name: {redact(name)}). "
            "Use a Vault / Cloud KMS backend for rotation."
        )


class VaultSecretsProvider:
    """Placeholder for a future Vault / Cloud KMS secret backend.

    TODO(REQUIRES INFRASTRUCTURE DECISION): which production secrets backend
    (HashiCorp Vault, AWS Secrets Manager/KMS, GCP Secret Manager) vends
    credentials is an infrastructure decision that must be made before an
    implementation can exist. This class pinpoints the future extension point
    so nothing else changes when a real backend lands.
    """

    def get_secret(self, name: str) -> str:  # pragma: no cover - deliberate stub
        raise NotImplementedError(
            "Vault/KMS secrets are not implemented yet "
            "(TODO(REQUIRES INFRASTRUCTURE DECISION)). "
            f"Requested secret name: {redact(name)}. "
            f"Expected source: {REDACTED}."
        )

    def rotate(self, name: str) -> None:  # pragma: no cover - deliberate stub
        raise NotImplementedError(
            "Vault/KMS secret rotation is not implemented yet "
            "(TODO(REQUIRES INFRASTRUCTURE DECISION)). "
            f"Requested secret name: {redact(name)}."
        )
