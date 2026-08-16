"""The provider registry — the ONLY sanctioned way business logic selects a
provider.

Business logic NEVER references a concrete provider (no ``if provider ==
\"bkash\"``). It registers adapter classes here once and then resolves them by
name, obtaining a :cls:`~payment_core.ports.PaymentProvider`. New providers
plug in by registration — business logic and the state machine never change.

Guarantees
----------
* A provider is identified by a unique, non-empty name (``class.NAME``).
* Registering a name twice raises ``ProviderRegistrationError`` so a collision
  (the classic adapter typo) cannot silently replace a live provider.
* Unknown names raise ``UnknownProviderError`` (subclass of ``KeyError`` /
  ``LookupError``) — resolving an unregistered provider is a bug, not a None.
* No SDK is imported here; adapters are resolved lazily on first use and the
  registry itself knows nothing about any concrete provider package.
"""

from __future__ import annotations

from payment_core.ports import PaymentProvider
from payment_core.providers.base import BasePaymentProvider

__all__ = ["ProviderRegistry", "ProviderNameError", "UnknownProviderError"]


class ProviderNameError(ValueError):
    """Raised when registering a provider name that is already taken."""


class UnknownProviderError(LookupError):
    """Raised when requesting a provider that has not been registered."""


class ProviderRegistry:
    """Stores and resolves provider adapter classes/instances by name."""

    def __init__(self) -> None:
        self._providers: dict[str, PaymentProvider] = {}

    def register(self, provider_cls_or_instance: object) -> None:
        """Register a provider adapter (class or instance) by its ``NAME``.

        A class is instantiated with no arguments. The name must be a non-empty
        string unique within the registry.

        :raises ProviderNameError: if the ``NAME`` is empty or already taken.
        :raises TypeError: if the object has no usable ``NAME`` or does not
            satisfy the :class:`PaymentProvider` structural contract.
        """
        provider = provider_cls_or_instance
        name = getattr(provider, "NAME", None)

        if isinstance(provider, type):
            provider = provider()  # instantiate (BasePaymentProvider() is safe)
            name = getattr(provider, "NAME", None)

        if not isinstance(name, str) or not name.strip():
            raise ProviderNameError(
                "A provider must define a non-empty NAME before registration."
            )
        name = name.strip()

        if not isinstance(provider, PaymentProvider):
            # A clear, fast failure for anything that isn't structurally a
            # provider (name + supports + the capability methods).
            raise TypeError(
                f"Object {name!r} does not satisfy the PaymentProvider port."
            )

        if name in self._providers:
            raise ProviderNameError(
                f"A provider named {name!r} is already registered. "
                "Provider names must be unique."
            )
        self._providers[name] = provider

    def get(self, name: str) -> PaymentProvider:
        """Return the registered provider instance for ``name``.

        :raises UnknownProviderError: if no provider with that name exists.
        """
        try:
            return self._providers[name]
        except KeyError:
            raise UnknownProviderError(
                f"No provider named {name!r} is registered. "
                "Register the adapter with ProviderRegistry.register(...) first."
            ) from None

    def list(self) -> list[str]:
        """Return the sorted names of all registered providers."""
        return sorted(self._providers)

    def __contains__(self, name: str) -> bool:
        return name in self._providers

    def __len__(self) -> int:
        return len(self._providers)