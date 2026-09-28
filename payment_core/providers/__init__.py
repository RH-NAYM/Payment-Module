"""Payment core — provider adapters and the registry (Tasks 06, 11, 18).

Business logic never imports a concrete adapter. It registers them once — usually
at application startup via :func:`default_registry` — and resolves them by name
through :class:`~payment_core.providers.registry.ProviderRegistry`, then calls them
through the Task 06 port with :meth:`supports` checks. There is no
``if provider == "bkash"`` anywhere in the platform, and adding a provider means
registering an adapter, not editing business logic.

Adapters are imported lazily by :func:`default_registry` rather than at package
import time, so importing ``payment_core.providers`` does not pull in every
adapter module (and, once they are real, their configuration and any SDK).

Implementation status (Task 18, §55): only :class:`MockProvider` implements a real
protocol — a deliberately synthetic one for testing. The seven real-provider
adapters are truthful skeletons: they declare their capabilities, carry their
configuration models and DTOs, and raise ``NotImplementedError`` with
``TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)`` for every protocol operation,
because no official documentation or sandbox credentials are available in this
environment. See ``docs/09_PROVIDER_INTEGRATION.md``.
"""

from __future__ import annotations

from payment_core.providers.registry import (
    ProviderNameError,
    ProviderRegistry,
    UnknownProviderError,
)

__all__ = [
    "ADAPTER_PATHS",
    "ProviderNameError",
    "ProviderRegistry",
    "UnknownProviderError",
    "default_registry",
    "load_adapter",
]

#: Registry name → ``module:class`` for every adapter shipped with the platform.
#: Resolved lazily so importing this package stays cheap and SDK-free.
ADAPTER_PATHS: dict[str, str] = {
    "mock": "payment_core.providers.mock.adapter:MockProvider",
    # Mobile financial services
    "bkash": "payment_core.providers.bkash.adapter:BkashProvider",
    "nagad": "payment_core.providers.nagad.adapter:NagadProvider",
    "rocket": "payment_core.providers.rocket.adapter:RocketProvider",
    "upay": "payment_core.providers.upay.adapter:UpayProvider",
    # Cards (through an acquirer — see the adapters' docstrings)
    "visa": "payment_core.providers.visa.adapter:VisaProvider",
    "mastercard": "payment_core.providers.mastercard.adapter:MastercardProvider",
    # Bank transfer / internet banking
    "banking": "payment_core.providers.banking.adapter:BankingProvider",
}


def load_adapter(name: str) -> type:
    """Import and return one adapter class by registry name.

    :raises UnknownProviderError: if ``name`` is not a shipped adapter.
    """
    try:
        path = ADAPTER_PATHS[name]
    except KeyError:
        raise UnknownProviderError(
            f"No adapter named {name!r} ships with this platform. Known adapters: "
            + ", ".join(sorted(ADAPTER_PATHS))
        ) from None
    module_name, _, class_name = path.partition(":")
    import importlib

    return getattr(importlib.import_module(module_name), class_name)


def default_registry(*names: str) -> ProviderRegistry:
    """Build a registry containing the named adapters (default: all of them).

    This is what an application calls at startup. Because registration is by name,
    a deployment enables only the providers it actually has credentials for —
    registering an unconfigured adapter is harmless (it raises loudly if used), but
    keeping the registry to the enabled set means an unconfigured provider is never
    even reachable.
    """
    wanted = names or tuple(ADAPTER_PATHS)
    registry = ProviderRegistry()
    for name in wanted:
        registry.register(load_adapter(name))
    return registry
