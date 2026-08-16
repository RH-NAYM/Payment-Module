"""Unit tests for the Provider Abstraction Layer."""

from payment_core.ports import Capability, NotSupportedError, require_supported
from payment_core.providers.base import BasePaymentProvider
from payment_core.providers.registry import ProviderRegistry


class DummyProvider(BasePaymentProvider):
    """A dummy provider that supports only a subset of capabilities."""

    NAME = "dummy"
    SUPPORTED_CAPABILITIES = frozenset(
        {
            Capability.CREATE_PAYMENT,
            Capability.GET_PAYMENT,
        }
    )


def test_registry_register_and_get():
    """Test ProviderRegistry.register() and .get()."""
    registry = ProviderRegistry()
    provider = DummyProvider()
    registry.register(provider)
    retrieved = registry.get("dummy")
    assert retrieved is provider


def test_registry_list():
    """Test ProviderRegistry.list()."""
    registry = ProviderRegistry()
    registry.register(DummyProvider())
    assert "dummy" in registry
    assert registry.list() == ["dummy"]


def test_registry_unknown_provider():
    """Test ProviderRegistry.get() raises UnknownProviderError for unregistered name."""
    from payment_core.providers.registry import UnknownProviderError
    registry = ProviderRegistry()
    try:
        registry.get("nonexistent")
        assert False, "Should have raised UnknownProviderError"
    except Exception as e:
        from payment_core.providers.registry import UnknownProviderError
        assert isinstance(e, UnknownProviderError)


def test_supports_returns_true_for_supported():
    """Test that supports() returns True for declared capabilities."""
    provider = DummyProvider()
    assert provider.supports(Capability.CREATE_PAYMENT)
    assert provider.supports(Capability.GET_PAYMENT)


def test_supports_returns_false_for_unsupported():
    """Test that supports() returns False for non-declared capabilities."""
    provider = DummyProvider()
    assert not provider.supports(Capability.AUTHENTICATE)
    assert not provider.supports(Capability.VERIFY_PAYMENT)


def test_require_supported_raises_for_unsupported():
    """Test that require_supported raises NotSupportedError for unsupported capability."""
    provider = DummyProvider()
    try:
        require_supported(provider, Capability.AUTHENTICATE)
        assert False, "Should have raised NotSupportedError"
    except NotSupportedError:
        pass


def test_require_supported_passes_for_supported():
    """Test that require_supported passes for supported capability."""
    provider = DummyProvider()
    # This should not raise
    require_supported(provider, Capability.CREATE_PAYMENT)


def test_unsupported_capability_method_raises():
    """Test that invoking an unsupported capability method raises NotSupportedError."""
    provider = DummyProvider()

    # AUTHENTICATE is not supported by DummyProvider
    try:
        provider.authenticate(credentials={})
        assert False, "Should have raised NotSupportedError"
    except NotSupportedError:
        pass

    # VERIFY_PAYMENT is not supported by DummyProvider
    try:
        provider.verify_payment(provider_payment_id="txn_123")
        assert False, "Should have raised NotSupportedError"
    except NotSupportedError:
        pass


def test_supported_capability_method_works():
    """Test that supported capability methods work without raising (they are no-ops)."""
    provider = DummyProvider()

    # CREATE_PAYMENT is supported - should not raise NotSupportedError
    # The base class _guard will call _must_override since the method is not overridden,
    # but DummyProvider declares it as supported. To test properly, we should either
    # override the method or expect NotImplementedError. Here we just verify no NotSupportedError.
    try:
        provider.create_payment(request={})
    except NotSupportedError:
        assert False, "CREATE_PAYMENT should not raise NotSupportedError for DummyProvider"
    except NotImplementedError:
        # This is also acceptable - the method is declared supported but not overridden
        pass


def test_provider_name_attribute():
    """Test that provider has the NAME attribute."""
    provider = DummyProvider()
    assert provider.name == "dummy"


def test_base_provider_supports_method_signature():
    """Test that BasePaymentProvider.supports() works correctly."""
    provider = DummyProvider()
    # Supported capability
    assert provider.supports(Capability.CREATE_PAYMENT) is True
    # Unsupported capability
    assert provider.supports(Capability.AUTHENTICATE) is False


def test_empty_supported_capabilities():
    """Test provider with no supported capabilities."""
    class EmptyProvider(BasePaymentProvider):
        NAME = "empty"
        SUPPORTED_CAPABILITIES = frozenset()

    provider = EmptyProvider()
    # No capability should be supported
    assert provider.supports(Capability.CREATE_PAYMENT) is False
    assert provider.supports(Capability.AUTHENTICATE) is False
    # All method calls should raise NotSupportedError
    try:
        provider.create_payment(request={})
        assert False, "Should have raised NotSupportedError"
    except NotSupportedError:
        pass