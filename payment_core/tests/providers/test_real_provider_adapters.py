"""Task 18 — real-provider adapter contract tests (§26, §55).

No official documentation or sandbox credentials are available in this environment,
so the adapters are skeletons. These tests verify the things that must hold anyway,
and that are easy to get wrong:

* every adapter satisfies the Task 06 port and registers in the registry;
* every declared-but-unimplemented capability raises ``NotImplementedError``
  carrying ``TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)`` — never a fake
  success, and in particular ``verify_webhook`` never returns ``True``;
* no adapter declares a capability it reports as unsupported, and none silently
  returns ``None``;
* **no code path anywhere in the provider package stores or accepts PAN, CVV, PIN
  or magnetic-stripe data** (§26), asserted against the source itself;
* no fabricated endpoints or credentials are baked into source;
* the adapters wire correctly into the Task 12 pipeline and the registry, proven
  with the Task 11 ``MockProvider`` standing in for a real one.
"""
from __future__ import annotations

import inspect
import pathlib
import re
import unittest
from decimal import Decimal
from uuid import uuid4

from payment_core.money import Money
from payment_core.ports import Capability, PaymentProvider
from payment_core.ports.payment_provider import NotSupportedError
from payment_core.providers import ADAPTER_PATHS, default_registry, load_adapter
from payment_core.providers.banking import BankingProvider
from payment_core.providers.bkash import BkashProvider
from payment_core.providers.cards import (
    FORBIDDEN_CARD_FIELDS,
    CardBrand,
    CardDataRejected,
    CardTokenReference,
    HostedCheckoutSession,
    assert_no_card_data,
    mask_last_four,
)
from payment_core.providers.config import (
    Environment,
    ProviderConfig,
    ProviderNotConfiguredError,
    TimeoutPolicy,
)
from payment_core.providers.mastercard import MastercardProvider
from payment_core.providers.nagad import NagadProvider
from payment_core.providers.rocket import RocketProvider
from payment_core.providers.upay import UpayProvider
from payment_core.providers.visa import VisaProvider
from payment_core.tests.providers.mock.scenarios import make_payment

TODO_MARKER = "TODO(REQUIRES OFFICIAL PROVIDER DOCUMENTATION)"

REAL_ADAPTERS = (
    BkashProvider,
    NagadProvider,
    RocketProvider,
    UpayProvider,
    VisaProvider,
    MastercardProvider,
    BankingProvider,
)
CARD_ADAPTERS = (VisaProvider, MastercardProvider)
WALLET_ADAPTERS = (BkashProvider, NagadProvider, RocketProvider, UpayProvider)

AMOUNT = Money(Decimal("100.00"), "BDT")
PROVIDER_PACKAGE = pathlib.Path(
    inspect.getfile(BkashProvider)
).resolve().parents[1]


def _configured(cls):
    """An adapter with plausible-shaped configuration, so config is not the blocker.

    The values are obviously fake and local — the point is to get past
    configuration validation so the *NotImplementedError* is what surfaces.
    """
    instance = cls()
    config = ProviderConfig(
        provider=cls.NAME,
        environment=Environment.SANDBOX,
        base_url="https://sandbox.invalid/",
        credentials={
            name: "test-value" for name in instance.config.required_credentials
        },
        required_credentials=instance.config.required_credentials,
    )
    return cls(config=config)


class PortConformanceTests(unittest.TestCase):
    def test_every_adapter_satisfies_the_provider_port(self):
        for cls in REAL_ADAPTERS:
            with self.subTest(provider=cls.NAME):
                self.assertIsInstance(cls(), PaymentProvider)

    def test_every_adapter_has_a_unique_non_empty_name(self):
        names = [cls.NAME for cls in REAL_ADAPTERS]
        self.assertEqual(len(names), len(set(names)))
        for name in names:
            self.assertTrue(name.strip())

    def test_every_shipped_adapter_registers(self):
        registry = default_registry()
        self.assertEqual(set(registry.list()), set(ADAPTER_PATHS))

    def test_a_deployment_can_register_only_the_providers_it_has(self):
        registry = default_registry("mock", "bkash")
        self.assertEqual(registry.list(), ["bkash", "mock"])
        from payment_core.providers.registry import UnknownProviderError

        with self.assertRaises(UnknownProviderError):
            registry.get("nagad")

    def test_adapters_are_resolved_lazily_by_name(self):
        self.assertIs(load_adapter("bkash"), BkashProvider)

    def test_business_logic_never_needs_a_provider_name_conditional(self):
        """Every adapter is reachable purely through the registry + capabilities."""
        registry = default_registry()
        for name in registry.list():
            provider = registry.get(name)
            with self.subTest(provider=name):
                # The only questions business logic ever asks.
                self.assertTrue(hasattr(provider, "supports"))
                self.assertIsInstance(provider.supports(Capability.REFUND), bool)


class CapabilityTruthfulnessTests(unittest.TestCase):
    def test_declared_capabilities_are_reported_as_supported(self):
        for cls in REAL_ADAPTERS:
            provider = cls()
            for capability in cls.SUPPORTED_CAPABILITIES:
                with self.subTest(provider=cls.NAME, capability=capability):
                    self.assertTrue(provider.supports(capability))

    def test_undeclared_capabilities_raise_not_supported(self):
        for cls in REAL_ADAPTERS:
            provider = cls()
            undeclared = set(Capability) - set(cls.SUPPORTED_CAPABILITIES)
            for capability in undeclared:
                with self.subTest(provider=cls.NAME, capability=capability):
                    self.assertFalse(provider.supports(capability))

    def test_banking_honestly_reports_refund_as_unsupported(self):
        """A bank transfer cannot be reversed by API, so it must not claim it can."""
        banking = BankingProvider()
        for capability in (
            Capability.REFUND,
            Capability.GET_REFUND,
            Capability.CAPTURE,
            Capability.AUTHORIZE,
            Capability.CANCEL,
        ):
            with self.subTest(capability=capability):
                self.assertFalse(banking.supports(capability))
                with self.assertRaises(NotSupportedError):
                    if capability is Capability.REFUND:
                        banking.refund(make_payment(amount=AMOUNT), AMOUNT)
                    elif capability is Capability.GET_REFUND:
                        banking.get_refund("r-1")
                    elif capability is Capability.CAPTURE:
                        banking.capture(make_payment(amount=AMOUNT))
                    elif capability is Capability.AUTHORIZE:
                        banking.authorize(make_payment(amount=AMOUNT))
                    else:
                        banking.cancel(make_payment(amount=AMOUNT))

    def test_cards_declare_authorize_because_cards_separate_auth_from_capture(self):
        for cls in CARD_ADAPTERS:
            with self.subTest(provider=cls.NAME):
                self.assertTrue(cls().supports(Capability.AUTHORIZE))

    def test_wallets_declare_refund_and_reconciliation(self):
        for cls in WALLET_ADAPTERS:
            provider = cls()
            with self.subTest(provider=cls.NAME):
                self.assertTrue(provider.supports(Capability.REFUND))
                self.assertTrue(provider.supports(Capability.RECONCILIATION))


class FailLoudlyTests(unittest.TestCase):
    """Every unimplemented operation raises with the required marker."""

    def _invoke(self, provider, capability: Capability):
        payment = make_payment(amount=AMOUNT, provider_payment_id="p-1")
        calls = {
            Capability.AUTHENTICATE: lambda: provider.authenticate(object()),
            Capability.CREATE_PAYMENT: lambda: provider.create_payment(object()),
            Capability.INITIATE_CHECKOUT: lambda: provider.initiate_checkout(None),
            Capability.GET_PAYMENT: lambda: provider.get_payment("p-1"),
            Capability.VERIFY_PAYMENT: lambda: provider.verify_payment("p-1"),
            Capability.AUTHORIZE: lambda: provider.authorize(payment),
            Capability.CAPTURE: lambda: provider.capture(payment),
            Capability.CANCEL: lambda: provider.cancel(payment),
            Capability.REFUND: lambda: provider.refund(payment, AMOUNT),
            Capability.GET_REFUND: lambda: provider.get_refund("r-1"),
            Capability.WEBHOOK_VERIFICATION: lambda: provider.verify_webhook(
                payload={"a": "b"}, signature="s", timestamp="t"
            ),
            Capability.WEBHOOK_PARSING: lambda: provider.parse_webhook({"a": "b"}),
            Capability.RECONCILIATION: lambda: provider.reconcile_transaction("t-1"),
        }
        return calls[capability]()

    def test_every_declared_capability_raises_not_implemented_with_the_marker(self):
        for cls in REAL_ADAPTERS:
            provider = _configured(cls)
            for capability in sorted(cls.SUPPORTED_CAPABILITIES, key=lambda c: c.value):
                with self.subTest(provider=cls.NAME, capability=capability.value):
                    with self.assertRaises(NotImplementedError) as caught:
                        self._invoke(provider, capability)
                    self.assertIn(TODO_MARKER, str(caught.exception))

    def test_no_capability_ever_returns_a_fake_success(self):
        """A returned value would be a fabricated success. Nothing may return."""
        for cls in REAL_ADAPTERS:
            provider = _configured(cls)
            for capability in cls.SUPPORTED_CAPABILITIES:
                with self.subTest(provider=cls.NAME, capability=capability.value):
                    try:
                        result = self._invoke(provider, capability)
                    except NotImplementedError:
                        continue
                    self.fail(
                        f"{cls.NAME}.{capability.value} returned {result!r} instead "
                        "of raising: an unimplemented operation must never appear to "
                        "succeed."
                    )

    def test_verify_webhook_never_returns_true(self):
        """The most dangerous stub: a True here accepts forged webhooks."""
        for cls in REAL_ADAPTERS:
            provider = _configured(cls)
            with self.subTest(provider=cls.NAME):
                with self.assertRaises(NotImplementedError):
                    provider.verify_webhook(
                        payload={"any": "thing"}, signature="forged", timestamp="now"
                    )

    def test_an_unconfigured_adapter_reports_it_rather_than_guessing(self):
        for cls in REAL_ADAPTERS:
            with self.subTest(provider=cls.NAME):
                with self.assertRaises(ProviderNotConfiguredError):
                    cls().ensure_configured()

    def test_every_adapter_module_carries_the_required_marker(self):
        for cls in REAL_ADAPTERS:
            source = pathlib.Path(inspect.getfile(cls)).read_text(encoding="utf-8")
            with self.subTest(provider=cls.NAME):
                self.assertIn(TODO_MARKER, source)


class NoFabricationTests(unittest.TestCase):
    """Task 18: never invent endpoints, credentials, or auth schemes."""

    def test_no_adapter_hardcodes_a_provider_endpoint(self):
        # A real provider hostname in source would be an invented endpoint.
        suspicious = re.compile(
            r"https?://(?!sandbox\.invalid|localhost|127\.0\.0\.1)[a-z0-9.-]+",
            re.IGNORECASE,
        )
        offenders: list[str] = []
        for cls in REAL_ADAPTERS:
            path = pathlib.Path(inspect.getfile(cls))
            for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                for match in suspicious.finditer(line):
                    offenders.append(f"{path.name}:{number}: {match.group(0)}")
        self.assertFalse(
            offenders, "invented provider endpoints found:\n" + "\n".join(offenders)
        )

    def test_no_adapter_ships_a_credential_value(self):
        for cls in REAL_ADAPTERS:
            config = cls().config
            with self.subTest(provider=cls.NAME):
                self.assertEqual(
                    config.credentials,
                    {},
                    "credential values must come from the environment, never source",
                )
                self.assertEqual(config.base_url, "", "no endpoint may be defaulted")

    def test_config_repr_never_leaks_a_credential(self):
        config = ProviderConfig(
            provider="bkash", required_credentials=("app_key",)
        ).with_credentials(app_key="super-secret-value")
        self.assertNotIn("super-secret-value", repr(config))
        self.assertIn("[REDACTED]", repr(config))

    def test_no_adapter_claims_compliance_or_approval(self):
        """GLOBAL_RULES: never claim PCI DSS compliance or regulatory approval.

        Matched per *sentence* and only where the phrase is asserted rather than
        denied — the adapters deliberately contain disclaimers ("this is **not** a
        claim of PCI DSS compliance"), which are the opposite of a violation and
        must not be flagged.
        """
        claims = (
            "pci dss compliant",
            "pci-dss compliant",
            "pci compliant",
            "fully compliant",
            "pci dss compliance",
            "regulatory approval",
            "bangladesh bank approved",
            "certified by",
        )
        # A sentence that denies the claim is fine; one that asserts it is not.
        denials = ("not", "never", "no ", "nothing", "without", "cannot", "outside")
        offenders: list[str] = []
        for path in PROVIDER_PACKAGE.rglob("*.py"):
            text = path.read_text(encoding="utf-8").lower().replace("\n", " ")
            for sentence in re.split(r"(?<=[.;:])\s+", text):
                for phrase in claims:
                    if phrase in sentence and not any(
                        denial in sentence for denial in denials
                    ):
                        offenders.append(f"{path.name}: {sentence.strip()[:120]!r}")
        self.assertFalse(
            offenders, "compliance claims found:\n" + "\n".join(offenders)
        )

    def test_the_card_adapters_do_carry_an_explicit_disclaimer(self):
        """The flip side: the compliance limitation must be stated, not merely absent."""
        for cls in CARD_ADAPTERS:
            source = pathlib.Path(inspect.getfile(cls)).read_text(encoding="utf-8").lower()
            with self.subTest(provider=cls.NAME):
                self.assertIn("not", source)
                self.assertTrue(
                    "pci" in source and "compliance" in source,
                    "a card adapter must state its PCI scope limitation explicitly",
                )

    def test_timeouts_are_bounded_and_finite(self):
        for cls in REAL_ADAPTERS:
            timeouts = cls().config.timeouts
            with self.subTest(provider=cls.NAME):
                for value in (
                    timeouts.connect_seconds,
                    timeouts.read_seconds,
                    timeouts.write_seconds,
                ):
                    self.assertGreater(value, 0)
                    self.assertLess(value, 120)

    def test_an_infinite_timeout_is_refused(self):
        with self.assertRaises(ValueError):
            TimeoutPolicy(read_seconds=float("inf"))
        with self.assertRaises(ValueError):
            TimeoutPolicy(read_seconds=0)


class PciArchitectureTests(unittest.TestCase):
    """§26: the card architecture, verified regardless of credential availability."""

    def test_no_module_in_the_provider_package_mentions_a_storable_card_field(self):
        """The core assertion: no code path stores PAN/CVV/track data.

        Scans assignments and attribute definitions across the whole provider
        package. The deny-list names appear only inside ``cards.py``'s own
        deny-list and in documentation prose, never as a field or variable a value
        could be assigned to.
        """
        assignment = re.compile(
            r"^\s*(?:self\.)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*[^=]",
        )
        offenders: list[str] = []
        for path in PROVIDER_PACKAGE.rglob("*.py"):
            if path.name == "cards.py":
                continue  # its deny-list legitimately names the fields
            for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                match = assignment.match(line)
                if not match:
                    continue
                normalized = re.sub(r"[\s_\-.]+", "", match.group("name")).lower()
                if normalized in FORBIDDEN_CARD_FIELDS:
                    offenders.append(f"{path.relative_to(PROVIDER_PACKAGE)}:{number}: {line.strip()}")
        self.assertFalse(
            offenders,
            "a cardholder-data field is assigned somewhere in the provider "
            "package:\n" + "\n".join(offenders),
        )

    def test_the_card_reference_has_no_field_for_card_data(self):
        fields = set(CardTokenReference.__dataclass_fields__)
        for forbidden in ("pan", "card_number", "cvv", "cvc", "track2", "pin"):
            with self.subTest(field=forbidden):
                self.assertNotIn(forbidden, fields)
        self.assertEqual(
            fields,
            {
                "provider",
                "token",
                "brand",
                "last_four",
                "expiry_month",
                "expiry_year",
                "provider_transaction_id",
                "metadata",
            },
            "the storable field set is fixed; adding to it needs a deliberate review",
        )

    def test_inbound_card_data_is_rejected_not_redacted(self):
        for payload in (
            {"card_number": "4111111111111111"},
            {"cvv": "123"},
            {"cardNumber": "4111111111111111"},
            {"CARD-NUMBER": "4111111111111111"},
            {"nested": {"track2": "..."}},
            {"items": [{"pin": "1234"}]},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(CardDataRejected):
                    assert_no_card_data(payload)

    def test_safe_payloads_pass(self):
        assert_no_card_data(
            {"token": "tok_1", "brand": "VISA", "last_four": "4242", "amount": "10.00"}
        )

    def test_card_adapters_reject_card_data_in_a_webhook(self):
        for cls in CARD_ADAPTERS:
            provider = _configured(cls)
            with self.subTest(provider=cls.NAME):
                with self.assertRaises(CardDataRejected):
                    provider.verify_webhook(
                        payload={"pan": "4111111111111111"},
                        signature="s",
                        timestamp="t",
                    )
                with self.assertRaises(CardDataRejected):
                    provider.parse_webhook({"cvv": "123"})

    def test_card_adapters_reject_card_data_in_a_checkout_request(self):
        from payment_core.providers.visa.adapter import VisaProviderCheckoutRequest

        with self.assertRaises(CardDataRejected):
            VisaProviderCheckoutRequest(
                amount=AMOUNT,
                order_reference="o-1",
                return_url="https://merchant.invalid/return",
                meta={"card_number": "4111111111111111"},
            )

    def test_a_token_reference_holds_only_permitted_metadata(self):
        reference = VisaProvider.token_reference(
            token="tok_abc", last_four="4242", expiry_month=12, expiry_year=2030
        )
        self.assertEqual(reference.brand, CardBrand.VISA)
        self.assertEqual(reference.display, "Visa •••• 4242")
        with self.assertRaises(CardDataRejected):
            VisaProvider.token_reference(
                token="tok_abc", metadata={"cvv": "123"}
            )

    def test_last_four_must_be_exactly_four_digits(self):
        """A longer value would mean a PAN was passed. Refuse it."""
        with self.assertRaises(ValueError):
            CardTokenReference(provider="visa", token="t", last_four="4111111111111111")
        with self.assertRaises(ValueError):
            mask_last_four("4111111111111111")

    def test_mastercard_brand_is_declared(self):
        reference = MastercardProvider.token_reference(token="tok_m", last_four="5454")
        self.assertEqual(reference.brand, CardBrand.MASTERCARD)
        self.assertEqual(reference.display, "Mastercard •••• 5454")

    def test_a_hosted_session_requires_a_redirect_url(self):
        with self.assertRaises(ValueError):
            HostedCheckoutSession(provider="visa", session_id="s", redirect_url="")

    def test_a_hosted_session_rejects_card_data_in_metadata(self):
        with self.assertRaises(CardDataRejected):
            HostedCheckoutSession(
                provider="visa",
                session_id="s",
                redirect_url="https://acquirer.invalid/pay",
                metadata={"pan": "4111111111111111"},
            )


class PipelineWiringTests(unittest.TestCase):
    """The adapters wire into the registry and pipeline, proven with the mock."""

    def test_the_pipeline_accepts_any_registered_provider(self):
        from payment_core.services.webhook_pipeline import WebhookPipeline
        from payment_core.tests.fakes import FakeStore, FakeUnitOfWork

        store = FakeStore()
        registry = default_registry()
        for name in registry.list():
            with self.subTest(provider=name):
                # Constructing the pipeline against each adapter proves the shape is
                # compatible; only the mock can actually complete a delivery.
                pipeline = WebhookPipeline(
                    uow_factory=lambda: FakeUnitOfWork(store),
                    provider=registry.get(name),
                )
                self.assertIs(pipeline.provider, registry.get(name))

    def test_a_skeleton_providers_webhook_fails_closed_in_the_pipeline(self):
        """An unimplemented verifier must reject, never accept."""
        from payment_core.domain.enums import WebhookEventStatus
        from payment_core.services.webhook_pipeline import (
            WebhookPipeline,
            WebhookRequest,
        )
        from payment_core.tests.fakes import FakeStore, FakeUnitOfWork

        store = FakeStore()
        tenant_id = uuid4()
        pipeline = WebhookPipeline(
            uow_factory=lambda: FakeUnitOfWork(store),
            provider=_configured(BkashProvider),
        )
        outcome = pipeline.process(
            WebhookRequest(
                provider_name="bkash",
                tenant_id=tenant_id,
                payload={"event_id": "e-1", "status": "COMPLETED"},
                signature="forged",
                timestamp="2026-09-26T00:00:00Z",
            )
        )
        self.assertEqual(
            outcome.status,
            WebhookEventStatus.REJECTED,
            "an unimplemented verifier must fail closed, not accept the webhook",
        )
        self.assertEqual(store.payments, {})

    def test_reconciliation_reports_an_unimplementable_provider_rather_than_guessing(
        self,
    ):
        from datetime import timedelta

        from payment_core.domain.clock import utcnow
        from payment_core.domain.enums import PaymentStatus
        from payment_core.services.reconciliation import (
            MismatchKind,
            ReconciliationConfig,
            ReconciliationEngine,
        )
        from payment_core.tests.fakes import FakeStore, FakeUnitOfWork

        store = FakeStore()
        stuck = make_payment(
            amount=AMOUNT, provider_payment_id="p-1", status=PaymentStatus.PENDING
        )
        object.__setattr__(stuck, "updated_at", utcnow() - timedelta(hours=2))
        store.seed_payment(stuck)

        engine = ReconciliationEngine(
            uow_factory=lambda: FakeUnitOfWork(store),
            provider=_configured(BkashProvider),
            config=ReconciliationConfig(stale_after=timedelta(minutes=15)),
        )
        report = engine.run_batch()
        self.assertEqual(report.scanned, 1)
        # It must not repair anything: there is no verified provider answer.
        self.assertEqual(report.repaired, ())
        self.assertEqual(
            store.payments[stuck.payment_id].status, PaymentStatus.PENDING
        )


if __name__ == "__main__":
    unittest.main()
