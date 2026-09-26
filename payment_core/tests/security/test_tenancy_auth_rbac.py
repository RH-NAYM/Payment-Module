"""Task 15 — tenancy, authentication, RBAC and rate-limiting tests.

Covers the acceptance criteria:

* fetching another tenant's payment by reusing its ID fails with an
  authorization error — not a silent success, and not a bare 404 internally
  (the error carries ``as_http_status = 404`` so the *response* leaks nothing);
* all 7 roles and all the listed permissions exist and are enforced;
* HMAC verification covers a valid signature, a tampered body, an expired
  timestamp and a replayed nonce;
* rate limits are configurable along all five dimensions, never hardcoded.
"""
from __future__ import annotations

import os
import threading
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from uuid import uuid4

from payment_core.domain.enums import PaymentStatus
from payment_core.money import Money
from payment_core.security.auth import (
    ApiKeyRecord,
    HmacRequestAuthenticator,
    InMemoryApiKeyStore,
    InMemoryNonceStore,
    InvalidTokenError,
    JwtService,
    ReplayedNonceError,
    SignatureVerificationError,
    SignedRequest,
    StaleRequestError,
    TokenExpiredError,
    TokenRevokedError,
    UnknownApiKeyError,
    canonical_request,
    generate_api_key,
    hash_api_key,
)
from payment_core.security.rate_limit import (
    DEFAULT_PROFILE,
    Dimension,
    EndpointCategory,
    InMemoryRateLimiterBackend,
    RateLimitConfig,
    RateLimitExceeded,
    RateLimitRule,
    RateLimiter,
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
from payment_core.tests.fakes import FakeStore, FakeUnitOfWork
from payment_core.tests.providers.mock.scenarios import make_payment

AMOUNT = Money(Decimal("100.00"), "BDT")


# ===========================================================================
# Multi-tenancy (§18, §66)
# ===========================================================================
class TenantContextTests(unittest.TestCase):
    def test_a_context_cannot_be_unscoped_by_accident(self):
        with self.assertRaises(ValueError):
            TenantContext(tenant_id=None)

    def test_only_platform_scope_may_cross_tenants(self):
        for scope in (Scope.TENANT, Scope.APPLICATION, Scope.CUSTOMER):
            with self.subTest(scope=scope):
                with self.assertRaises(ValueError):
                    TenantContext(tenant_id=uuid4(), scope=scope, allow_cross_tenant=True)

    def test_crossing_tenants_is_an_explicit_named_decision(self):
        context = TenantContext.crossing_tenants(actor_id="platform-ops")
        self.assertIs(context.scope, Scope.PLATFORM)
        self.assertTrue(context.owns(uuid4()))

    def test_a_customer_context_must_name_its_application(self):
        with self.assertRaises(ValueError):
            TenantContext(tenant_id=uuid4(), customer_id=uuid4())

    def test_ambient_context_fails_closed_when_not_established(self):
        with self.assertRaises(TenantContextRequiredError):
            current_tenant()

    def test_tenant_scope_restores_the_previous_context_even_on_error(self):
        first = TenantContext.for_tenant(uuid4())
        with tenant_scope(first):
            self.assertIs(current_tenant(), first)
            try:
                with tenant_scope(TenantContext.for_tenant(uuid4())):
                    raise RuntimeError("boom")
            except RuntimeError:
                pass
            self.assertIs(
                current_tenant(), first, "a failed request must not leak its scope"
            )
        with self.assertRaises(TenantContextRequiredError):
            current_tenant()


class CrossTenantIsolationTests(unittest.TestCase):
    """The acceptance criterion: reusing another tenant's ID must not work."""

    def setUp(self):
        self.store = FakeStore()
        self.tenant_a = uuid4()
        self.tenant_b = uuid4()
        self.payment_a = self.store.seed_payment(
            make_payment(
                merchant_id=self.tenant_a,
                amount=AMOUNT,
                provider_payment_id="prov_a",
                status=PaymentStatus.COMPLETED,
            )
        )
        self.context_b = TenantContext.for_tenant(self.tenant_b)

    def _scoped_b(self):
        return TenantScopedUnitOfWork(FakeUnitOfWork(self.store), self.context_b)

    def test_fetching_another_tenants_payment_by_id_raises(self):
        with self._scoped_b() as uow:
            with self.assertRaises(CrossTenantAccessError) as caught:
                uow.payments.get(uow.txn, self.payment_a.payment_id)
        self.assertEqual(caught.exception.owner_tenant_id, self.tenant_a)
        self.assertEqual(caught.exception.acting_tenant_id, self.tenant_b)

    def test_the_error_maps_to_404_so_the_response_leaks_nothing(self):
        self.assertEqual(CrossTenantAccessError.as_http_status, 404)

    def test_it_is_not_a_silent_success(self):
        with self._scoped_b() as uow:
            try:
                result = uow.payments.get(uow.txn, self.payment_a.payment_id)
            except CrossTenantAccessError:
                result = "raised"
        self.assertEqual(result, "raised", "must never return the other tenant's row")

    def test_a_lookup_keyed_on_a_provider_id_is_also_blocked(self):
        # This is the path the webhook pipeline uses, and it does not take a
        # tenant argument at all — so only the post-read ownership check saves it.
        with self._scoped_b() as uow:
            with self.assertRaises(CrossTenantAccessError):
                uow.payments.get_by_provider_payment_id(uow.txn, "prov_a")

    def test_locking_read_is_also_blocked(self):
        with self._scoped_b() as uow:
            with self.assertRaises(CrossTenantAccessError):
                uow.payments.get_for_update(uow.txn, self.payment_a.payment_id)

    def test_a_tenant_filtered_query_is_forced_to_this_tenant(self):
        from payment_core.domain.clock import utcnow

        stale = make_payment(
            merchant_id=self.tenant_a, amount=AMOUNT, status=PaymentStatus.PENDING
        )
        object.__setattr__(stale, "updated_at", utcnow() - timedelta(days=1))
        self.store.seed_payment(stale)
        # find_stale takes a tenant_id, so the wrapper injects this tenant's:
        # tenant B's scan simply does not see tenant A's stuck payment.
        with self._scoped_b() as uow:
            found = uow.payments.find_stale(
                uow.txn, (PaymentStatus.PENDING,), utcnow()
            )
        self.assertEqual(found, [])

        with TenantScopedUnitOfWork(
            FakeUnitOfWork(self.store), TenantContext.for_tenant(self.tenant_a)
        ) as uow:
            found = uow.payments.find_stale(
                uow.txn, (PaymentStatus.PENDING,), utcnow()
            )
        self.assertEqual([p.payment_id for p in found], [stale.payment_id])

    def test_passing_another_tenants_id_explicitly_is_refused(self):
        # Quietly rewriting the argument would hide the bug; it raises instead.
        with self._scoped_b() as uow:
            with self.assertRaises(CrossTenantAccessError):
                uow.payments.get_by_idempotency_key(uow.txn, self.tenant_a, "k-1")

    def test_list_results_are_filtered_element_by_element(self):
        # A query with no tenant parameter cannot be narrowed, so every element of
        # the result is ownership-checked instead.
        self.store.seed_payment(
            make_payment(
                merchant_id=self.tenant_a,
                amount=AMOUNT,
                provider_payment_id="prov_a2",
                status=PaymentStatus.PENDING,
            )
        )
        with self._scoped_b() as uow:
            with self.assertRaises(CrossTenantAccessError):
                uow.payments.get_by_provider_payment_id(uow.txn, "prov_a2")

    def test_the_owning_tenant_can_read_its_own_payment(self):
        scoped = TenantScopedUnitOfWork(
            FakeUnitOfWork(self.store), TenantContext.for_tenant(self.tenant_a)
        )
        with scoped as uow:
            found = uow.payments.get(uow.txn, self.payment_a.payment_id)
        self.assertEqual(found.payment_id, self.payment_a.payment_id)

    def test_a_platform_actor_may_cross_tenants_explicitly(self):
        scoped = TenantScopedUnitOfWork(
            FakeUnitOfWork(self.store),
            TenantContext.crossing_tenants(actor_id="platform-ops"),
        )
        with scoped as uow:
            found = uow.payments.get(uow.txn, self.payment_a.payment_id)
        self.assertEqual(found.payment_id, self.payment_a.payment_id)

    def test_a_scoped_repository_cannot_be_built_without_a_context(self):
        with self.assertRaises(TenantContextRequiredError):
            TenantScopedRepository(object(), None)  # type: ignore[arg-type]

    def test_unreviewed_repository_methods_are_not_silently_forwarded(self):
        scoped = TenantScopedRepository(
            FakeUnitOfWork(self.store).payments, self.context_b
        )
        with self.assertRaises(AttributeError):
            scoped.list_every_payment_ever  # noqa: B018

    def test_require_same_tenant_refuses_an_entity_with_no_owner_field(self):
        class Anonymous:
            id = uuid4()

        with self.assertRaises(TypeError):
            require_same_tenant(self.context_b, Anonymous())


# ===========================================================================
# RBAC (§23)
# ===========================================================================
class RbacTests(unittest.TestCase):
    def test_all_seven_roles_exist(self):
        self.assertEqual(
            {role.value for role in Role},
            {
                "SUPER_ADMIN",
                "ADMIN",
                "FINANCE",
                "SUPPORT",
                "AUDITOR",
                "DEVELOPER",
                "READ_ONLY",
            },
        )

    def test_the_eight_documented_permissions_exist(self):
        for value in (
            "payment.read",
            "payment.create",
            "payment.refund",
            "transaction.read",
            "reconciliation.run",
            "merchant.manage",
            "credential.manage",
            "audit.read",
        ):
            with self.subTest(permission=value):
                self.assertIn(value, {p.value for p in Permission})

    def test_every_role_has_an_explicit_grant_set(self):
        self.assertEqual(set(ROLE_PERMISSIONS), set(Role))

    def test_an_actor_with_no_roles_can_do_nothing(self):
        actor = Actor("nobody")
        self.assertEqual(actor.permissions, frozenset())
        for permission in Permission:
            with self.subTest(permission=permission):
                with self.assertRaises(PermissionDeniedError):
                    require_permission(actor, permission)

    def test_no_role_is_admin_by_default(self):
        for role in Role:
            if role is Role.SUPER_ADMIN:
                continue
            with self.subTest(role=role):
                granted = ROLE_PERMISSIONS[role]
                self.assertNotEqual(
                    granted,
                    frozenset(Permission),
                    f"{role.value} must not hold every permission",
                )
        # Even SUPER_ADMIN's grant is enumerated, not a wildcard.
        self.assertIsInstance(ROLE_PERMISSIONS[Role.SUPER_ADMIN], frozenset)

    def test_support_can_read_but_never_refund(self):
        actor = Actor("support-1", roles={Role.SUPPORT})
        require_permission(actor, Permission.PAYMENT_READ)
        with self.assertRaises(PermissionDeniedError):
            require_permission(actor, Permission.PAYMENT_REFUND)

    def test_auditor_cannot_touch_money_at_all(self):
        actor = Actor("auditor-1", roles={Role.AUDITOR})
        require_permission(actor, Permission.AUDIT_READ)
        for forbidden in (
            Permission.PAYMENT_CREATE,
            Permission.PAYMENT_CAPTURE,
            Permission.PAYMENT_REFUND,
            Permission.PAYMENT_CANCEL,
        ):
            with self.subTest(permission=forbidden):
                with self.assertRaises(PermissionDeniedError):
                    require_permission(actor, forbidden)

    def test_credential_manage_is_reserved_to_super_admin(self):
        for role in Role:
            with self.subTest(role=role):
                holds = Permission.CREDENTIAL_MANAGE in ROLE_PERMISSIONS[role]
                self.assertEqual(holds, role is Role.SUPER_ADMIN)

    def test_each_role_is_enforced_by_require_permission(self):
        for role in Role:
            actor = Actor(f"{role.value}-1", roles={role})
            for permission in Permission:
                with self.subTest(role=role, permission=permission):
                    if permission in ROLE_PERMISSIONS[role]:
                        require_permission(actor, permission)  # no raise
                    else:
                        with self.assertRaises(PermissionDeniedError):
                            require_permission(actor, permission)

    def test_a_restricted_api_key_cannot_exceed_its_issue(self):
        actor = Actor(
            "key-1",
            roles={Role.ADMIN},
            restricted_to={Permission.PAYMENT_READ},
        )
        require_permission(actor, Permission.PAYMENT_READ)
        with self.assertRaises(PermissionDeniedError):
            require_permission(actor, Permission.PAYMENT_REFUND)

    def test_permissions_for_unions_roles(self):
        combined = permissions_for({Role.SUPPORT, Role.FINANCE})
        self.assertIn(Permission.PAYMENT_REFUND, combined)
        self.assertIn(Permission.PAYMENT_CANCEL, combined)

    def test_a_typo_permission_raises_rather_than_passing(self):
        actor = Actor("a", roles={Role.SUPER_ADMIN})
        with self.assertRaises(TypeError):
            require_permission(actor, "payment.refund")  # type: ignore[arg-type]

    def test_require_permission_rejects_a_non_actor(self):
        with self.assertRaises(TypeError):
            require_permission(None, Permission.PAYMENT_READ)  # type: ignore[arg-type]


# ===========================================================================
# JWT (§21)
# ===========================================================================
class _Clock:
    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs) -> None:
        self.now = self.now + timedelta(**kwargs)


class JwtTests(unittest.TestCase):
    def setUp(self):
        self.clock = _Clock()
        self.secret = os.urandom(32)
        self.service = JwtService(
            keys={"k1": self.secret},
            active_key_id="k1",
            default_ttl=timedelta(minutes=15),
            leeway=timedelta(0),
            now_fn=self.clock,
        )
        self.tenant = uuid4()

    def _issue(self, **kwargs):
        return self.service.issue(
            subject="user-1", tenant_id=self.tenant, roles={Role.FINANCE}, **kwargs
        )

    def test_issued_token_validates_and_round_trips_its_claims(self):
        token, claims = self._issue()
        validated = self.service.validate(token)
        self.assertEqual(validated.subject, "user-1")
        self.assertEqual(validated.tenant_id, self.tenant)
        self.assertEqual(validated.roles, frozenset({Role.FINANCE}))
        self.assertEqual(validated.jti, claims.jti)

    def test_claims_become_an_rbac_actor(self):
        _, claims = self._issue()
        actor = claims.to_actor()
        require_permission(actor, Permission.PAYMENT_REFUND)
        with self.assertRaises(PermissionDeniedError):
            require_permission(actor, Permission.CREDENTIAL_MANAGE)

    def test_scopes_narrow_the_actor_but_never_widen_it(self):
        token, _ = self._issue(scopes={Permission.PAYMENT_READ})
        actor = self.service.validate(token).to_actor()
        require_permission(actor, Permission.PAYMENT_READ)
        with self.assertRaises(PermissionDeniedError):
            require_permission(actor, Permission.PAYMENT_REFUND)

    def test_token_expires(self):
        token, _ = self._issue(ttl=timedelta(minutes=5))
        self.service.validate(token)  # still fine
        self.clock.advance(minutes=6)
        with self.assertRaises(TokenExpiredError):
            self.service.validate(token)

    def test_revoked_token_is_rejected(self):
        token, claims = self._issue()
        self.service.revoke(claims.jti)
        self.assertTrue(self.service.is_revoked(claims.jti))
        with self.assertRaises(TokenRevokedError):
            self.service.validate(token)

    def test_tampered_payload_fails_signature_verification(self):
        import base64
        import json

        token, _ = self._issue()
        header, payload, signature = token.split(".")
        decoded = json.loads(base64.urlsafe_b64decode(payload + "=="))
        decoded["roles"] = ["SUPER_ADMIN"]
        forged = (
            base64.urlsafe_b64encode(json.dumps(decoded).encode())
            .rstrip(b"=")
            .decode()
        )
        with self.assertRaises(InvalidTokenError):
            self.service.validate(f"{header}.{forged}.{signature}")

    def test_alg_none_is_refused_because_the_header_algorithm_is_ignored(self):
        import base64
        import json

        header = (
            base64.urlsafe_b64encode(
                json.dumps({"alg": "none", "typ": "JWT", "kid": "k1"}).encode()
            )
            .rstrip(b"=")
            .decode()
        )
        payload = (
            base64.urlsafe_b64encode(
                json.dumps(
                    {
                        "iss": "payment-gateway",
                        "sub": "attacker",
                        "roles": ["SUPER_ADMIN"],
                        "exp": 99999999999,
                        "jti": "x",
                    }
                ).encode()
            )
            .rstrip(b"=")
            .decode()
        )
        with self.assertRaises(InvalidTokenError):
            self.service.validate(f"{header}.{payload}.")

    def test_wrong_issuer_is_rejected(self):
        other = JwtService(
            keys={"k1": self.secret},
            active_key_id="k1",
            issuer="somebody-else",
            now_fn=self.clock,
        )
        token, _ = other.issue(subject="u", tenant_id=self.tenant, roles={Role.ADMIN})
        with self.assertRaises(InvalidTokenError):
            self.service.validate(token)

    def test_malformed_tokens_are_rejected(self):
        for bad in ("", "abc", "a.b", "a.b.c.d", "not-base64.at-all.signature"):
            with self.subTest(token=bad):
                with self.assertRaises(InvalidTokenError):
                    self.service.validate(bad)

    def test_rotation_keeps_old_tokens_valid_until_they_expire(self):
        old_token, _ = self._issue()
        self.service.rotate_key("k2", os.urandom(32))
        self.assertEqual(self.service.active_key_id, "k2")

        # A token signed by the retained old key still verifies...
        self.service.validate(old_token)
        # ...and new tokens are signed by the new key.
        new_token, _ = self._issue()
        self.assertNotEqual(old_token, new_token)
        self.service.validate(new_token)

    def test_retiring_a_key_invalidates_its_tokens_immediately(self):
        old_token, _ = self._issue()
        self.service.rotate_key("k2", os.urandom(32))
        self.service.retire_key("k1")
        with self.assertRaises(InvalidTokenError):
            self.service.validate(old_token)

    def test_the_active_key_cannot_be_retired(self):
        with self.assertRaises(ValueError):
            self.service.retire_key("k1")

    def test_a_short_signing_key_is_refused(self):
        with self.assertRaises(ValueError):
            JwtService(keys={"k": b"too-short"}, active_key_id="k")


# ===========================================================================
# API key + HMAC (§22)
# ===========================================================================
class HmacRequestTests(unittest.TestCase):
    def setUp(self):
        self.clock = _Clock()
        self.key_id, self.secret = generate_api_key()
        self.tenant = uuid4()
        self.store = InMemoryApiKeyStore(
            [
                ApiKeyRecord(
                    key_id=self.key_id,
                    secret_hash=hash_api_key(self.secret),
                    tenant_id=self.tenant,
                    roles=frozenset({Role.DEVELOPER}),
                )
            ]
        )
        self.auth = HmacRequestAuthenticator(
            key_store=self.store,
            nonce_store=InMemoryNonceStore(),
            max_age_seconds=300,
            now_fn=self.clock,
        )

    def _request(self, *, body: bytes = b'{"amount":"100.00"}', nonce: str = "n-1", **kw):
        base = SignedRequest(
            method="POST",
            path="/api/v1/payments",
            timestamp=self.clock.now.isoformat().replace("+00:00", "Z"),
            nonce=nonce,
            body=body,
            key_id=self.key_id,
            **kw,
        )
        from dataclasses import replace as _replace

        return _replace(base, signature=self.auth.client_signature(base, self.secret))

    # -- the four required cases ----------------------------------------
    def test_valid_signature_authenticates(self):
        actor = self.auth.authenticate(self._request())
        self.assertEqual(actor.actor_id, self.key_id)
        self.assertEqual(actor.tenant_id, self.tenant)
        require_permission(actor, Permission.PAYMENT_CREATE)

    def test_tampered_body_fails(self):
        from dataclasses import replace as _replace

        request = self._request()
        tampered = _replace(request, body=b'{"amount":"100000.00"}')
        with self.assertRaises(SignatureVerificationError):
            self.auth.authenticate(tampered)

    def test_expired_timestamp_fails(self):
        request = self._request()
        self.clock.advance(seconds=301)
        with self.assertRaises(StaleRequestError):
            self.auth.authenticate(request)

    def test_replayed_nonce_fails(self):
        request = self._request(nonce="replay-me")
        self.auth.authenticate(request)  # first use is fine
        with self.assertRaises(ReplayedNonceError):
            self.auth.authenticate(request)

    # -- additional coverage --------------------------------------------
    def test_tampered_path_or_method_fails(self):
        from dataclasses import replace as _replace

        request = self._request()
        for mutation in ({"path": "/api/v1/refunds"}, {"method": "DELETE"}):
            with self.subTest(mutation=mutation):
                with self.assertRaises(SignatureVerificationError):
                    self.auth.authenticate(_replace(request, **mutation))

    def test_tampered_query_string_fails(self):
        from dataclasses import replace as _replace

        request = self._request(query="limit=10")
        with self.assertRaises(SignatureVerificationError):
            self.auth.authenticate(_replace(request, query="limit=10000"))

    def test_unknown_key_is_rejected(self):
        from dataclasses import replace as _replace

        with self.assertRaises(UnknownApiKeyError):
            self.auth.authenticate(_replace(self._request(), key_id="pk_unknown"))

    def test_deactivated_key_is_rejected(self):
        request = self._request()
        self.store.deactivate(self.key_id)
        with self.assertRaises(UnknownApiKeyError):
            self.auth.authenticate(request)

    def test_expired_key_is_rejected(self):
        self.store.add(
            ApiKeyRecord(
                key_id=self.key_id,
                secret_hash=hash_api_key(self.secret),
                tenant_id=self.tenant,
                roles=frozenset({Role.DEVELOPER}),
                expires_at=self.clock.now - timedelta(days=1),
            )
        )
        with self.assertRaises(UnknownApiKeyError):
            self.auth.authenticate(self._request())

    def test_missing_nonce_is_rejected(self):
        with self.assertRaises(SignatureVerificationError):
            self.auth.authenticate(self._request(nonce=""))

    def test_a_failed_signature_does_not_burn_the_nonce(self):
        from dataclasses import replace as _replace

        good = self._request(nonce="precious")
        with self.assertRaises(SignatureVerificationError):
            self.auth.authenticate(_replace(good, body=b"tampered"))
        # The legitimate client can still use its nonce.
        self.auth.authenticate(good)

    def test_api_keys_are_stored_hashed_never_plaintext(self):
        record = self.store.get(self.key_id)
        self.assertEqual(len(record.secret_hash), 64)
        self.assertNotIn(self.secret, record.secret_hash)
        self.assertNotIn(self.secret, repr(record))

    def test_a_record_refuses_a_non_hash_secret(self):
        with self.assertRaises(ValueError):
            ApiKeyRecord(
                key_id="pk_x", secret_hash="plaintext-secret", tenant_id=self.tenant
            )

    def test_canonical_request_covers_every_signed_field(self):
        request = self._request(query="a=1")
        canonical = canonical_request(request).decode()
        self.assertIn("POST", canonical)
        self.assertIn("/api/v1/payments", canonical)
        self.assertIn("a=1", canonical)
        self.assertIn(request.nonce, canonical)
        self.assertEqual(len(canonical.split("\n")), 6)
        self.assertNotIn("amount", canonical, "the body is hashed, not embedded")

    def test_a_restricted_key_cannot_exceed_its_permissions(self):
        key_id, secret = generate_api_key()
        self.store.add(
            ApiKeyRecord(
                key_id=key_id,
                secret_hash=hash_api_key(secret),
                tenant_id=self.tenant,
                roles=frozenset({Role.ADMIN}),
                permissions=frozenset({Permission.PAYMENT_READ}),
            )
        )
        from dataclasses import replace as _replace

        base = SignedRequest(
            method="GET",
            path="/api/v1/payments",
            timestamp=self.clock.now.isoformat().replace("+00:00", "Z"),
            nonce="n-restricted",
            key_id=key_id,
        )
        request = _replace(base, signature=self.auth.client_signature(base, secret))
        actor = self.auth.authenticate(request)
        require_permission(actor, Permission.PAYMENT_READ)
        with self.assertRaises(PermissionDeniedError):
            require_permission(actor, Permission.PAYMENT_REFUND)


# ===========================================================================
# Rate limiting (§24)
# ===========================================================================
class RateLimitTests(unittest.TestCase):
    def setUp(self):
        self.backend = InMemoryRateLimiterBackend()
        self.limiter = RateLimiter(backend=self.backend, config=RateLimitConfig())
        self.tenant = uuid4()

    def test_all_five_dimensions_are_supported(self):
        self.assertEqual(
            {d.value for d in Dimension},
            {"IP", "TENANT", "API_KEY", "USER", "ENDPOINT"},
        )

    def test_every_documented_endpoint_category_has_a_default_rule(self):
        for category in EndpointCategory:
            with self.subTest(category=category):
                self.assertIn(category, DEFAULT_PROFILE)

    def test_a_limit_can_be_configured_along_each_dimension(self):
        for dimension in Dimension:
            with self.subTest(dimension=dimension):
                config = RateLimitConfig().with_rule(
                    EndpointCategory.PUBLIC_READ,
                    RateLimitRule(
                        limit=1,
                        window_seconds=60,
                        dimensions=(dimension,),
                        name=f"per-{dimension.value.lower()}",
                    ),
                )
                limiter = RateLimiter(
                    backend=InMemoryRateLimiterBackend(), config=config
                )
                identity = RequestIdentity(
                    ip="1.1.1.1",
                    tenant_id=self.tenant,
                    api_key_id="pk_1",
                    user_id="u1",
                    endpoint="/x",
                )
                self.assertTrue(
                    limiter.check(EndpointCategory.PUBLIC_READ, identity).allowed
                )
                self.assertFalse(
                    limiter.check(EndpointCategory.PUBLIC_READ, identity).allowed
                )

    def test_limits_are_not_hardcoded_at_the_call_site(self):
        tight = RateLimitConfig().with_rule(
            EndpointCategory.REFUND,
            RateLimitRule(
                limit=2, window_seconds=60, dimensions=(Dimension.TENANT,), name="refund"
            ),
        )
        limiter = RateLimiter(backend=InMemoryRateLimiterBackend(), config=tight)
        identity = RequestIdentity(tenant_id=self.tenant)
        results = [
            limiter.check(EndpointCategory.REFUND, identity).allowed for _ in range(3)
        ]
        self.assertEqual(results, [True, True, False])

    def test_different_dimension_values_get_separate_budgets(self):
        rule = RateLimitRule(
            limit=1, window_seconds=60, dimensions=(Dimension.TENANT,), name="t"
        )
        limiter = RateLimiter(
            backend=InMemoryRateLimiterBackend(),
            config=RateLimitConfig().with_rule(EndpointCategory.PAYMENT_CREATE, rule),
        )
        first = RequestIdentity(tenant_id=uuid4())
        second = RequestIdentity(tenant_id=uuid4())
        self.assertTrue(limiter.check(EndpointCategory.PAYMENT_CREATE, first).allowed)
        self.assertTrue(
            limiter.check(EndpointCategory.PAYMENT_CREATE, second).allowed,
            "one tenant's traffic must not consume another's budget",
        )
        self.assertFalse(limiter.check(EndpointCategory.PAYMENT_CREATE, first).allowed)

    def test_per_tenant_override_raises_one_tenants_ceiling_only(self):
        vip = uuid4()
        config = RateLimitConfig().with_override(
            vip,
            EndpointCategory.PAYMENT_CREATE,
            RateLimitRule(
                limit=1000,
                window_seconds=60,
                dimensions=(Dimension.TENANT,),
                name="payment_create_vip",
            ),
        )
        self.assertEqual(
            config.rule_for(EndpointCategory.PAYMENT_CREATE, vip).limit, 1000
        )
        self.assertEqual(
            config.rule_for(EndpointCategory.PAYMENT_CREATE, uuid4()).limit,
            DEFAULT_PROFILE[EndpointCategory.PAYMENT_CREATE].limit,
        )

    def test_enforce_raises_with_a_usable_retry_after(self):
        config = RateLimitConfig().with_rule(
            EndpointCategory.AUTHENTICATION,
            RateLimitRule(
                limit=1, window_seconds=45, dimensions=(Dimension.IP,), name="auth"
            ),
        )
        limiter = RateLimiter(backend=InMemoryRateLimiterBackend(), config=config)
        identity = RequestIdentity(ip="9.9.9.9")
        limiter.enforce(EndpointCategory.AUTHENTICATION, identity)
        with self.assertRaises(RateLimitExceeded) as caught:
            limiter.enforce(EndpointCategory.AUTHENTICATION, identity)
        self.assertEqual(caught.exception.as_http_status, 429)
        self.assertGreater(caught.exception.retry_after_seconds, 0)
        self.assertLessEqual(caught.exception.retry_after_seconds, 45)

    def test_the_window_resets(self):
        ticks = {"t": 0.0}
        backend = InMemoryRateLimiterBackend(time_fn=lambda: ticks["t"])
        config = RateLimitConfig().with_rule(
            EndpointCategory.PUBLIC_READ,
            RateLimitRule(
                limit=1, window_seconds=10, dimensions=(Dimension.IP,), name="pub"
            ),
        )
        limiter = RateLimiter(backend=backend, config=config)
        identity = RequestIdentity(ip="2.2.2.2")
        self.assertTrue(limiter.check(EndpointCategory.PUBLIC_READ, identity).allowed)
        self.assertFalse(limiter.check(EndpointCategory.PUBLIC_READ, identity).allowed)
        ticks["t"] = 11.0
        self.assertTrue(limiter.check(EndpointCategory.PUBLIC_READ, identity).allowed)

    def test_a_rule_must_name_at_least_one_dimension(self):
        with self.assertRaises(ValueError):
            RateLimitRule(limit=10, window_seconds=60, dimensions=())

    def test_invalid_rules_are_refused(self):
        for kwargs in ({"limit": 0}, {"window_seconds": 0}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    RateLimitRule(
                        limit=kwargs.get("limit", 10),
                        window_seconds=kwargs.get("window_seconds", 60),
                        dimensions=(Dimension.IP,),
                    )

    def test_refund_ceiling_is_tighter_than_payment_creation(self):
        self.assertLess(
            DEFAULT_PROFILE[EndpointCategory.REFUND].per_minute,
            DEFAULT_PROFILE[EndpointCategory.PAYMENT_CREATE].per_minute,
            "returning money outward deserves a lower ceiling than taking it in",
        )

    def test_the_limiter_can_be_disabled_for_load_testing(self):
        limiter = RateLimiter(
            backend=InMemoryRateLimiterBackend(),
            config=RateLimitConfig(enabled=False),
        )
        identity = RequestIdentity(ip="3.3.3.3")
        for _ in range(100):
            self.assertTrue(
                limiter.check(EndpointCategory.AUTHENTICATION, identity).allowed
            )

    def test_an_unauthenticated_request_is_still_counted(self):
        # No user id: the auth limit must still apply, by IP.
        config = RateLimitConfig().with_rule(
            EndpointCategory.AUTHENTICATION,
            RateLimitRule(
                limit=1,
                window_seconds=60,
                dimensions=(Dimension.IP, Dimension.USER),
                name="auth",
            ),
        )
        limiter = RateLimiter(backend=InMemoryRateLimiterBackend(), config=config)
        identity = RequestIdentity(ip="4.4.4.4")
        self.assertTrue(limiter.check(EndpointCategory.AUTHENTICATION, identity).allowed)
        self.assertFalse(limiter.check(EndpointCategory.AUTHENTICATION, identity).allowed)

    def test_concurrent_requests_do_not_exceed_the_limit(self):
        config = RateLimitConfig().with_rule(
            EndpointCategory.PAYMENT_CREATE,
            RateLimitRule(
                limit=10, window_seconds=60, dimensions=(Dimension.TENANT,), name="pc"
            ),
        )
        limiter = RateLimiter(backend=InMemoryRateLimiterBackend(), config=config)
        identity = RequestIdentity(tenant_id=self.tenant)
        allowed: list[bool] = []
        lock = threading.Lock()

        def hit():
            decision = limiter.check(EndpointCategory.PAYMENT_CREATE, identity)
            with lock:
                allowed.append(decision.allowed)

        threads = [threading.Thread(target=hit) for _ in range(50)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(sum(allowed), 10, "exactly the limit may pass")


if __name__ == "__main__":
    unittest.main()
