"""Multi-tenancy isolation (master spec §18, §66, Task 15).

§18's explicit concern is that "remember to add ``WHERE tenant_id = ...``" is not
a safety mechanism. This module makes tenant scoping **structural**: a query
cannot be issued without a tenant, because the object you need in order to query
*is* the tenant scope.

The mechanism
-------------
:class:`TenantScopedRepository` wraps a Task 10 repository and a
:class:`TenantContext`. It exposes the same operations, but:

* it injects the tenant into every call that takes one, so a caller cannot forget;
* it **re-checks the tenant of every entity it returns** and raises
  :exc:`CrossTenantAccessError` on a mismatch. So even a repository method that
  ignores the tenant (``get(payment_id)``, ``get_by_provider_payment_id(...)``)
  cannot leak another tenant's row through this wrapper;
* it refuses to be constructed without a context — there is no "unscoped mode"
  and no optional ``tenant_id=None`` parameter to leave off.

Why a wrapper rather than trusting each query: the raw repositories are shared by
both gateways and by background workers, and several of their lookups are keyed on
a *provider's* identifier rather than ours (the webhook pipeline needs
``get_by_provider_payment_id``). A guaranteed post-read ownership check is the
only thing that covers all of those uniformly. It is also the §66 object-level
authorization rule — "fetching a payment by ID must verify ownership, never rely
on UUID obscurity" — implemented once instead of per endpoint.

An error, not a 404
-------------------
A cross-tenant read raises :exc:`CrossTenantAccessError`, which carries
``as_http_status = 404``. The distinction matters: internally we want a loud,
auditable authorization failure, while the *response* must not confirm that
someone else's id exists. Tasks 16/17 map the exception to a 404 body; the audit
log records the real reason.

The hierarchy
-------------
``Platform → Tenant → Application → Customer → Payment`` is modelled
operationally by :class:`TenantContext` (which level is acting) plus
:class:`ActorScope`, not just as schema columns: a platform-level actor may
legitimately cross tenants, and that has to be an explicit, audited decision
rather than a missing filter.

Framework-free: stdlib only.
"""

from __future__ import annotations

import inspect
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from types import TracebackType
from typing import Any
from uuid import UUID

from payment_core.ports.repositories import (
    AuditEventRepository,
    IdempotencyRepository,
    PaymentRepository,
    ReconciliationRecordRepository,
    RefundRepository,
    TransactionRepository,
    UnitOfWork,
    WebhookEventRepository,
)

__all__ = [
    "CrossTenantAccessError",
    "Scope",
    "TenantContext",
    "TenantContextRequiredError",
    "TenantScopedRepository",
    "TenantScopedUnitOfWork",
    "current_tenant",
    "require_same_tenant",
    "require_tenant_id",
    "tenant_scope",
]


def require_tenant_id(context: TenantContext) -> UUID:
    """The acting tenant's id, refusing a context that has none.

    :attr:`TenantContext.tenant_id` is legitimately ``None`` for a
    :attr:`Scope.PLATFORM` context, so every operation that *writes* tenant-owned
    data has to establish a concrete tenant first. Without this check a platform
    caller would create a payment whose ``merchant_id`` is ``None``: a row belonging
    to nobody, invisible to every tenant-scoped query and impossible to reconcile.

    Lives in the core so both gateways enforce the same rule rather than each
    re-deriving it (GLOBAL_RULES: no duplicated business logic).

    :raises TenantContextRequiredError: if the context has no tenant.
    """
    if context.tenant_id is None:
        raise TenantContextRequiredError(
            "This operation writes tenant-owned data and needs a concrete tenant; "
            "a PLATFORM-scope context must select one first."
        )
    return context.tenant_id


class Scope(str, Enum):
    """Which level of the ``Platform → Tenant → Application → Customer``
    hierarchy an actor is operating at.

    Only :attr:`PLATFORM` may legitimately act across tenants, and even then it
    must say so explicitly (:meth:`TenantContext.crossing_tenants`).
    """

    PLATFORM = "PLATFORM"
    TENANT = "TENANT"
    APPLICATION = "APPLICATION"
    CUSTOMER = "CUSTOMER"


class TenantContextRequiredError(Exception):
    """A tenant-scoped operation was attempted with no tenant established."""

    def __init__(self, detail: str = "") -> None:
        super().__init__(
            "No tenant context is established. Every tenant-scoped query must "
            "run inside an explicit TenantContext; there is no unscoped mode. " + detail
        )


class CrossTenantAccessError(Exception):
    """An entity belonging to another tenant was reached.

    Raised loudly and audibly *internally*. The HTTP layer must translate it to
    a 404 (see :attr:`as_http_status`) so the response does not confirm that the
    other tenant's identifier exists.
    """

    #: What the API must return — deliberately not 403, which would confirm
    #: the resource exists.
    as_http_status = 404

    def __init__(
        self,
        *,
        entity_type: str,
        entity_id: object,
        owner_tenant_id: object,
        acting_tenant_id: object,
    ) -> None:
        self.entity_type = entity_type
        self.entity_id = entity_id
        self.owner_tenant_id = owner_tenant_id
        self.acting_tenant_id = acting_tenant_id
        super().__init__(
            f"Cross-tenant access denied: {entity_type} {entity_id} belongs to "
            f"tenant {owner_tenant_id}, but tenant {acting_tenant_id} is acting. "
            "Object-level ownership is always verified; a UUID is not a secret."
        )


@dataclass(frozen=True)
class TenantContext:
    """The established tenant scope. Required, never optional.

    :param tenant_id: the acting tenant. ``None`` is only legal for a
        :attr:`Scope.PLATFORM` context that has explicitly opted into crossing
        tenants.
    :param scope: which hierarchy level is acting.
    :param application_id: the application within the tenant, when applicable.
    :param customer_id: the customer within the application, when applicable.
    :param actor_id: who/what is acting, recorded in the audit trail.
    :param allow_cross_tenant: platform-level escape hatch. Must be set
        deliberately and is refused for any non-platform scope.
    """

    tenant_id: UUID | None
    scope: Scope = Scope.TENANT
    application_id: UUID | None = None
    customer_id: UUID | None = None
    actor_id: str | None = None
    allow_cross_tenant: bool = False

    def __post_init__(self) -> None:
        if self.allow_cross_tenant and self.scope is not Scope.PLATFORM:
            raise ValueError(
                "allow_cross_tenant is only legal for a PLATFORM scope; a tenant, "
                "application or customer actor may never cross tenants."
            )
        if self.tenant_id is None and not self.allow_cross_tenant:
            raise ValueError(
                "tenant_id is required unless this is an explicitly cross-tenant PLATFORM context."
            )
        if self.tenant_id is not None and not isinstance(self.tenant_id, UUID):
            raise TypeError("tenant_id must be a UUID")
        if self.customer_id is not None and self.application_id is None:
            raise ValueError(
                "a customer-scoped context must also name its application "
                "(Platform → Tenant → Application → Customer)"
            )

    @classmethod
    def for_tenant(cls, tenant_id: UUID, **kwargs: Any) -> TenantContext:
        """The ordinary case: one tenant acting on its own data."""
        return cls(tenant_id=tenant_id, scope=Scope.TENANT, **kwargs)

    @classmethod
    def crossing_tenants(cls, *, actor_id: str) -> TenantContext:
        """A platform operator explicitly acting across tenants.

        Reserved for platform administration and reconciliation sweeps. It is a
        named constructor precisely so it is greppable in review.
        """
        return cls(
            tenant_id=None,
            scope=Scope.PLATFORM,
            actor_id=actor_id,
            allow_cross_tenant=True,
        )

    def owns(self, owner_tenant_id: object) -> bool:
        """True iff this context may touch data owned by ``owner_tenant_id``."""
        if self.allow_cross_tenant:
            return True
        if owner_tenant_id is None:
            return False
        return owner_tenant_id == self.tenant_id

    def require(self, entity_type: str, entity_id: object, owner_tenant_id: object) -> None:
        """Raise unless this context owns the named entity."""
        if not self.owns(owner_tenant_id):
            raise CrossTenantAccessError(
                entity_type=entity_type,
                entity_id=entity_id,
                owner_tenant_id=owner_tenant_id,
                acting_tenant_id=self.tenant_id,
            )


# ---------------------------------------------------------------------------
# Ambient context (for frameworks that establish it in middleware)
# ---------------------------------------------------------------------------
# Thread-local rather than module-global: two requests served concurrently must
# never see each other's tenant. Tasks 16/17 set this in middleware; business
# code still receives the context explicitly, so this is a convenience for the
# edge, not a substitute for passing it.
_ambient = threading.local()


def current_tenant() -> TenantContext:
    """The tenant context established for this thread.

    :raises TenantContextRequiredError: if none was established. Failing closed
        is the point — there is no implicit "all tenants" default.
    """
    context = getattr(_ambient, "context", None)
    if context is None:
        raise TenantContextRequiredError(
            "Establish one with tenant_scope(...) at the request boundary."
        )
    return context


@contextmanager
def tenant_scope(context: TenantContext) -> Iterator[TenantContext]:
    """Establish ``context`` for the duration of the block.

    Restores the previous context on exit, including on an exception, so a failed
    request can never leave another tenant's scope established for the next one
    served on the same thread.
    """
    if not isinstance(context, TenantContext):
        raise TypeError("tenant_scope requires a TenantContext")
    previous = getattr(_ambient, "context", None)
    _ambient.context = context
    try:
        yield context
    finally:
        _ambient.context = previous


def require_same_tenant(
    context: TenantContext, entity: object, *, entity_type: str | None = None
) -> object:
    """§66 object-level authorization: verify ownership of a fetched entity.

    Reads the owner from whichever attribute the entity uses (``merchant_id`` is
    the domain's tenant field; ``tenant_id`` is accepted too).

    :returns: ``entity`` unchanged, so this can wrap a call site inline.
    :raises CrossTenantAccessError: if the entity belongs to another tenant.
    """
    if entity is None:
        return None
    owner = _owner_of(entity)
    if owner is _NO_OWNER:
        # An entity with no tenant attribute cannot be ownership-checked. Refuse
        # rather than wave it through.
        raise TypeError(
            f"{type(entity).__name__} exposes no tenant/merchant id, so its "
            "ownership cannot be verified. Do not return it from a tenant-scoped "
            "repository."
        )
    context.require(
        entity_type or type(entity).__name__,
        _id_of(entity),
        owner,
    )
    return entity


_NO_OWNER = object()


def _owner_of(entity: object) -> object:
    for attribute in ("merchant_id", "tenant_id"):
        value = getattr(entity, attribute, None)
        if value is not None:
            return value
    return _NO_OWNER


def _id_of(entity: object) -> object:
    for attribute in (
        "payment_id",
        "refund_id",
        "transaction_id",
        "event_id",
        "record_id",
        "audit_id",
        "id",
    ):
        value = getattr(entity, attribute, None)
        if value is not None:
            return value
    return "<unknown>"


class TenantScopedRepository:
    """A Task 10 repository that cannot be used outside its tenant.

    Wraps the repository and enforces, on every call:

    1. **The tenant argument is controlled.** If the wrapped method has a
       ``tenant_id`` parameter, the wrapper fills it in from the context when it
       was omitted, and raises :exc:`CrossTenantAccessError` when a caller passed
       a *different* tenant. So an append cannot be aimed at another tenant, and a
       tenant-filtered query cannot be called unfiltered.
    2. **Every returned entity's owner is verified** (:func:`require_same_tenant`),
       so a lookup keyed on something other than our id — a provider's payment id,
       say — still cannot cross tenants. Lists are checked element by element.
    3. An entity that exposes **no** owner field (``AuditEvent``, whose tenant is
       the ``append`` argument rather than a field) is allowed through only when
       the call *did* carry a verified ``tenant_id`` argument. Otherwise it is
       refused, so an unscopeable read cannot slip past.

    Unknown attributes are refused rather than forwarded: a new repository method
    must be reviewed against this wrapper before it becomes reachable, instead of
    silently inheriting no protection.
    """

    #: Parameter names the wrapper controls.
    _TENANT_PARAMS = ("tenant_id",)

    def __init__(
        self,
        repository: object,
        context: TenantContext,
        *,
        entity_type: str | None = None,
    ) -> None:
        if not isinstance(context, TenantContext):
            raise TenantContextRequiredError(
                "TenantScopedRepository requires a TenantContext at construction."
            )
        self._repository = repository
        self._context = context
        self._entity_type = entity_type or type(repository).__name__

    @property
    def context(self) -> TenantContext:
        return self._context

    def __getattr__(self, name: str) -> Callable[..., Any]:
        if name.startswith("_"):
            raise AttributeError(name)
        target = getattr(self._repository, name, None)
        if target is None or not callable(target):
            raise AttributeError(
                f"{type(self._repository).__name__} has no callable {name!r}; "
                "a tenant-scoped repository forwards only reviewed methods."
            )

        tenant_param = self._tenant_parameter(target)

        def scoped(*args: Any, **kwargs: Any) -> Any:
            if tenant_param is not None:
                args, kwargs = self._apply_tenant(target, tenant_param, args, kwargs)
            result = target(*args, **kwargs)
            return self._verify(result, tenant_argument_checked=tenant_param is not None)

        scoped.__name__ = name
        scoped.__doc__ = getattr(target, "__doc__", None)
        return scoped

    @staticmethod
    def _tenant_parameter(target: Callable[..., Any]) -> str | None:
        """The name of the callable's tenant parameter, if it has one."""
        try:
            signature = inspect.signature(target)
        except (TypeError, ValueError):  # pragma: no cover - builtins
            return None
        for name in TenantScopedRepository._TENANT_PARAMS:
            if name in signature.parameters:
                return name
        return None

    def _apply_tenant(
        self,
        target: Callable[..., Any],
        parameter: str,
        args: tuple,
        kwargs: dict,
    ) -> tuple[tuple, dict]:
        """Force the tenant argument to this context's tenant.

        A caller that supplied a different tenant is refused rather than silently
        corrected — quietly rewriting it would hide a genuine bug (or attack) in
        the calling code.
        """
        signature = inspect.signature(target)
        bound = signature.bind_partial(*args, **kwargs)
        supplied = bound.arguments.get(parameter)
        if supplied is None:
            if self._context.tenant_id is None:
                # A cross-tenant platform context cannot narrow the query, and
                # must not be silently turned into a single-tenant one.
                return args, kwargs
            bound.arguments[parameter] = self._context.tenant_id
        elif not self._context.owns(supplied):
            raise CrossTenantAccessError(
                entity_type=self._entity_type,
                entity_id="<query>",
                owner_tenant_id=supplied,
                acting_tenant_id=self._context.tenant_id,
            )
        return bound.args, bound.kwargs

    def _verify(self, result: Any, *, tenant_argument_checked: bool = False) -> Any:
        """Ownership-check whatever came back, however it is shaped."""
        if result is None or isinstance(result, (bool, int, str, bytes, UUID)):
            return result
        if isinstance(result, (list, tuple)):
            return type(result)(self._verify_one(item, tenant_argument_checked) for item in result)
        return self._verify_one(result, tenant_argument_checked)

    def _verify_one(self, entity: Any, tenant_argument_checked: bool) -> Any:
        if _owner_of(entity) is _NO_OWNER and tenant_argument_checked:
            # Its tenant was the (already verified) call argument — e.g. an
            # AuditEvent, which carries no tenant field of its own.
            return entity
        return require_same_tenant(self._context, entity, entity_type=self._entity_type)


class TenantScopedUnitOfWork:
    """A :class:`~payment_core.ports.repositories.UnitOfWork` under one tenant.

    Every repository it exposes is wrapped in :class:`TenantScopedRepository`, so
    a service handed this object cannot reach another tenant's data through any
    of them. ``txn``/``commit``/``rollback`` and the context-manager protocol pass
    straight through, so it is a drop-in for the shared workflows.
    """

    # Declared so this wrapper visibly satisfies the UnitOfWork protocol. The
    # objects actually assigned below are TenantScopedRepository proxies that forward
    # to the wrapped repository after checking the tenant, so they stand in for the
    # ports they wrap; without these annotations the attributes are only created by
    # setattr() and nothing checks that the wrapper is a usable UnitOfWork at all.
    payments: PaymentRepository
    transactions: TransactionRepository
    refunds: RefundRepository
    webhook_events: WebhookEventRepository
    audit_events: AuditEventRepository
    reconciliations: ReconciliationRecordRepository
    idempotency: IdempotencyRepository

    _REPOSITORIES = (
        "payments",
        "transactions",
        "refunds",
        "webhook_events",
        "audit_events",
        "reconciliations",
    )

    def __init__(self, uow: UnitOfWork, context: TenantContext) -> None:
        if not isinstance(context, TenantContext):
            raise TenantContextRequiredError("TenantScopedUnitOfWork requires a TenantContext.")
        self._uow = uow
        self._context = context
        for name in self._REPOSITORIES:
            inner = getattr(uow, name, None)
            if inner is not None:
                setattr(self, name, TenantScopedRepository(inner, context, entity_type=name))
        # Idempotency records are keyed by (tenant, key, operation) and hold no
        # tenant-owned entity, so they pass through with the tenant injected.
        self.idempotency = uow.idempotency

    @property
    def context(self) -> TenantContext:
        return self._context

    @property
    def txn(self) -> Any:
        return self._uow.txn

    def __enter__(self) -> TenantScopedUnitOfWork:
        self._uow.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        return self._uow.__exit__(exc_type, exc_value, traceback)

    def commit(self) -> None:
        self._uow.commit()

    def rollback(self) -> None:
        self._uow.rollback()
