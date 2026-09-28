"""Role-based access control (master spec §23, §66, Task 15).

Seven roles, granular permissions, and one enforcement helper both gateways call:
:func:`require_permission`. The design rules:

* **No role is administrative by default.** ``ROLE_PERMISSIONS`` is explicit for
  every role; there is no wildcard and no "inherits everything" edge. Even
  :attr:`Role.SUPER_ADMIN` holds an enumerated grant set, so adding a new
  permission does not silently widen anybody's access — a new permission is
  granted to nobody until someone writes it down.
* **An actor with no roles can do nothing.** The default is deny.
* **Permissions are granular verbs on nouns**, not coarse levels, so
  "can read payments" and "can refund payments" are genuinely separable —
  which is the whole point for a payment system, where reading and moving money
  are very different privileges.
* **Enforcement raises.** :func:`require_permission` raises
  :exc:`PermissionDeniedError`; there is no boolean-returning variant that a
  caller can forget to check (:func:`has_permission` exists for UI/branching, but
  the enforcement path is the raising one).
* Framework-free: stdlib only.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from uuid import UUID

__all__ = [
    "ROLE_PERMISSIONS",
    "Actor",
    "Permission",
    "PermissionDeniedError",
    "Role",
    "has_permission",
    "permissions_for",
    "require_permission",
]


class Role(str, Enum):
    """The seven §23 roles."""

    SUPER_ADMIN = "SUPER_ADMIN"
    ADMIN = "ADMIN"
    FINANCE = "FINANCE"
    SUPPORT = "SUPPORT"
    AUDITOR = "AUDITOR"
    DEVELOPER = "DEVELOPER"
    READ_ONLY = "READ_ONLY"


class Permission(str, Enum):
    """Granular permissions. ``noun.verb``, deliberately fine-grained.

    Reading a payment and refunding one are separate permissions because they are
    separate powers: support staff need the first and must not have the second.
    """

    PAYMENT_READ = "payment.read"
    PAYMENT_CREATE = "payment.create"
    PAYMENT_CAPTURE = "payment.capture"
    PAYMENT_CANCEL = "payment.cancel"
    PAYMENT_REFUND = "payment.refund"
    TRANSACTION_READ = "transaction.read"
    REFUND_READ = "refund.read"
    RECONCILIATION_RUN = "reconciliation.run"
    RECONCILIATION_RESOLVE = "reconciliation.resolve"
    MERCHANT_MANAGE = "merchant.manage"
    CREDENTIAL_MANAGE = "credential.manage"
    AUDIT_READ = "audit.read"
    WEBHOOK_REPLAY = "webhook.replay"
    USER_MANAGE = "user.manage"


# Every role's grant is written out in full. No wildcards, no inheritance: a
# permission added to this enum is granted to nobody until it is listed here.
ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    # Platform operations. Broad, but still enumerated — not "all".
    Role.SUPER_ADMIN: frozenset(
        {
            Permission.PAYMENT_READ,
            Permission.PAYMENT_CREATE,
            Permission.PAYMENT_CAPTURE,
            Permission.PAYMENT_CANCEL,
            Permission.PAYMENT_REFUND,
            Permission.TRANSACTION_READ,
            Permission.REFUND_READ,
            Permission.RECONCILIATION_RUN,
            Permission.RECONCILIATION_RESOLVE,
            Permission.MERCHANT_MANAGE,
            Permission.CREDENTIAL_MANAGE,
            Permission.AUDIT_READ,
            Permission.WEBHOOK_REPLAY,
            Permission.USER_MANAGE,
        }
    ),
    # Tenant administration. Notably NOT credential.manage: handling provider
    # credentials is a separate, deliberately narrower privilege.
    Role.ADMIN: frozenset(
        {
            Permission.PAYMENT_READ,
            Permission.PAYMENT_CREATE,
            Permission.PAYMENT_CAPTURE,
            Permission.PAYMENT_CANCEL,
            Permission.PAYMENT_REFUND,
            Permission.TRANSACTION_READ,
            Permission.REFUND_READ,
            Permission.RECONCILIATION_RUN,
            Permission.MERCHANT_MANAGE,
            Permission.AUDIT_READ,
            Permission.USER_MANAGE,
        }
    ),
    # Money movement and reconciliation, but no user or merchant administration.
    Role.FINANCE: frozenset(
        {
            Permission.PAYMENT_READ,
            Permission.PAYMENT_CAPTURE,
            Permission.PAYMENT_REFUND,
            Permission.TRANSACTION_READ,
            Permission.REFUND_READ,
            Permission.RECONCILIATION_RUN,
            Permission.RECONCILIATION_RESOLVE,
            Permission.AUDIT_READ,
        }
    ),
    # Customer support: can see a payment and cancel an unsettled one, but may
    # NOT refund — returning money is a finance privilege.
    Role.SUPPORT: frozenset(
        {
            Permission.PAYMENT_READ,
            Permission.PAYMENT_CANCEL,
            Permission.TRANSACTION_READ,
            Permission.REFUND_READ,
        }
    ),
    # Read-only across the evidence trail. Cannot touch money at all.
    Role.AUDITOR: frozenset(
        {
            Permission.PAYMENT_READ,
            Permission.TRANSACTION_READ,
            Permission.REFUND_READ,
            Permission.AUDIT_READ,
        }
    ),
    # Integration work: create test payments, replay a webhook while debugging.
    # No refunds, no credentials, no user management.
    Role.DEVELOPER: frozenset(
        {
            Permission.PAYMENT_READ,
            Permission.PAYMENT_CREATE,
            Permission.TRANSACTION_READ,
            Permission.REFUND_READ,
            Permission.WEBHOOK_REPLAY,
        }
    ),
    Role.READ_ONLY: frozenset(
        {
            Permission.PAYMENT_READ,
            Permission.TRANSACTION_READ,
            Permission.REFUND_READ,
        }
    ),
}

assert set(ROLE_PERMISSIONS) == set(Role), (  # noqa: S101
    "every Role must have an explicit permission set — a role with no entry "
    "would be a silent deny-all or, worse, invite a wildcard fallback"
)


class PermissionDeniedError(Exception):
    """The actor lacks the required permission.

    Carries the actor, the permission and the actor's roles so the audit trail can
    record exactly what was refused and why.
    """

    as_http_status = 403

    def __init__(self, actor: Actor, permission: Permission) -> None:
        self.actor = actor
        self.permission = permission
        roles = ", ".join(sorted(role.value for role in actor.roles)) or "<none>"
        super().__init__(
            f"Actor {actor.actor_id!r} is not permitted to {permission.value}. "
            f"Roles held: {roles}. No role grants administrative access by "
            "default; the permission must be explicitly assigned."
        )


@dataclass(frozen=True)
class Actor:
    """Who is acting: identity, tenant, and assigned roles.

    Roles are *assigned*, never inferred. An actor constructed with no roles can
    do nothing, which is the correct default for an unauthenticated or
    partially-provisioned principal.
    """

    actor_id: str
    tenant_id: UUID | None = None
    roles: frozenset[Role] = frozenset()
    #: Permissions granted to this actor directly, on top of its roles — e.g. a
    #: narrowly-scoped API key. Never a substitute for a role check.
    extra_permissions: frozenset[Permission] = frozenset()
    #: An API key may be minted with a subset of its owner's permissions. When
    #: set, the effective grant is intersected with it, so a leaked key cannot do
    #: more than it was issued for.
    restricted_to: frozenset[Permission] | None = None

    def __post_init__(self) -> None:
        if not self.actor_id:
            raise ValueError("actor_id must be non-empty")
        object.__setattr__(self, "roles", frozenset(self.roles))
        object.__setattr__(self, "extra_permissions", frozenset(self.extra_permissions))
        if self.restricted_to is not None:
            object.__setattr__(self, "restricted_to", frozenset(self.restricted_to))
        for role in self.roles:
            if not isinstance(role, Role):
                raise TypeError(f"roles must contain Role members, got {role!r}")

    @property
    def permissions(self) -> frozenset[Permission]:
        """The actor's effective permissions (roles + extras, then restricted)."""
        granted = set(self.extra_permissions)
        for role in self.roles:
            granted |= ROLE_PERMISSIONS[role]
        if self.restricted_to is not None:
            granted &= self.restricted_to
        return frozenset(granted)


def permissions_for(roles: Iterable[Role]) -> frozenset[Permission]:
    """The union of the permissions granted by ``roles``."""
    granted: set[Permission] = set()
    for role in roles:
        if not isinstance(role, Role):
            raise TypeError(f"expected Role members, got {role!r}")
        granted |= ROLE_PERMISSIONS[role]
    return frozenset(granted)


def has_permission(actor: Actor, permission: Permission) -> bool:
    """Non-raising check, for branching and UI. Not the enforcement path."""
    if not isinstance(permission, Permission):
        raise TypeError("permission must be a Permission member")
    return permission in actor.permissions


def require_permission(actor: Actor, permission: Permission) -> None:
    """Enforce ``permission``. The single check both gateways call.

    :raises PermissionDeniedError: if the actor does not hold it.
    :raises TypeError: for a non-``Actor``/non-``Permission`` argument — a typo'd
        permission string must fail loudly, never silently pass.
    """
    if not isinstance(actor, Actor):
        raise TypeError(
            "require_permission needs an Actor; an unauthenticated request has "
            "no actor and must be rejected before this point."
        )
    if not isinstance(permission, Permission):
        raise TypeError("permission must be a Permission member")
    if permission not in actor.permissions:
        raise PermissionDeniedError(actor, permission)
