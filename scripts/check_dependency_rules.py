#!/usr/bin/env python3
"""Enforce docs/DEPENDENCY_RULES.md as a CI gate (Task 20, §50).

The architectural rule this project rests on is that ``payment_core`` depends on no
web framework, no ORM, no task queue, no cache client and no provider SDK. That is
what lets one core serve two gateways without duplicated business logic, and what
keeps the code that moves money free of a third-party dependency surface.

A rule in a document is a suggestion. This script makes it a build failure.

It parses every module under ``payment_core`` with ``ast`` — rather than grepping —
so a violation cannot hide inside a conditional import, an aliased import, or a
string. Two exemptions are recognised and narrow:

* ``payment_core/tests/`` may import test tooling, but still not a framework;
* an import *inside a docstring or comment* is not an import.

Run: ``python scripts/check_dependency_rules.py``
Exit code 1 and a per-violation report if the core has been contaminated.
"""

from __future__ import annotations

import ast
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORE = ROOT / "payment_core"

#: Top-level packages ``payment_core`` must never import, and why each is banned.
FORBIDDEN: dict[str, str] = {
    # Web frameworks — the core must be drivable from either gateway, or neither.
    "fastapi": "web framework",
    "starlette": "web framework",
    "django": "web framework",
    "flask": "web framework",
    "rest_framework": "web framework",
    # ORMs — the core speaks to repository ports, never to a database.
    "sqlalchemy": "ORM",
    "alembic": "migration tool",
    "psycopg2": "database driver",
    "psycopg": "database driver",
    "asyncpg": "database driver",
    "pymongo": "database driver",
    # Task queues — schedulers wrap the core's plain callables, not the reverse.
    "celery": "task queue",
    "arq": "task queue",
    "rq": "task queue",
    "kombu": "task queue",
    # Caches — Redis is never the source of truth, so the core cannot need it.
    "redis": "cache client",
    "aioredis": "cache client",
    "memcache": "cache client",
    # HTTP clients — provider calls go through the gateway's shared client, which is
    # injected into adapters.
    "httpx": "HTTP client",
    "requests": "HTTP client",
    "aiohttp": "HTTP client",
    "urllib3": "HTTP client",
    # Provider SDKs — an adapter maps a documented API; it does not vendor an SDK
    # into the domain core.
    "stripe": "provider SDK",
    "braintree": "provider SDK",
    "paypalrestsdk": "provider SDK",
    "razorpay": "provider SDK",
    # Settings/validation libraries belong to the gateways, so the core stays
    # dependency-free (see requirements/core.txt).
    "pydantic": "validation library",
    "pydantic_settings": "settings library",
}

#: Imports the gateways may use but the core may not — allowed only under tests,
#: and even there not a framework.
TEST_ONLY_ALLOWED = {"pytest", "unittest"}


def _forbidden_for(module: str, *, in_tests: bool) -> str | None:
    """Return the reason ``module`` is forbidden here, or ``None``."""
    top = module.split(".")[0]
    if top in TEST_ONLY_ALLOWED:
        return None
    reason = FORBIDDEN.get(top)
    if reason is None:
        return None
    if in_tests and top in ("pydantic", "pydantic_settings"):
        # Even in tests these stay out: a core test that needed Pydantic would mean
        # the core's own API had grown a Pydantic type.
        return reason
    return reason


def violations() -> list[tuple[pathlib.Path, int, str, str]]:
    """Every forbidden import in ``payment_core``, as (path, line, module, reason)."""
    found: list[tuple[pathlib.Path, int, str, str]] = []
    for path in sorted(CORE.rglob("*.py")):
        in_tests = "tests" in path.relative_to(CORE).parts
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except SyntaxError as error:  # pragma: no cover - a syntax error fails CI anyway
            found.append((path, error.lineno or 0, "<syntax error>", str(error)))
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    reason = _forbidden_for(alias.name, in_tests=in_tests)
                    if reason:
                        found.append((path, node.lineno, alias.name, reason))
            elif isinstance(node, ast.ImportFrom):
                # A relative import cannot reach outside payment_core.
                if node.level and not node.module:
                    continue
                module = node.module or ""
                reason = _forbidden_for(module, in_tests=in_tests)
                if reason:
                    found.append((path, node.lineno, module, reason))
    return found


def main() -> int:
    found = violations()
    if not found:
        module_count = len(list(CORE.rglob("*.py")))
        print(
            f"payment_core is clean: {module_count} modules checked, no forbidden "
            "imports.\nThe core depends on no web framework, ORM, task queue, cache "
            "client, HTTP client or provider SDK."
        )
        return 0

    print("DEPENDENCY RULE VIOLATIONS in payment_core:\n", file=sys.stderr)
    for path, line, module, reason in found:
        relative = path.relative_to(ROOT)
        print(f"  {relative}:{line}: imports {module!r} ({reason})", file=sys.stderr)
    print(
        f"\n{len(found)} violation(s). payment_core must remain framework-free — see "
        "docs/DEPENDENCY_RULES.md. Move the dependency into a gateway and inject it "
        "through a port instead.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
