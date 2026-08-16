"""Domain boundary/architecture tests (Task 03).

Verifies the two non-functional acceptance criteria that are easy to break:
- `payment_core` imports NO framework/ORM/provider modules.
- `Payment` and `Settlement` are distinct entities (never conflated).
- All 14 required entities are exported from `payment_core.domain`.
"""

from __future__ import annotations

import os
import subprocess
import sys
import unittest

ALL_ENTITIES = [
    "Payment",
    "Transaction",
    "PaymentAttempt",
    "PaymentMethod",
    "Provider",
    "Merchant",
    "Customer",
    "Refund",
    "WebhookEvent",
    "Settlement",
    "ReconciliationRecord",
    "IdempotencyRecord",
    "AuditEvent",
    "RiskAssessment",
]

# Repo root so a fresh subprocess can resolve the `payment_core` package.
REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..")
)

FORBIDDEN_ROOTS = {
    "fastapi",
    "starlette",
    "uvicorn",
    "django",
    "celery",
    "redis",
    "sqlalchemy",
    "asyncpg",
    "psycopg",
    "requests",
    "httpx",
    "pydantic",  # allowed only at contracts/ports boundary (Task 06+)
}


class DomainPackageTest(unittest.TestCase):
    def test_all_14_entities_are_exported(self) -> None:
        import payment_core.domain as domain

        for name in ALL_ENTITIES:
            self.assertTrue(hasattr(domain, name), f"missing domain entity: {name}")

    def test_payment_and_settlement_are_distinct(self) -> None:
        import payment_core.domain as domain

        self.assertIsNot(domain.Payment, domain.Settlement)
        self.assertNotEqual(domain.Payment.__name__, domain.Settlement.__name__)
        payment_fields = {f.name for f in domain.Payment.__dataclass_fields__.values()}
        settlement_fields = {f.name for f in domain.Settlement.__dataclass_fields__.values()}
        self.assertNotEqual(payment_fields, settlement_fields)


class FrameworkFreeImportTest(unittest.TestCase):
    def test_importing_domain_loads_no_framework_modules(self) -> None:
        # Spawn a fresh interpreter so the check is order-independent.
        probe = (
            "import sys; import payment_core.domain; bad=[m for m in sys.modules "
            "if m.split('.')[0] in "
            + repr(sorted(FORBIDDEN_ROOTS))
            + "]; print('OK' if not bad else 'BAD:' + ','.join(sorted(bad)))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        out = proc.stdout.strip()
        self.assertTrue(out.startswith("OK"), msg=f"forbidden imports loaded: {out}")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()