"""Celery background jobs for the Django gateway (§34, Task 17).

The same three jobs the FastAPI gateway schedules through ARQ — queued webhook
processing, scheduled reconciliation, dead-letter handling — each a thin wrapper
over the same ``payment_core`` callable. Nothing here re-implements behaviour that
lives in the core; ``run_reconciliation_batch`` is the shared entry point precisely
so neither scheduler leaks into it.

The §34 guarantees, and how they are met:

* **Retries** are the retry engine's decision, not the queue's. Celery's own
  ``autoretry``/``max_retries`` is set to zero retries for the money-moving paths,
  because Celery would retry on a schedule it chose, without the error
  classification or the idempotency guard that make a repeat safe.
* **Timeouts** are explicit and bounded (``soft_time_limit`` / ``time_limit`` from
  configuration) — never unbounded, so a hung provider call cannot pin a worker
  forever.
* **Idempotency**: the webhook job resumes an already-persisted event, so a
  redelivery is caught by the pipeline's event-id dedup rather than processed
  twice. :func:`reconcile` is naturally idempotent — it re-reads state and
  re-verifies against the provider on every run.
* **Dead-letter** is an explicit, loud job, not a silent drop.

Celery is an optional import: the task functions are plain callables, so this
module (and its tests) work without a broker. ``@shared_task`` is applied only when
Celery is installed.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any
from uuid import UUID

from django_gateway.apps import services
from django_gateway.config.gateway_settings import get_gateway_settings
from payment_core.services.reconciliation import run_reconciliation_batch

__all__ = [
    "CELERY_BEAT_SCHEDULE",
    "celery_app",
    "handle_dead_letter",
    "process_webhook_event",
    "reconcile",
]

logger = logging.getLogger(__name__)


def _shared_task(**options: Any) -> Callable[[Callable], Callable]:
    """``celery.shared_task`` when Celery is installed, else a no-op decorator.

    Keeps the jobs importable and unit-testable without a broker, which is also
    what lets the tests exercise the retry/idempotency behaviour directly.
    """
    try:
        from celery import shared_task  # type: ignore[import-not-found]
    except ImportError:

        def passthrough(func: Callable) -> Callable:
            func.delay = lambda *a, **k: func(*a, **k)  # type: ignore[attr-defined]
            return func

        return passthrough
    settings = get_gateway_settings()
    options.setdefault("soft_time_limit", settings.CELERY_TASK_SOFT_TIME_LIMIT_SECONDS)
    options.setdefault("time_limit", settings.CELERY_TASK_TIME_LIMIT_SECONDS)
    # Retries belong to the retry engine, which classifies the failure and checks
    # idempotency first. Celery must not retry a money-moving task on its own.
    options.setdefault("max_retries", 0)
    options.setdefault("acks_late", True)
    return shared_task(**options)


@_shared_task(name="payments.process_webhook_event")
def process_webhook_event(*, request: Any, event: Any, parsed: Any, attempt: int = 1) -> str:
    """Finish processing a queued webhook (Task 12 stages 8-11).

    The request handler already verified the signature and the timestamp, ran the
    replay check and persisted the event; this resumes from there. A queued webhook
    therefore cannot be used to smuggle an unverified notification into the
    pipeline, and a redelivery is short-circuited by the event-id dedup.
    """
    outcome = services.build_webhook_pipeline().process_queued(
        request, event, parsed, attempt=attempt
    )
    logger.info(
        "webhook_job_finished",
        extra={
            "event": "webhook_job_finished",
            "status": outcome.status.value,
            "attempt": attempt,
        },
    )
    return outcome.status.value


@_shared_task(name="payments.reconcile")
def reconcile(tenant_id: str | None = None) -> dict[str, int]:
    """Scheduled reconciliation batch (Task 13), via Celery beat.

    Idempotent by construction: it re-reads local state and re-verifies against the
    provider each run, so running it twice cannot double-apply anything.
    """
    settings = get_gateway_settings()
    report = run_reconciliation_batch(
        uow_factory=services.get_unit_of_work_factory(),
        provider=services.get_provider(),
        config=services.build_reconciliation_config(settings),
        tenant_id=UUID(tenant_id) if tenant_id else None,
    )
    summary = {
        "scanned": report.scanned,
        "repaired": len(report.repaired),
        "matched": len(report.matched),
        "needs_review": len(report.needs_review),
        "deferred": len(report.deferred),
    }
    # A run that flags work for humans must be visible, not buried in a count.
    logger.log(
        logging.WARNING if summary["needs_review"] else logging.INFO,
        "reconciliation_batch_finished",
        extra={"event": "reconciliation_batch_finished", **summary},
    )
    return summary


@_shared_task(name="payments.handle_dead_letter")
def handle_dead_letter(
    *,
    operation: str | None,
    error_class: str,
    detail: str,
    reference: str | None = None,
) -> None:
    """Record an operation the retry engine gave up on.

    Deliberately not an automatic retry: blindly repeating an exhausted
    money-moving operation is how a double charge happens. It needs a human or a
    reconciliation pass, so this logs at error level.
    """
    logger.error(
        "operation_dead_lettered",
        extra={
            "event": "operation_dead_lettered",
            "operation": operation,
            "error_class": error_class,
            "reference": reference,
            # A redacted summary from the caller, never a raw provider body.
            "detail": detail,
        },
    )


#: Celery beat schedule for the periodic reconciliation sweep. The interval is
#: configuration (§39), not a constant.
CELERY_BEAT_SCHEDULE = {
    "reconcile-stuck-payments": {
        "task": "payments.reconcile",
        "schedule": float(get_gateway_settings().RECONCILIATION_INTERVAL_SECONDS),
    }
}


def celery_app():  # pragma: no cover - requires Celery and a broker
    """Build the Celery application.

    Separate from import time so the module stays importable without Celery, and so
    a test run never tries to reach a broker.
    """
    from celery import Celery  # type: ignore[import-not-found]

    settings = get_gateway_settings()
    app = Celery("payment_gateway", broker=settings.CELERY_BROKER_URL)
    app.conf.update(
        task_soft_time_limit=settings.CELERY_TASK_SOFT_TIME_LIMIT_SECONDS,
        task_time_limit=settings.CELERY_TASK_TIME_LIMIT_SECONDS,
        task_acks_late=True,
        # Never silently re-run a money-moving task: see the module docstring.
        task_default_retry_delay=0,
        broker_connection_retry_on_startup=True,
        beat_schedule=CELERY_BEAT_SCHEDULE,
        timezone="UTC",
    )
    app.autodiscover_tasks(["django_gateway.workers"])
    return app
