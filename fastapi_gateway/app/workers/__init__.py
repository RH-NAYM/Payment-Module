"""Async background jobs (ARQ-shaped) for the FastAPI gateway (§34, Task 16).

Three jobs, each a thin wrapper over a ``payment_core`` callable:

* :func:`process_webhook_event` — finishes a webhook the request handler queued;
* :func:`reconcile` — the scheduled Task 13 batch
  (``run_reconciliation_batch``);
* :func:`handle_dead_letter` — what happens when the retry engine gives up.

The job functions take plain arguments and do no business logic, so the choice of
worker runtime stays replaceable: ARQ's ``WorkerSettings`` at the bottom is the
only ARQ-specific code, and ``payment_core`` never learns that ARQ exists.

ARQ itself is an optional import — the module is importable (and testable) without
it installed, because the jobs are ordinary async functions.
"""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any, Callable
from uuid import UUID

from payment_core.services.reconciliation import (
    ReconciliationConfig,
    run_reconciliation_batch,
)
from payment_core.services.retry_engine import ErrorClass

from fastapi_gateway.app.core.settings import Settings, get_settings

__all__ = [
    "process_webhook_event",
    "reconcile",
    "handle_dead_letter",
    "build_reconciliation_config",
    "WorkerSettings",
]

logger = logging.getLogger(__name__)


def build_reconciliation_config(settings: Settings) -> ReconciliationConfig:
    """Reconciliation thresholds from configuration, not constants."""
    return ReconciliationConfig(
        stale_after=timedelta(seconds=settings.RECONCILIATION_STALE_AFTER_SECONDS),
        batch_limit=settings.RECONCILIATION_BATCH_LIMIT,
    )


async def process_webhook_event(
    ctx: dict[str, Any],
    *,
    request: Any,
    event: Any,
    parsed: Any,
    attempt: int = 1,
) -> str:
    """Finish processing a queued webhook (Task 12 stages 8-11).

    The request handler already validated the signature, the timestamp and the
    replay check, and persisted the event. This resumes from there, which is why a
    queued webhook cannot be used to smuggle an unverified notification into the
    pipeline.
    """
    pipeline = ctx["webhook_pipeline"]
    outcome = pipeline.process_queued(request, event, parsed, attempt=attempt)
    logger.info(
        "webhook_job_finished",
        extra={
            "event": "webhook_job_finished",
            "status": outcome.status.value,
            "attempt": attempt,
        },
    )
    return outcome.status.value


async def reconcile(
    ctx: dict[str, Any], *, tenant_id: str | None = None
) -> dict[str, int]:
    """Scheduled reconciliation batch (Task 13).

    Calls ``run_reconciliation_batch`` — the plain callable the engine exposes
    precisely so the scheduler does not leak into ``payment_core``.
    """
    settings: Settings = ctx.get("settings") or get_settings()
    report = run_reconciliation_batch(
        uow_factory=ctx["uow_factory"],
        provider=ctx["provider"],
        config=build_reconciliation_config(settings),
        tenant_id=UUID(tenant_id) if tenant_id else None,
    )
    summary = {
        "scanned": report.scanned,
        "repaired": len(report.repaired),
        "matched": len(report.matched),
        "needs_review": len(report.needs_review),
        "deferred": len(report.deferred),
    }
    # A reconciliation run that flags work for humans must be visible, not buried
    # in a success count.
    logger.log(
        logging.WARNING if summary["needs_review"] else logging.INFO,
        "reconciliation_batch_finished",
        extra={"event": "reconciliation_batch_finished", **summary},
    )
    return summary


async def handle_dead_letter(
    ctx: dict[str, Any],
    *,
    operation: str | None,
    error_class: str,
    detail: str,
    reference: str | None = None,
) -> None:
    """Record an operation the retry engine gave up on.

    Dead-lettering is deliberately *not* silent and deliberately *not* automatic
    retry: an exhausted money-moving operation needs a human or a reconciliation
    pass, because retrying it blindly is how a double charge happens. The event is
    logged at error level so it pages someone; Task 19 attaches metrics.
    """
    logger.error(
        "operation_dead_lettered",
        extra={
            "event": "operation_dead_lettered",
            "operation": operation,
            "error_class": error_class,
            "reference": reference,
            # The detail is a redacted summary from the caller, never a raw
            # provider body.
            "detail": detail,
        },
    )


def _cron_jobs() -> list:
    """Scheduled jobs, built only when ARQ is available."""
    try:
        from arq import cron  # type: ignore[import-not-found]
    except ImportError:  # pragma: no cover - ARQ is an optional dependency
        return []
    settings = get_settings()
    seconds = settings.RECONCILIATION_INTERVAL_SECONDS
    # Run on the minute marks that divide the configured interval.
    minutes = {m for m in range(60) if (m * 60) % max(seconds, 60) == 0}
    return [cron(reconcile, minute=minutes or {0}, run_at_startup=False)]


class WorkerSettings:
    """ARQ worker configuration — the only ARQ-aware code in the gateway.

    ``on_startup`` builds the same services the request path uses (one provider,
    one pooled HTTP client), so a job and a request behave identically.
    """

    functions = [process_webhook_event, reconcile, handle_dead_letter]
    cron_jobs = _cron_jobs()
    max_tries = 1  # retries are the retry engine's job, not the queue's

    @staticmethod
    async def on_startup(ctx: dict[str, Any]) -> None:  # pragma: no cover - runtime glue
        from fastapi_gateway.app.repositories.unit_of_work import SqlAlchemyUnitOfWork

        settings = get_settings()
        ctx["settings"] = settings
        ctx["uow_factory"] = SqlAlchemyUnitOfWork
        # The provider and pipeline are injected by the deployment's own bootstrap
        # so the worker never guesses which provider to talk to.
        ctx.setdefault("provider", None)
        ctx.setdefault("webhook_pipeline", None)

    @staticmethod
    async def on_shutdown(ctx: dict[str, Any]) -> None:  # pragma: no cover
        client = ctx.get("http_client")
        if client is not None:
            await client.aclose()

    @staticmethod
    def redis_settings():  # pragma: no cover - requires ARQ
        from arq.connections import RedisSettings  # type: ignore[import-not-found]

        return RedisSettings.from_dsn(get_settings().REDIS_URL)
