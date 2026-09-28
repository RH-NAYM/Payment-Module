"""Structured logging and metrics (master spec §29, §30, §67, Task 19).

Shared by both gateways and both workers, so one log format and one metric registry
cover the whole platform. A log format defined twice drifts, and drifted logs cannot
be queried across services — which is precisely when you need them.

Structured logging (§30)
------------------------
:class:`JsonFormatter` emits one JSON object per line with the §30 field set:
``timestamp, level, service, environment, request_id, correlation_id, tenant_id,
payment_id, transaction_id, provider, event, duration_ms``.

Two properties matter more than the field list:

* **Every value is redacted** through :mod:`payment_core.security.redaction` on the
  way out. So a developer who logs ``extra={"api_key": ...}`` — or, more likely, an
  exception message that interpolated a header — does not create a leak. Enforcing
  this in the formatter rather than at call sites is the only version of this rule
  that actually holds.
* **The message itself is scrubbed too**, because exception text is the most common
  accidental carrier.

Metrics (§29)
-------------
:class:`Metrics` is a small in-process registry with counters, gauges and histograms
and an OpenTelemetry-shaped API (``add``/``record``/``set`` with attributes), so the
instrumentation points exist in code now and the export decision can be made later.

``TODO(REQUIRES INFRASTRUCTURE DECISION)`` — nothing is exported to Prometheus,
OTLP, or any backend, because none has been chosen. :meth:`Metrics.snapshot` returns
everything collected, which is what the readiness/metrics endpoints serve and what
the tests assert against. Wiring an exporter is a configuration change, not a code
change to the call sites.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import Any

from payment_core.domain.clock import utcnow
from payment_core.security.redaction import redact_mapping, redact_text

__all__ = [
    "LOG_FIELDS",
    "HealthReport",
    "HealthStatus",
    "JsonFormatter",
    "LogContext",
    "MetricName",
    "Metrics",
    "configure_logging",
    "current_log_context",
    "log_context",
    "metrics",
    "observe_duration",
]

# ---------------------------------------------------------------------------
# Log context (§67 correlation propagation)
# ---------------------------------------------------------------------------
#: The §30 field set every log line carries when the value is known.
LOG_FIELDS: tuple[str, ...] = (
    "timestamp",
    "level",
    "service",
    "environment",
    "request_id",
    "correlation_id",
    "tenant_id",
    "payment_id",
    "transaction_id",
    "provider",
    "event",
    "duration_ms",
)


@dataclass(frozen=True)
class LogContext:
    """Identifiers that ride along with every log line in a unit of work.

    This is what makes §67 work: set once at the edge, and every line emitted
    downstream — including from ``payment_core``, which knows nothing about HTTP —
    carries the same correlation id without anyone passing it through.
    """

    service: str | None = None
    environment: str | None = None
    request_id: str | None = None
    correlation_id: str | None = None
    tenant_id: str | None = None
    payment_id: str | None = None
    transaction_id: str | None = None
    provider: str | None = None

    def merged(self, **overrides: Any) -> LogContext:
        from dataclasses import replace

        return replace(self, **{k: v for k, v in overrides.items() if v is not None})

    def as_fields(self) -> dict[str, str]:
        return {name: str(value) for name, value in vars(self).items() if value is not None}


# A ContextVar, so concurrent async requests never inherit each other's ids.
_log_context: ContextVar[LogContext | None] = ContextVar("log_context", default=None)


def current_log_context() -> LogContext:
    return _log_context.get() or LogContext()


class log_context:
    """Establish a :class:`LogContext` for a block, merging with what is already set.

    Merging rather than replacing matters: a worker job that sets ``payment_id``
    should not drop the ``correlation_id`` the request established.
    """

    def __init__(self, context: LogContext | None = None, **overrides: Any) -> None:
        base = current_log_context()
        self._context = (context or base).merged(**overrides) if overrides else (context or base)
        if context is not None and not overrides:
            self._context = base.merged(**context.as_fields())
        self._token: Token[LogContext | None] | None = None

    def __enter__(self) -> LogContext:
        self._token = _log_context.set(self._context)
        return self._context

    def __exit__(self, *exc_info: object) -> None:
        if self._token is not None:
            _log_context.reset(self._token)


# ---------------------------------------------------------------------------
# JSON formatter
# ---------------------------------------------------------------------------
#: ``LogRecord`` attributes that are plumbing rather than content.
_RESERVED = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)


class JsonFormatter(logging.Formatter):
    """One JSON object per line, with every value redacted.

    :param service: the emitting service name.
    :param environment: deployment environment.
    :param include_traceback: whether to render exception tracebacks. Left **on** by
        default because this is a *server-side* log, and a traceback is the single
        most useful thing in one — the rule is that a traceback never reaches a
        *client*, which the HTTP error mapping enforces separately. Set it off for a
        log sink outside your trust boundary.
    """

    def __init__(
        self,
        *,
        service: str = "payment-gateway",
        environment: str = "development",
        include_traceback: bool = True,
    ) -> None:
        super().__init__()
        self.service = service
        self.environment = environment
        self.include_traceback = include_traceback

    def format(self, record: logging.LogRecord) -> str:
        context = current_log_context()
        payload: dict[str, Any] = {
            "timestamp": utcnow().isoformat().replace("+00:00", "Z"),
            "level": record.levelname,
            "service": context.service or self.service,
            "environment": context.environment or self.environment,
            "logger": record.name,
            # The event name is the queryable key; the message is prose.
            "event": getattr(record, "event", record.getMessage()),
        }
        payload.update(context.as_fields())
        payload["service"] = context.service or self.service
        payload["environment"] = context.environment or self.environment

        # Anything the caller attached via extra=...
        extras = {
            key: value
            for key, value in vars(record).items()
            if key not in _RESERVED and not key.startswith("_")
        }
        extras.pop("event", None)
        payload.update(extras)

        message = record.getMessage()
        if message and message != payload.get("event"):
            payload["message"] = message

        if record.exc_info and self.include_traceback:
            payload["exception"] = self.formatException(record.exc_info)
        elif record.exc_info:
            payload["exception"] = record.exc_info[0].__name__ if record.exc_info[0] else "error"

        # THE guarantee: nothing leaves this formatter unredacted, whatever a caller
        # attached and whatever an exception message happened to interpolate.
        safe = redact_mapping(payload)
        for key, value in list(safe.items()):
            if isinstance(value, str):
                safe[key] = redact_text(value)
        return json.dumps(safe, default=str, sort_keys=True)


def configure_logging(
    *,
    service: str = "payment-gateway",
    environment: str = "development",
    level: str = "INFO",
    include_traceback: bool = True,
) -> None:
    """Install the JSON formatter on the root logger.

    Replaces existing handlers rather than adding to them, so a library's basicConfig
    cannot leave a second, *unredacted* plain-text handler attached — which would
    quietly defeat the whole guarantee.
    """
    formatter = JsonFormatter(
        service=service, environment=environment, include_traceback=include_traceback
    )
    handler = logging.StreamHandler()
    handler.setFormatter(formatter)
    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))


# ---------------------------------------------------------------------------
# Metrics (§29)
# ---------------------------------------------------------------------------
class MetricName:
    """The instrumentation points §29 requires. Names are the stable contract."""

    PAYMENT_CREATED = "payment.created"
    PAYMENT_SUCCEEDED = "payment.succeeded"
    PAYMENT_FAILED = "payment.failed"
    PAYMENT_STATE_TRANSITION = "payment.state_transition"
    REFUND_CREATED = "refund.created"
    REFUND_REJECTED = "refund.rejected"
    PROVIDER_LATENCY_MS = "provider.latency_ms"
    PROVIDER_ERRORS = "provider.errors"
    PROVIDER_CALLS = "provider.calls"
    CIRCUIT_STATE = "provider.circuit_open"
    WEBHOOK_RECEIVED = "webhook.received"
    WEBHOOK_REJECTED = "webhook.rejected"
    WEBHOOK_DUPLICATE = "webhook.duplicate"
    WEBHOOK_FAILED = "webhook.failed"
    WEBHOOK_PROCESSING_MS = "webhook.processing_ms"
    RECONCILIATION_SCANNED = "reconciliation.scanned"
    RECONCILIATION_REPAIRED = "reconciliation.repaired"
    RECONCILIATION_MISMATCH = "reconciliation.mismatch"
    RECONCILIATION_NEEDS_REVIEW = "reconciliation.needs_review"
    QUEUE_DEPTH = "queue.depth"
    QUEUE_JOB_DURATION_MS = "queue.job_duration_ms"
    DEAD_LETTERED = "queue.dead_lettered"
    HTTP_REQUEST_MS = "http.request_ms"
    AUTH_FAILED = "auth.failed"
    RATE_LIMITED = "rate_limit.exceeded"


def _key(name: str, attributes: Mapping[str, Any] | None) -> tuple:
    if not attributes:
        return (name,)
    return (name, tuple(sorted((str(k), str(v)) for k, v in attributes.items())))


@dataclass
class _Histogram:
    count: int = 0
    total: float = 0.0
    minimum: float = float("inf")
    maximum: float = 0.0
    #: Bucket upper bounds in milliseconds — chosen around the latencies that matter
    #: for a payment call rather than a generic scale.
    buckets: tuple[float, ...] = (50, 100, 250, 500, 1000, 2500, 5000, 10000)
    counts: dict[float, int] = field(default_factory=dict)

    def observe(self, value: float) -> None:
        self.count += 1
        self.total += value
        self.minimum = min(self.minimum, value)
        self.maximum = max(self.maximum, value)
        for bound in self.buckets:
            if value <= bound:
                self.counts[bound] = self.counts.get(bound, 0) + 1
                break
        else:
            self.counts[float("inf")] = self.counts.get(float("inf"), 0) + 1

    def as_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "sum": round(self.total, 3),
            "min": round(self.minimum, 3) if self.count else 0.0,
            "max": round(self.maximum, 3),
            "mean": round(self.total / self.count, 3) if self.count else 0.0,
            "buckets": {str(k): v for k, v in sorted(self.counts.items())},
        }


class Metrics:
    """A thread-safe in-process metric registry with an OpenTelemetry-shaped API.

    Deliberately small. The point is that the *instrumentation points* exist and are
    exercised by tests; swapping this for an OTel meter is a constructor change, not
    a rewrite of every call site.

    ``TODO(REQUIRES INFRASTRUCTURE DECISION)`` — no exporter is wired, because no
    metrics backend has been chosen.
    """

    def __init__(self) -> None:
        self._counters: dict[tuple, float] = {}
        self._gauges: dict[tuple, float] = {}
        self._histograms: dict[tuple, _Histogram] = {}
        self._lock = threading.Lock()

    def add(self, name: str, value: float = 1, attributes: Mapping[str, Any] | None = None) -> None:
        """Increment a counter (OTel ``Counter.add``)."""
        with self._lock:
            key = _key(name, attributes)
            self._counters[key] = self._counters.get(key, 0) + value

    def set(self, name: str, value: float, attributes: Mapping[str, Any] | None = None) -> None:
        """Set a gauge (OTel observable gauge)."""
        with self._lock:
            self._gauges[_key(name, attributes)] = value

    def record(self, name: str, value: float, attributes: Mapping[str, Any] | None = None) -> None:
        """Record a histogram observation (OTel ``Histogram.record``)."""
        with self._lock:
            key = _key(name, attributes)
            histogram = self._histograms.get(key)
            if histogram is None:
                histogram = _Histogram()
                self._histograms[key] = histogram
            histogram.observe(value)

    def counter(self, name: str, attributes: Mapping[str, Any] | None = None) -> float:
        with self._lock:
            return self._counters.get(_key(name, attributes), 0)

    def gauge(self, name: str, attributes: Mapping[str, Any] | None = None) -> float | None:
        with self._lock:
            return self._gauges.get(_key(name, attributes))

    def histogram(
        self, name: str, attributes: Mapping[str, Any] | None = None
    ) -> dict[str, Any] | None:
        with self._lock:
            histogram = self._histograms.get(_key(name, attributes))
            return histogram.as_dict() if histogram else None

    def rate(self, numerator: str, denominator: str) -> float | None:
        """A derived ratio (error rate, success rate). ``None`` when no data.

        Returning ``None`` rather than ``0.0`` for an empty denominator matters: "no
        calls yet" and "no errors out of a thousand calls" are very different, and a
        dashboard that renders both as zero hides an outage.
        """
        total = self.counter(denominator)
        if not total:
            return None
        return self.counter(numerator) / total

    def snapshot(self) -> dict[str, Any]:
        """Everything collected, for a metrics endpoint or an assertion."""
        with self._lock:
            return {
                "counters": {_render(k): v for k, v in self._counters.items()},
                "gauges": {_render(k): v for k, v in self._gauges.items()},
                "histograms": {_render(k): h.as_dict() for k, h in self._histograms.items()},
            }

    def reset(self) -> None:
        """Clear everything (tests only)."""
        with self._lock:
            self._counters.clear()
            self._gauges.clear()
            self._histograms.clear()


def _render(key: tuple) -> str:
    if len(key) == 1:
        return key[0]
    attributes = ",".join(f"{k}={v}" for k, v in key[1])
    return f"{key[0]}{{{attributes}}}"


#: The process-wide registry. Injected where testability matters; used directly by
#: instrumentation that would otherwise need plumbing through five layers.
metrics = Metrics()


@contextmanager
def observe_duration(
    name: str,
    *,
    registry: Metrics | None = None,
    attributes: Mapping[str, Any] | None = None,
) -> Iterator[dict[str, Any]]:
    """Time a block and record it as a histogram observation, in milliseconds.

    Records on the way out **including on an exception**, tagged ``outcome=error``:
    a latency histogram that only counts successes is misleading in exactly the
    situation you built it for, since a timing-out provider would show as fast.
    """
    registry = registry or metrics
    started = time.perf_counter()
    labels = dict(attributes or {})
    holder: dict[str, Any] = {}
    try:
        yield holder
    except BaseException:
        labels["outcome"] = "error"
        raise
    else:
        labels.setdefault("outcome", "ok")
    finally:
        elapsed_ms = (time.perf_counter() - started) * 1000
        holder["duration_ms"] = elapsed_ms
        registry.record(name, elapsed_ms, {**labels, **holder.get("attributes", {})})


# ---------------------------------------------------------------------------
# Health (§29)
# ---------------------------------------------------------------------------
class HealthStatus:
    OK = "ok"
    DEGRADED = "degraded"
    FAILING = "failing"


@dataclass(frozen=True)
class HealthReport:
    """The result of a readiness probe.

    Distinguishes liveness from readiness deliberately: a *live* process that cannot
    reach PostgreSQL is not *ready*, and returning "ok" for it would have the
    orchestrator send it traffic it cannot serve — while returning "failing" for
    liveness would have the orchestrator kill a process whose only problem is a
    database that is coming back.
    """

    status: str
    checks: Mapping[str, str] = field(default_factory=dict)
    details: Mapping[str, str] = field(default_factory=dict)

    @property
    def is_ready(self) -> bool:
        return self.status == HealthStatus.OK

    @classmethod
    def from_checks(cls, checks: Mapping[str, str]) -> HealthReport:
        """Aggregate: any failure fails readiness; any degradation degrades it."""
        values = set(checks.values())
        if HealthStatus.FAILING in values:
            status = HealthStatus.FAILING
        elif HealthStatus.DEGRADED in values:
            status = HealthStatus.DEGRADED
        else:
            status = HealthStatus.OK
        return cls(status=status, checks=dict(checks))
