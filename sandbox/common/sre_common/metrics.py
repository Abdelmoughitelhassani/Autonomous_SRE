"""Prometheus metrics shared by every service.

Naming follows Prometheus conventions (``_total`` for counters, base units in
seconds, ``_seconds`` / ``_bytes`` suffixes).  Labels are deliberately low
cardinality: ``service``, ``method``, ``route`` (the route *template*, never
the raw path), ``status_code``, ``operation``, ``target``.  Never label with
ids, customer codes or free text.

Business metrics live in the owning service module and are created with
:func:`business_counter` / :func:`business_gauge` so they share the
``service`` label convention.
"""

from __future__ import annotations

import os
from typing import Callable

# Counters/histograms normally emit an extra ``<name>_created`` gauge; it doubles the
# number of series for no operational value.  Must be set before the import.
os.environ.setdefault("PROMETHEUS_DISABLE_CREATED_SERIES", "True")

from prometheus_client import (  # noqa: E402
    CONTENT_TYPE_LATEST,
    Counter,
    Gauge,
    Histogram,
    Info,
    generate_latest,
)

# Latency buckets: 1ms .. 10s, dense where web latencies live.
LATENCY_BUCKETS = (
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.15, 0.2, 0.3,
    0.4, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 5.0, 10.0,
)
DB_BUCKETS = (0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

# --- Inbound HTTP (RED) ----------------------------------------------------------
HTTP_REQUESTS_TOTAL = Counter(
    "http_requests_total",
    "Total inbound HTTP requests.",
    ["service", "method", "route", "status_code"],
)
HTTP_REQUEST_DURATION = Histogram(
    "http_request_duration_seconds",
    "Inbound HTTP request latency.",
    ["service", "method", "route"],
    buckets=LATENCY_BUCKETS,
)
HTTP_REQUESTS_IN_PROGRESS = Gauge(
    "http_requests_in_progress",
    "Inbound HTTP requests currently being handled.",
    ["service"],
)
HTTP_REQUEST_ERRORS_TOTAL = Counter(
    "http_request_errors_total",
    "Inbound HTTP requests that failed (5xx or unhandled exception).",
    ["service", "method", "route", "error_type"],
)

# --- Outbound HTTP (service dependencies) --------------------------------------------
HTTP_CLIENT_REQUESTS_TOTAL = Counter(
    "http_client_requests_total",
    "Outbound HTTP requests to other services.",
    ["service", "target", "method", "status_code"],
)
HTTP_CLIENT_REQUEST_DURATION = Histogram(
    "http_client_request_duration_seconds",
    "Outbound HTTP request latency per target service.",
    ["service", "target", "method"],
    buckets=LATENCY_BUCKETS,
)
HTTP_CLIENT_RETRIES_TOTAL = Counter(
    "http_client_retries_total",
    "Outbound HTTP retries.",
    ["service", "target"],
)
HTTP_CLIENT_ERRORS_TOTAL = Counter(
    "http_client_errors_total",
    "Outbound HTTP failures after retries (timeouts, connection errors, 5xx).",
    ["service", "target", "error_type"],
)

# --- Database -----------------------------------------------------------------------
DB_QUERY_DURATION = Histogram(
    "db_query_duration_seconds",
    "Database query latency by logical operation.",
    ["service", "operation"],
    buckets=DB_BUCKETS,
)
DB_QUERIES_TOTAL = Counter(
    "db_queries_total",
    "Database queries by logical operation and outcome.",
    ["service", "operation", "status"],
)
DB_POOL_CONNECTIONS = Gauge(
    "db_pool_connections",
    "Connections in the application pool by state (in_use, idle) and the configured limits (min, max).",
    ["service", "state"],
)
DB_POOL_ACQUIRE_DURATION = Histogram(
    "db_pool_acquire_duration_seconds",
    "Time spent waiting to acquire a connection from the pool.",
    ["service"],
    buckets=DB_BUCKETS,
)
DB_POOL_ACQUIRE_TIMEOUTS_TOTAL = Counter(
    "db_pool_acquire_timeouts_total",
    "Failed attempts to get a pooled connection within the timeout.",
    ["service"],
)

# --- Events (Redis Streams) -----------------------------------------------------------
EVENTS_PUBLISHED_TOTAL = Counter(
    "events_published_total", "Domain events published.", ["service", "event_type"]
)
EVENTS_CONSUMED_TOTAL = Counter(
    "events_consumed_total", "Domain events consumed.", ["service", "event_type", "status"]
)
EVENT_PROCESSING_DURATION = Histogram(
    "event_processing_duration_seconds", "Consumer handler latency.",
    ["service", "event_type"], buckets=DB_BUCKETS,
)
EVENT_CONSUMER_LAG = Gauge(
    "event_consumer_lag", "Messages not yet delivered to the consumer group (Redis XINFO lag).",
    ["service", "stream", "group"],
)
EVENT_CONSUMER_PENDING = Gauge(
    "event_consumer_pending", "Messages delivered but not yet acknowledged.",
    ["service", "stream", "group"],
)

# --- Health / metadata ----------------------------------------------------------------
SERVICE_INFO = Info("service", "Static service metadata (version, environment).")
SERVICE_READY = Gauge("service_ready", "1 when /ready passes, 0 otherwise.", ["service"])
DEPENDENCY_UP = Gauge(
    "service_dependency_up", "1 when the dependency check passes, 0 otherwise.",
    ["service", "dependency"],
)
SERVICE_START_TIME = Gauge("service_start_time_seconds", "Unix time the process started.", ["service"])

# --- Fault-injection surface (Phase 3 will populate it) ----------------------------------
FAULTS_ACTIVE = Gauge(
    "fault_injection_active", "1 when a named fault is enabled in this service.",
    ["service", "fault"],
)


def business_counter(name: str, doc: str, labels: tuple[str, ...] = ()) -> Counter:
    return Counter(name, doc, ["service", *labels])


def business_gauge(name: str, doc: str, labels: tuple[str, ...] = ()) -> Gauge:
    return Gauge(name, doc, ["service", *labels])


def business_histogram(name: str, doc: str, labels: tuple[str, ...] = (), buckets=LATENCY_BUCKETS) -> Histogram:
    return Histogram(name, doc, ["service", *labels], buckets=buckets)


def render_metrics() -> tuple[bytes, str]:
    return generate_latest(), CONTENT_TYPE_LATEST


def register_pool_gauges(service: str, stats: Callable[[], dict[str, int]]) -> None:
    """Expose live pool numbers at scrape time via gauge callbacks."""
    for state in ("in_use", "idle", "size", "min", "max"):
        DB_POOL_CONNECTIONS.labels(service=service, state=state).set_function(
            lambda s=state: stats().get(s, 0)
        )
