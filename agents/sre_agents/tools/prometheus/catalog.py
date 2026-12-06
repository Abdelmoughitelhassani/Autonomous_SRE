"""The controlled PromQL catalogue.

The LLM never writes PromQL.  It picks a tool and typed arguments (a
``ServiceName`` literal); the tool renders the templates below.  Every metric
and recording rule used here exists in this repository
(``sandbox/common/sre_common/metrics.py``, the services' business metrics,
``observability/prometheus/rules/platform.yml``, the OTel docker_stats
receiver, postgres_exporter, Tempo's metrics generator) and was checked
against the running Prometheus; ``tests/integration/test_catalog_live.py``
keeps it that way.

Placeholders: ``{service}`` (a ``ServiceName``) and ``{services}`` (the regex
of the four application services).  Nothing else is ever interpolated.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ...topology import SERVICES_REGEX


@dataclass(frozen=True)
class QueryTemplate:
    id: str
    description: str
    promql: str
    metrics: frozenset[str]
    unit: str
    signal: str

    @property
    def needs_service(self) -> bool:
        return "{service}" in self.promql

    def render(self, service: str | None = None) -> str:
        if self.needs_service:
            if service is None or not re.fullmatch(r"[a-z][a-z0-9-]{1,40}", service):
                raise ValueError(f"template {self.id} needs a valid service name")
        return self.promql.replace("{service}", service or "").replace("{services}", SERVICES_REGEX)


def _q(id: str, description: str, promql: str, metrics: str, unit: str, signal: str) -> QueryTemplate:
    return QueryTemplate(id, description, promql, frozenset(metrics.split()), unit, signal)


# --- triage: all application services at once (run by the harness, not chosen by the LLM) -----------
TRIAGE = (
    _q("triage.request_rate", "Inbound request rate per service",
       'service:http_requests:rate1m{service=~"{services}"}', "service:http_requests:rate1m", "req/s", "traffic"),
    _q("triage.error_ratio", "Share of inbound requests answered with 5xx, per service",
       'service:http_error_ratio:rate1m{service=~"{services}"}', "service:http_error_ratio:rate1m", "ratio", "errors"),
    _q("triage.latency_p95", "Inbound p95 latency per service",
       'service:http_latency_p95:rate1m{service=~"{services}"}', "service:http_latency_p95:rate1m", "s", "latency"),
    _q("triage.scrape_up", "Prometheus can scrape the service (1) or not (0)",
       'up{job=~"{services}"}', "up", "bool", "availability"),
    _q("triage.ready", "Service readiness as reported by /ready",
       'service_ready{service=~"{services}"}', "service_ready", "bool", "availability"),
)

# --- triage v2 (Metrics v2): saturation signals + Prometheus alerts, all services at once --------------
# Run by the harness before the LLM so that discovering a saturated resource never depends on the model
# choosing the right drill-down tool (Groq audit 2026-10-17: in every wrong diagnosis the decisive pool
# metrics had simply never been requested).
TRIAGE_V2 = (   # run together with TRIAGE by the v2 triage tool
    _q("triage.alerts", "Prometheus alerts pending or firing (alert rules are symptoms, not causes)",
       'ALERTS{alertstate=~"firing|pending"}', "ALERTS", "alert", "alerts"),
    _q("triage.db_pool_utilization", "Application connection pool in use / max, per service",
       'service:db_pool_utilization{service=~"{services}"}', "service:db_pool_utilization", "ratio", "saturation"),
    _q("triage.db_acquire_timeouts", "Failed pool acquisitions (timeout) per service",
       'sum by (service) (rate(db_pool_acquire_timeouts_total{service=~"{services}"}[1m]))',
       "db_pool_acquire_timeouts_total", "timeouts/s", "saturation"),
    _q("triage.db_query_latency_p95", "Database query p95 latency per service",
       'service:db_query_latency_p95:rate1m{service=~"{services}"}', "service:db_query_latency_p95:rate1m",
       "s", "database"),
    _q("triage.client_error_ratio", "Share of failed outbound calls, per caller and target",
       'service_target:http_client_error_ratio:rate1m{service=~"{services}"}',
       "service_target:http_client_error_ratio:rate1m", "ratio", "dependency"),
    _q("triage.client_latency_p95", "Outbound call p95 latency, per caller and target",
       'service_target:http_client_latency_p95:rate1m{service=~"{services}"}',
       "service_target:http_client_latency_p95:rate1m", "s", "dependency"),
    _q("triage.container_cpu", "Container CPU utilisation per service",
       'container_cpu_utilization_ratio{container_name=~"{services}"}', "container_cpu_utilization_ratio",
       "ratio", "saturation"),
    _q("triage.process_restarts", "Process restarts (start-time changes over 5m) per service",
       'changes(service_start_time_seconds{service=~"{services}"}[5m])', "service_start_time_seconds",
       "restarts", "runtime"),
    _q("triage.consumer_lag", "Event messages not yet delivered to the consumer group, per service",
       'sum by (service) (event_consumer_lag{service=~"{services}"})', "event_consumer_lag", "messages", "saturation"),
    _q("triage.pg_connections", "PostgreSQL connections / max_connections",
       "postgres:connections_utilization", "postgres:connections_utilization", "ratio", "saturation"),
)

GOLDEN = (
    _q("golden.request_rate", "Inbound request rate",
       'service:http_requests:rate1m{service="{service}"}', "service:http_requests:rate1m", "req/s", "traffic"),
    _q("golden.error_ratio", "Share of inbound requests answered with 5xx",
       'service:http_error_ratio:rate1m{service="{service}"}', "service:http_error_ratio:rate1m", "ratio", "errors"),
    _q("golden.latency_p50", "Inbound p50 latency",
       'service:http_latency_p50:rate1m{service="{service}"}', "service:http_latency_p50:rate1m", "s", "latency"),
    _q("golden.latency_p95", "Inbound p95 latency",
       'service:http_latency_p95:rate1m{service="{service}"}', "service:http_latency_p95:rate1m", "s", "latency"),
    _q("golden.latency_p99", "Inbound p99 latency",
       'service:http_latency_p99:rate1m{service="{service}"}', "service:http_latency_p99:rate1m", "s", "latency"),
    _q("golden.in_progress", "Inbound requests currently being handled",
       'sum by (service) (http_requests_in_progress{service="{service}"})', "http_requests_in_progress",
       "requests", "saturation"),
)

ROUTES = (
    _q("route.request_rate", "Request rate per route",
       'sum by (route, method) (service_route:http_requests:rate1m{service="{service}"})',
       "service_route:http_requests:rate1m", "req/s", "traffic"),
    _q("route.error_rate", "5xx rate per route and status code",
       'sum by (route, status_code) (rate(http_requests_total{service="{service}",status_code=~"5.."}[1m]))',
       "http_requests_total", "req/s", "errors"),
    _q("route.latency_p95", "p95 latency per route",
       'histogram_quantile(0.95, sum by (route, le) (rate(http_request_duration_seconds_bucket{service="{service}"}[1m])))',
       "http_request_duration_seconds_bucket", "s", "latency"),
)

DEPENDENCY = (
    _q("dep.client_latency_p95", "p95 latency of outbound calls, per target service",
       'service_target:http_client_latency_p95:rate1m{service="{service}"}',
       "service_target:http_client_latency_p95:rate1m", "s", "dependency"),
    _q("dep.client_error_ratio", "Share of failed outbound calls, per target service",
       'service_target:http_client_error_ratio:rate1m{service="{service}"}',
       "service_target:http_client_error_ratio:rate1m", "ratio", "dependency"),
    _q("dep.client_errors_by_type", "Outbound failures after retries, per target and error type",
       'sum by (target, error_type) (rate(http_client_errors_total{service="{service}"}[1m]))',
       "http_client_errors_total", "errors/s", "dependency"),
    _q("dep.client_retries", "Outbound retries per target",
       'sum by (target) (rate(http_client_retries_total{service="{service}"}[1m]))',
       "http_client_retries_total", "retries/s", "dependency"),
    _q("dep.dependency_up", "Dependency health check as run BY the service through its own client/connection pool "
       "(1 ok, 0 failing) - 0 does not alone prove the dependency itself is down",
       'service_dependency_up{service="{service}"}', "service_dependency_up", "bool", "dependency"),
)

DATABASE = (
    _q("db.pool_utilization", "Application connection pool: in use / max",
       'service:db_pool_utilization{service="{service}"}', "service:db_pool_utilization", "ratio", "saturation"),
    _q("db.pool_in_use", "Pooled connections in use",
       'db_pool_connections{service="{service}",state="in_use"}', "db_pool_connections", "connections", "saturation"),
    _q("db.acquire_timeouts", "Rate of failed pool acquisitions (timeout)",
       'rate(db_pool_acquire_timeouts_total{service="{service}"}[1m])', "db_pool_acquire_timeouts_total",
       "timeouts/s", "database"),
    _q("db.acquire_wait_p95", "p95 time waiting for a pooled connection",
       'histogram_quantile(0.95, sum by (le) (rate(db_pool_acquire_duration_seconds_bucket{service="{service}"}[1m])))',
       "db_pool_acquire_duration_seconds_bucket", "s", "database"),
    _q("db.query_latency_p95_by_operation", "p95 query latency per logical operation",
       'histogram_quantile(0.95, sum by (operation, le) (rate(db_query_duration_seconds_bucket{service="{service}"}[1m])))',
       "db_query_duration_seconds_bucket", "s", "database"),
    _q("db.query_errors", "Failed queries per logical operation",
       'sum by (operation) (rate(db_queries_total{service="{service}",status="error"}[1m]))',
       "db_queries_total", "errors/s", "database"),
    _q("pg.connections_utilization", "PostgreSQL connections / max_connections",
       "postgres:connections_utilization", "postgres:connections_utilization", "ratio", "saturation"),
    _q("pg.backends_by_state", "PostgreSQL backends per state",
       "sum by (state) (pg_stat_activity_count)", "pg_stat_activity_count", "backends", "database"),
)

RUNTIME = (
    _q("rt.up", "Prometheus can scrape the service (1) or not (0)",
       'up{job="{service}"}', "up", "bool", "availability"),
    _q("rt.ready", "Service readiness as reported by /ready",
       'service_ready{service="{service}"}', "service_ready", "bool", "availability"),
    _q("rt.process_restarts", "Process restarts seen through start-time changes (5m)",
       'changes(service_start_time_seconds{service="{service}"}[5m])', "service_start_time_seconds",
       "restarts", "runtime"),
    _q("rt.container_restarts", "Container restarts reported by Docker (5m increase)",
       'increase(container_restarts_total{container_name="{service}"}[5m])', "container_restarts_total",
       "restarts", "runtime"),
    _q("rt.container_cpu", "Container CPU utilisation reported by Docker",
       'container_cpu_utilization_ratio{container_name="{service}"}', "container_cpu_utilization_ratio",
       "ratio", "saturation"),
    _q("rt.process_cpu", "Process CPU time rate",
       'rate(process_cpu_seconds_total{job="{service}"}[1m])', "process_cpu_seconds_total", "cores", "saturation"),
    _q("rt.container_memory", "Container memory usage",
       'container_memory_usage_total_bytes{container_name="{service}"}', "container_memory_usage_total_bytes",
       "bytes", "saturation"),
)

BUSINESS = (
    _q("biz.orders_per_minute", "Checkouts that produced an order, per minute",
       "business:orders_per_minute", "business:orders_per_minute", "orders/min", "business"),
    _q("biz.payment_success_ratio", "Captured payments / all payments (5m)",
       "business:payment_success_ratio:rate5m", "business:payment_success_ratio:rate5m", "ratio", "business"),
    _q("biz.provider_outcomes", "Payment provider calls per outcome",
       "sum by (outcome) (rate(payment_provider_requests_total[1m]))", "payment_provider_requests_total",
       "calls/s", "dependency"),
    _q("biz.provider_latency_p95", "Payment provider call p95 latency",
       "histogram_quantile(0.95, sum by (le) (rate(payment_provider_request_duration_seconds_bucket[1m])))",
       "payment_provider_request_duration_seconds_bucket", "s", "dependency"),
    _q("biz.payment_failures_by_reason", "Payment failures per reason",
       "sum by (reason) (rate(payment_failures_total[1m]))", "payment_failures_total", "failures/s", "business"),
    _q("biz.orders_rejected_by_reason", "Checkouts rejected before an order existed, per reason",
       "sum by (reason) (rate(orders_rejected_total[1m]))", "orders_rejected_total", "rejections/s", "business"),
    _q("biz.orders_pending_payment", "Orders waiting for a payment outcome",
       "sum(orders_pending_payment)", "orders_pending_payment", "orders", "business"),
    _q("biz.event_consumer_lag", "Event messages not yet delivered to the consumer group",
       "sum by (service, stream) (event_consumer_lag)", "event_consumer_lag", "messages", "saturation"),
)

SERVICE_GRAPH = (
    _q("sg.request_rate", "Calls per client -> server edge (Tempo service graph)",
       "sum by (client, server) (rate(traces_service_graph_request_total[1m]))",
       "traces_service_graph_request_total", "req/s", "dependency"),
    _q("sg.failed_rate", "Failed calls per client -> server edge (Tempo service graph)",
       "sum by (client, server) (rate(traces_service_graph_request_failed_total[1m]))",
       "traces_service_graph_request_failed_total", "req/s", "dependency"),
)

GROUPS: dict[str, tuple[QueryTemplate, ...]] = {
    "triage": TRIAGE, "triage_v2": TRIAGE_V2, "golden": GOLDEN, "routes": ROUTES, "dependency": DEPENDENCY, "database": DATABASE,
    "runtime": RUNTIME, "business": BUSINESS, "service_graph": SERVICE_GRAPH,
}
ALL_TEMPLATES: dict[str, QueryTemplate] = {t.id: t for group in GROUPS.values() for t in group}
ALLOWED_METRICS: frozenset[str] = frozenset(m for t in ALL_TEMPLATES.values() for m in t.metrics)
