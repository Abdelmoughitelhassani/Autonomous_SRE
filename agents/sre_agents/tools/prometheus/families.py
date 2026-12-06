"""Signal families: which metrics measure the same thing (Metrics v2 validator).

Two observations from the same family are *not* independent evidence (e.g. the 5xx ratio and the p95
latency of the same HTTP server; triage readiness and runtime readiness).  The families are also the
basis of the attribution rule: a hypothesis about a component must be supported by a family that
measures *that* component.  This is generic SRE knowledge about the catalogue's metrics, not knowledge
of any incident.
"""

from __future__ import annotations

from .catalog import ALL_TEMPLATES

FAMILY_BY_METRIC: dict[str, str] = {
    # inbound HTTP (RED of a service)
    "service:http_requests:rate1m": "http_server", "service_route:http_requests:rate1m": "http_server",
    "service:http_error_ratio:rate1m": "http_server", "service:http_latency_p50:rate1m": "http_server",
    "service:http_latency_p95:rate1m": "http_server", "service:http_latency_p99:rate1m": "http_server",
    "http_requests_total": "http_server", "http_request_duration_seconds_bucket": "http_server",
    "http_requests_in_progress": "http_server",
    # outbound HTTP (a service seen as a client)
    "service_target:http_client_latency_p95:rate1m": "http_client",
    "service_target:http_client_error_ratio:rate1m": "http_client", "http_client_errors_total": "http_client",
    "http_client_retries_total": "http_client",
    # health checks (symptoms of whatever the check touches)
    "service_ready": "health", "service_dependency_up": "health", "up": "health",
    # application connection pool
    "service:db_pool_utilization": "db_pool", "db_pool_connections": "db_pool",
    "db_pool_acquire_timeouts_total": "db_pool", "db_pool_acquire_duration_seconds_bucket": "db_pool",
    # queries as timed by the application
    "service:db_query_latency_p95:rate1m": "db_query", "db_query_duration_seconds_bucket": "db_query",
    "db_queries_total": "db_query",
    # PostgreSQL's own view of itself
    "postgres:connections_utilization": "postgres", "pg_stat_activity_count": "postgres",
    # process / container
    "service_start_time_seconds": "process", "container_restarts_total": "process",
    "container_cpu_utilization_ratio": "cpu", "process_cpu_seconds_total": "cpu",
    "container_memory_usage_total_bytes": "memory",
    # messaging
    "event_consumer_lag": "events",
    # external payment provider
    "payment_provider_requests_total": "payment_provider",
    "payment_provider_request_duration_seconds_bucket": "payment_provider",
    # business outcomes (symptoms)
    "business:orders_per_minute": "business", "business:payment_success_ratio:rate5m": "business",
    "payment_failures_total": "business", "orders_rejected_total": "business", "orders_pending_payment": "business",
    # trace-derived service graph
    "traces_service_graph_request_total": "service_graph", "traces_service_graph_request_failed_total": "service_graph",
    # alert rules (symptom detectors)
    "ALERTS": "alerts",
}

# Families that only ever describe symptoms: they can support a hypothesis but never attribute it.
SYMPTOM_FAMILIES = frozenset({"health", "alerts", "business", "service_graph"})

# What a hypothesis about (component kind / name / subsystem) must cite to be attributed to it.
#   key: (kind, subsystem or None) -> acceptable families, all scoped to the named component when it is a service
ATTRIBUTION: dict[tuple[str, str | None], frozenset[str]] = {
    ("service", "db_pool"): frozenset({"db_pool"}),
    ("service", "db_queries"): frozenset({"db_query", "postgres"}),
    ("service", "request_handling"): frozenset({"http_server"}),
    ("service", "process"): frozenset({"process"}),
    ("service", "cpu"): frozenset({"cpu"}),
    ("service", "outbound_client"): frozenset({"http_client"}),
    ("service", "consumer"): frozenset({"events"}),
    ("service", None): frozenset({"http_server", "http_client", "db_pool", "db_query", "process", "cpu", "memory",
                                  "events"}),
    ("database", None): frozenset({"postgres", "db_query"}),
    ("database", "db_pool"): frozenset({"postgres"}),      # "the database" is blamed: its own metrics are required
    ("database", "db_queries"): frozenset({"postgres", "db_query"}),
    ("external_dependency", None): frozenset({"payment_provider"}),
    ("network_path", None): frozenset({"http_client"}),
    ("ingress", None): frozenset({"http_server"}),
}

# Key health metrics of a component: if all of them are present and flat, a hypothesis blaming that
# component is contradicted by its own metrics.
KEY_HEALTH: dict[str, tuple[str, ...]] = {
    "postgres": ("pg.connections_utilization", "triage.pg_connections", "db.query_latency_p95_by_operation",
                 "triage.db_query_latency_p95"),
}


def family_of_query(query_id: str) -> set[str]:
    if query_id.startswith("dyn."):
        # Dynamic query (Metrics v3): ``dyn.<sha8>.<metric>+<metric>`` - the families of the metrics it reads.
        # local import: explore depends on this package's catalogue
        from .explore import METRIC_INFO

        parts = query_id.split(".", 2)
        names = parts[2].split("+") if len(parts) == 3 and parts[2] else []
        fams = {FAMILY_BY_METRIC.get(m) or (METRIC_INFO[m].family if m in METRIC_INFO else m) for m in names}
        return fams or {query_id}
    template = ALL_TEMPLATES.get(query_id)
    if template is None:
        return {"alerts"} if query_id.startswith("alerts.") else {query_id}
    return {FAMILY_BY_METRIC.get(m, m) for m in template.metrics}


def attribution_families(kind: str, subsystem: str | None) -> frozenset[str]:
    return ATTRIBUTION.get((kind, subsystem)) or ATTRIBUTION.get((kind, None)) or frozenset()
