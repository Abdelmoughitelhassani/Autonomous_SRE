"""Dynamic Prometheus investigation tools (Metrics v3).

The model decides WHAT to look at and HOW: it discovers metrics (``list_metrics``), explores their labels
(``explore_metric``) and writes its own PromQL (``query_metrics``) over a period and a resolution it chooses.
Nothing is run before the model asks for it.

Safety is unchanged in nature, only extended in scope:

* every model-written query goes through ``guard.check_dynamic_text`` (no ``offset`` / ``@``, ranges <= 1 h,
  bounded length) and the AST guard against ``EXPLORE_ALLOWED`` - the curated exploration allowlist below.  It
  contains the catalogue metrics plus application, PostgreSQL and container metrics; never the simulator's,
  the traffic generator's or this orchestrator's own metrics (``DENIED_METRIC_PREFIXES`` still apply), and no
  infrastructure internals (Prometheus, Loki, Grafana, Tempo, Go runtime);
* identity-label matchers that could select a denied component are refused (AST); returned series that mention
  one are dropped; label values carrying an injection marker are dropped or masked (``scrub_series``);
* periods: the model may only look at the investigation window and its baseline (the equal window before it),
  or a sub-period of them; a sub-period is compared with the equal-length period just before it, which must
  itself start inside the baseline;
* every query becomes a ``PrometheusEvidence`` record (``query_id`` ``dyn.<hash>.<metrics>``) that the
  validators can resolve: the signal families of a dynamic query are those of the metrics it reads.

This module knows nothing about scenarios: the descriptions are generic SRE documentation of the metrics.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, Field

from ...contracts.agent import Permission
from ...contracts.common import Strict, TimeWindow
from ...contracts.evidence import SeriesSummary
from ..base import Tool, ToolContext, ToolError, ToolOutput
from .catalog import ALL_TEMPLATES
from .client import PrometheusError
from .evidence import collect_dynamic, filter_series, scrub_series
from .guard import QueryDenied, check_dynamic_text, choose_step, is_denied_metric, text_security_signal

Kind = Literal["counter", "gauge", "histogram", "recording_rule"]


@dataclass(frozen=True)
class MetricInfo:
    name: str
    kind: Kind
    unit: str
    family: str
    description: str
    labels: tuple[str, ...]


def _m(name: str, kind: Kind, unit: str, family: str, labels: str, description: str) -> MetricInfo:
    return MetricInfo(name, kind, unit, family, description, tuple(labels.split()))


# Generic documentation of the platform's metrics (sandbox/common/sre_common/metrics.py, the services' business
# metrics, observability/prometheus/rules/platform.yml, the OTel docker_stats receiver, postgres_exporter, Tempo).
EXPLORE_METRICS: tuple[MetricInfo, ...] = (
    # inbound HTTP
    _m("http_requests_total", "counter", "requests", "http_server", "service route method status_code",
       "Inbound HTTP requests handled by a service"),
    _m("http_request_duration_seconds_bucket", "histogram", "s", "http_server", "service route method le",
       "Inbound HTTP request duration histogram (use histogram_quantile over rate(...[1m]))"),
    _m("http_request_duration_seconds_count", "counter", "requests", "http_server", "service route method",
       "Count of timed inbound requests"),
    _m("http_request_duration_seconds_sum", "counter", "s", "http_server", "service route method",
       "Total time spent on inbound requests"),
    _m("http_requests_in_progress", "gauge", "requests", "http_server", "service route method",
       "Inbound requests currently being handled"),
    _m("service:http_requests:rate1m", "recording_rule", "req/s", "http_server", "service",
       "Inbound request rate per service"),
    _m("service_route:http_requests:rate1m", "recording_rule", "req/s", "http_server", "service route method",
       "Inbound request rate per route"),
    _m("service:http_errors:rate1m", "recording_rule", "req/s", "http_server", "service",
       "Inbound 5xx responses per second per service"),
    _m("service:http_error_ratio:rate1m", "recording_rule", "ratio", "http_server", "service",
       "Share of inbound requests answered with 5xx"),
    _m("service:http_latency_p50:rate1m", "recording_rule", "s", "http_server", "service", "Inbound p50 latency"),
    _m("service:http_latency_p95:rate1m", "recording_rule", "s", "http_server", "service", "Inbound p95 latency"),
    _m("service:http_latency_p99:rate1m", "recording_rule", "s", "http_server", "service", "Inbound p99 latency"),
    # outbound HTTP
    _m("http_client_requests_total", "counter", "requests", "http_client", "service target method status_code",
       "Outbound calls made by a service to a target service"),
    _m("http_client_request_duration_seconds_bucket", "histogram", "s", "http_client", "service target le",
       "Outbound call duration histogram"),
    _m("http_client_request_duration_seconds_count", "counter", "calls", "http_client", "service target",
       "Count of timed outbound calls"),
    _m("http_client_errors_total", "counter", "errors", "http_client", "service target error_type",
       "Outbound calls that failed after retries, by error type (timeout, connection_error, http_5xx...)"),
    _m("http_client_retries_total", "counter", "retries", "http_client", "service target",
       "Outbound call retries"),
    _m("service_target:http_client_latency_p95:rate1m", "recording_rule", "s", "http_client", "service target",
       "Outbound call p95 latency per caller and target"),
    _m("service_target:http_client_error_ratio:rate1m", "recording_rule", "ratio", "http_client", "service target",
       "Share of failed outbound calls per caller and target"),
    # health
    _m("up", "gauge", "bool", "health", "job", "Prometheus could scrape the target (1) or not (0)"),
    _m("service_ready", "gauge", "bool", "health", "service", "Service readiness as reported by /ready"),
    _m("service_dependency_up", "gauge", "bool", "health", "service dependency",
       "Dependency health check run BY the service through its own client / pool (0 alone does not prove the "
       "dependency is down)"),
    # application connection pool and queries
    _m("db_pool_connections", "gauge", "connections", "db_pool", "service state",
       "Application connection pool connections per state (in_use, idle, max...)"),
    _m("service:db_pool_utilization", "recording_rule", "ratio", "db_pool", "service",
       "Application connection pool in use / max"),
    _m("db_pool_acquire_timeouts_total", "counter", "timeouts", "db_pool", "service",
       "Failed pool acquisitions (timed out waiting for a connection)"),
    _m("db_pool_acquire_duration_seconds_bucket", "histogram", "s", "db_pool", "service le",
       "Time waiting for a pooled connection"),
    _m("db_pool_acquire_duration_seconds_count", "counter", "acquisitions", "db_pool", "service",
       "Count of pool acquisitions"),
    _m("db_query_duration_seconds_bucket", "histogram", "s", "db_query", "service operation le",
       "Database query duration as timed by the application, per logical operation"),
    _m("db_query_duration_seconds_count", "counter", "queries", "db_query", "service operation",
       "Count of timed database queries"),
    _m("db_queries_total", "counter", "queries", "db_query", "service operation status",
       "Database queries per operation and status (ok / error)"),
    _m("service:db_query_latency_p95:rate1m", "recording_rule", "s", "db_query", "service",
       "Database query p95 latency per service"),
    # PostgreSQL's own view
    _m("postgres:connections_utilization", "recording_rule", "ratio", "postgres", "",
       "PostgreSQL connections / max_connections"),
    _m("pg_stat_activity_count", "gauge", "backends", "postgres",
       "state application_name wait_event_type wait_event usename datname backend_type",
       "PostgreSQL backends per state, client application and wait event"),
    _m("pg_stat_activity_max_tx_duration", "gauge", "s", "postgres", "state datname",
       "Age of the oldest open transaction per backend state"),
    _m("pg_locks_count", "gauge", "locks", "postgres", "mode datname", "Locks held per lock mode"),
    _m("pg_stat_database_numbackends", "gauge", "backends", "postgres", "datname", "Backends per database"),
    _m("pg_stat_database_xact_commit", "counter", "transactions", "postgres", "datname", "Committed transactions"),
    _m("pg_stat_database_xact_rollback", "counter", "transactions", "postgres", "datname",
       "Rolled back transactions"),
    _m("pg_stat_database_deadlocks", "counter", "deadlocks", "postgres", "datname", "Deadlocks detected"),
    _m("pg_stat_database_blks_read", "counter", "blocks", "postgres", "datname", "Disk blocks read"),
    _m("pg_stat_database_tup_returned", "counter", "rows", "postgres", "datname", "Rows returned by scans"),
    # process / container
    _m("service_start_time_seconds", "gauge", "unix s", "process", "service", "Process start time (changes = restart)"),
    _m("process_start_time_seconds", "gauge", "unix s", "process", "job", "Process start time per scrape target"),
    _m("container_restarts_total", "counter", "restarts", "process", "container_name",
       "Container restarts reported by Docker"),
    _m("container_uptime_seconds", "gauge", "s", "process", "container_name", "Container uptime"),
    _m("container_pids_count", "gauge", "pids", "process", "container_name", "Processes in the container"),
    _m("process_open_fds", "gauge", "fds", "process", "job", "Open file descriptors"),
    _m("container_cpu_utilization_ratio", "gauge", "percent", "cpu", "container_name",
       "Container CPU utilisation reported by Docker (percent of one core, spiky)"),
    _m("container_cpu_throttling_data_throttled_periods_total", "counter", "periods", "cpu", "container_name",
       "CPU throttled periods of the container"),
    _m("process_cpu_seconds_total", "counter", "cpu s", "cpu", "job",
       "Process CPU time (rate(...[1m]) = cores used)"),
    _m("container_memory_usage_total_bytes", "gauge", "bytes", "memory", "container_name", "Container memory usage"),
    _m("container_memory_percent_ratio", "gauge", "percent", "memory", "container_name",
       "Container memory usage as a share of its limit"),
    _m("process_resident_memory_bytes", "gauge", "bytes", "memory", "job", "Process resident memory"),
    # messaging
    _m("event_consumer_lag", "gauge", "messages", "events", "service stream group",
       "Event messages not yet delivered to the consumer group"),
    _m("event_consumer_pending", "gauge", "messages", "events", "service stream group",
       "Delivered but not acknowledged event messages"),
    _m("event_processing_duration_seconds_bucket", "histogram", "s", "events", "service stream le",
       "Event processing duration"),
    # external payment provider
    _m("payment_provider_requests_total", "counter", "calls", "payment_provider", "outcome",
       "Calls to the external payment provider per outcome"),
    _m("payment_provider_request_duration_seconds_bucket", "histogram", "s", "payment_provider", "le",
       "External payment provider call duration"),
    _m("payment_provider_request_duration_seconds_count", "counter", "calls", "payment_provider", "",
       "Count of timed payment provider calls"),
    # business outcomes (symptoms)
    _m("business:orders_per_minute", "recording_rule", "orders/min", "business", "", "Checkouts that produced an order"),
    _m("business:orders_confirmed_per_minute", "recording_rule", "orders/min", "business", "", "Orders confirmed"),
    _m("business:revenue_per_minute", "recording_rule", "currency/min", "business", "", "Revenue per minute"),
    _m("business:payment_success_ratio:rate5m", "recording_rule", "ratio", "business", "",
       "Captured payments / all payments (5m)"),
    _m("orders_total", "counter", "orders", "business", "service status", "Orders per final status"),
    _m("payments_total", "counter", "payments", "business", "service status payment_method", "Payments per status"),
    _m("payment_failures_total", "counter", "failures", "business", "reason", "Payment failures per reason"),
    _m("orders_rejected_total", "counter", "rejections", "business", "reason",
       "Checkouts rejected before an order existed, per reason"),
    _m("orders_pending_payment", "gauge", "orders", "business", "", "Orders waiting for a payment outcome"),
    # trace-derived service graph
    _m("traces_service_graph_request_total", "counter", "calls", "service_graph", "client server",
       "Calls per client -> server edge (Tempo service graph)"),
    _m("traces_service_graph_request_failed_total", "counter", "calls", "service_graph", "client server",
       "Failed calls per client -> server edge"),
    # alert rules
    _m("ALERTS", "gauge", "alert", "alerts", "alertname alertstate service severity",
       "Prometheus alert rules pending or firing (symptom detectors, not causes)"),
)
METRIC_INFO: dict[str, MetricInfo] = {m.name: m for m in EXPLORE_METRICS}
EXPLORE_ALLOWED: frozenset[str] = frozenset(METRIC_INFO) | frozenset(
    m for t in ALL_TEMPLATES.values() for m in t.metrics)
FAMILIES = tuple(sorted({m.family for m in EXPLORE_METRICS}))

MAX_SERIES_SHOWN = 8
MAX_POINTS_SHOWN = 30
MAX_LABEL_VALUES = 15


def dynamic_query_id(promql: str, metrics: set[str]) -> str:
    """``dyn.<sha8>.<m1>+<m2>``: the metric names travel with the id, so the validators can resolve the signal
    families of a dynamic query from the evidence alone."""
    digest = hashlib.sha256(promql.encode()).hexdigest()[:8]
    return f"dyn.{digest}." + "+".join(sorted(metrics))


def metrics_of(ast: Any) -> set[str]:
    out: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if "matchers" in node:
                name = node.get("name") or next((str(m.get("value")) for m in node.get("matchers") or []
                                                 if m.get("name") == "__name__"), "")
                if name:
                    out.add(name)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(ast)
    return out


def _r4(v: float | None) -> float | None:
    return None if v is None or not math.isfinite(v) else float(f"{v:.4g}")


def _points(series: dict[str, Any]) -> list[tuple[float, float]]:
    out = []
    for t, raw in series.get("values", []):
        try:
            v = float(raw)
        except (TypeError, ValueError):
            continue
        if math.isfinite(v):
            out.append((float(t), v))
    return out


def _labels(r: dict[str, Any]) -> dict[str, str]:
    return {k: str(v) for k, v in r.get("metric", {}).items() if k not in ("__name__", "instance")}


# --- arguments --------------------------------------------------------------------------------------------
class ListMetricsArgs(Strict):
    family: Literal[FAMILIES] | None = Field(  # type: ignore[valid-type]
        default=None, description="Only metrics of this signal family.")
    keyword: str | None = Field(default=None, pattern=r"^[a-z0-9_:]{2,40}$",
                                description="Only metrics whose name or description contains it.")


class ExploreMetricArgs(Strict):
    metric: str = Field(pattern=r"^[a-zA-Z_:][a-zA-Z0-9_:]{0,120}$")
    purpose: str = Field(min_length=3, max_length=200, description="Why you look at this metric.")


class QueryMetricsArgs(Strict):
    promql: str = Field(min_length=1, max_length=600,
                        description="PromQL over the exploration metrics (list_metrics). No offset/@; ranges <= 1h.")
    purpose: str = Field(min_length=3, max_length=200,
                         description="What this query should show (which hypothesis it confirms or refutes).")
    start_offset_s: int | None = Field(
        default=None, ge=-3600, le=3600,
        description="Focus period start, seconds from the investigation window start (negative = in the baseline). "
                    "Default: the whole investigation window, compared with the baseline.")
    end_offset_s: int | None = Field(default=None, ge=-3600, le=3600,
                                     description="Focus period end, seconds from the investigation window start.")
    step_s: int | None = Field(default=None, ge=15, le=300, description="Resolution; default adapts to the period.")
    include_points: bool = Field(default=False,
                                 description="Also return a downsampled time series (<= 30 points) per series.")


# --- tools ------------------------------------------------------------------------------------------------
class ListMetricsTool(Tool):
    name = "list_metrics"
    description = ("Discover the metrics you may query (name, kind, unit, signal family, labels, meaning). "
                   "Filter by family or keyword. Does not query Prometheus.")
    args_model = ListMetricsArgs
    required_permission: ClassVar[Permission] = Permission.METRICS_READ

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        assert isinstance(args, ListMetricsArgs)
        kw = (args.keyword or "").lower()
        rows = [{"name": m.name, "kind": m.kind, "unit": m.unit, "family": m.family, "labels": list(m.labels),
                 "description": m.description}
                for m in EXPLORE_METRICS
                if (args.family is None or m.family == args.family)
                and (not kw or kw in m.name.lower() or kw in m.description.lower())]
        return ToolOutput(content={"tool": self.name, "families": list(FAMILIES), "metrics": rows,
                                   "note": "Histograms: histogram_quantile(0.95, sum by (le, ...) (rate(<name>[1m]))). "
                                           "Counters: rate(<name>[1m]) or increase(...)."})


class ExploreMetricTool(Tool):
    name = "explore_metric"
    description = ("Which label values a metric has over the baseline + investigation periods (series count and up to "
                   "15 values per label). Use it before filtering or grouping a query.")
    args_model = ExploreMetricArgs
    required_permission: ClassVar[Permission] = Permission.METRICS_READ

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        assert isinstance(args, ExploreMetricArgs)
        if args.metric not in EXPLORE_ALLOWED:
            raise QueryDenied(f"metric '{args.metric}' is not in the exploration allowlist (see list_metrics)",
                              kind="security" if is_denied_metric(args.metric) or text_security_signal(args.metric)
                              else "unknown_metric")
        src = ctx.require_prometheus()
        span = int(2 * ctx.window.duration_s)
        promql = f"last_over_time({args.metric}[{span}s])"
        check_dynamic_text(promql)
        await src.collector.check(promql, EXPLORE_ALLOWED)
        try:
            data, _ = await src.client.query(promql, ctx.window.end)
        except PrometheusError as exc:
            raise ToolError(str(exc)) from None
        result, dropped = filter_series(data.get("result", []))
        result, scrubbed = scrub_series(result)
        values: dict[str, set[str]] = {}
        for r in result:
            for k, v in _labels(r).items():
                values.setdefault(k, set()).add(v)
        info = METRIC_INFO.get(args.metric)
        labels = {k: {"distinct": len(v), "values": sorted(v)[:MAX_LABEL_VALUES]}
                  for k, v in sorted(values.items()) if k != "le"}
        if "le" in values:
            labels["le"] = {"distinct": len(values["le"]), "values": ["(histogram buckets)"]}
        return ToolOutput(content={"tool": self.name, "metric": args.metric, "series": len(result),
                                   "series_filtered_by_policy": dropped + scrubbed, "labels": labels,
                                   **({"kind": info.kind, "unit": info.unit, "family": info.family} if info else {})})


class QueryMetricsTool(Tool):
    name = "query_metrics"
    description = ("Run YOUR PromQL over a period you choose. Default: the investigation window compared with the "
                   "baseline (equal window before). With start/end offsets, a focus sub-period compared with the "
                   "equal-length period just before it. Returns per series: baseline/incident statistics, change, "
                   "when the peak occurred and when the value first exceeded the reference maximum; optionally a "
                   "downsampled time series. Every result is evidence you can cite.")
    args_model = QueryMetricsArgs
    required_permission: ClassVar[Permission] = Permission.METRICS_READ

    @staticmethod
    def periods(ctx: ToolContext, a: QueryMetricsArgs) -> tuple[TimeWindow, TimeWindow | None]:
        w = ctx.window
        if a.start_offset_s is None and a.end_offset_s is None:
            return w, w.baseline()
        dur = int(w.duration_s)
        lo = a.start_offset_s if a.start_offset_s is not None else 0
        hi = a.end_offset_s if a.end_offset_s is not None else dur
        if hi <= lo:
            raise ToolError("end_offset_s must be greater than start_offset_s")
        if lo < -dur or hi > dur:
            raise ToolError(f"the focus period must stay within the baseline + investigation periods "
                            f"(offsets from {-dur} to {dur} s)")
        if hi - lo < 60:
            raise ToolError("the focus period must last at least 60 s")
        focus = TimeWindow(start=w.start + timedelta(seconds=lo), end=w.start + timedelta(seconds=hi))
        ref_start = focus.start - (focus.end - focus.start)
        reference = TimeWindow(start=ref_start, end=focus.start) if ref_start >= w.baseline().start else None
        return focus, reference

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        a: QueryMetricsArgs = args            # type: ignore[assignment]
        src = ctx.require_prometheus()
        promql = a.promql.strip()
        check_dynamic_text(promql)
        ast = await src.collector.check(promql, EXPLORE_ALLOWED)          # AST guard (raises QueryDenied)
        if ast is None:                                                     # already checked: re-parse for names
            ast = await src.client.parse_query(promql)
        metrics = metrics_of(ast)
        focus, reference = self.periods(ctx, a)
        step = a.step_s or choose_step(focus.duration_s, 15, 120)
        if focus.duration_s / step > 400:
            raise ToolError("too many points for this period: increase step_s")
        units = {METRIC_INFO[m].unit for m in metrics if m in METRIC_INFO}
        qid = dynamic_query_id(promql, metrics)
        ev, inc, ref = await collect_dynamic(
            src.collector, promql, query_id=qid, description=a.purpose, unit=units.pop() if len(units) == 1 else "mixed",
            tool=self.name, window=focus, baseline_window=reference, step=step, ledger=ctx.ledger,
            allowed=EXPLORE_ALLOWED)
        view = self.view(ev, inc, ref, a.include_points, origin=ctx.window.start.timestamp())
        view["offsets_are_relative_to"] = ctx.window.start.isoformat()
        return ToolOutput(content={"tool": self.name, "evidence": [view]}, evidence_ids=[ev.evidence_id])

    @staticmethod
    def view(ev, inc: list[dict[str, Any]], ref: list[dict[str, Any]], include_points: bool,
             origin: float | None = None) -> dict[str, Any]:
        base_max = {tuple(sorted(_labels(r).items())): max((v for _, v in _points(r)), default=None) for r in ref}
        start = ev.window.start.timestamp() if origin is None else origin
        rows = []
        raw_by_key = {tuple(sorted(_labels(r).items())): r for r in inc}
        for s in ev.series:
            key = tuple(sorted((k, v) for k, v in s.labels.items() if k != "instance"))
            pts = _points(raw_by_key.get(key, {}))
            row: dict[str, Any] = {
                "labels": {k: v for k, v in s.labels.items() if k != "instance"},
                "baseline_mean": _r4(s.baseline_mean), "baseline_max": _r4(s.baseline_max),
                "incident_mean": _r4(s.incident_mean), "incident_min": _r4(s.incident_min),
                "incident_max": _r4(s.incident_max), "incident_last": _r4(s.incident_last),
                "change_ratio": _r4(s.change_ratio)}
            if pts:
                t_peak = max(pts, key=lambda p: p[1])[0]
                row["peak_at_offset_s"] = int(t_peak - start)
                bmax = base_max.get(key)
                if bmax is not None:
                    above = next((t for t, v in pts if v > bmax * 1.05 + 1e-9), None)
                    row["first_above_reference_max_at_offset_s"] = None if above is None else int(above - start)
            if include_points and pts:
                stride = max(1, math.ceil(len(pts) / MAX_POINTS_SHOWN))
                row["points"] = [[int(t - start), _r4(v)] for t, v in pts[::stride]]
            rows.append(row)
        rows.sort(key=_rank)
        out: dict[str, Any] = {
            "evidence_id": ev.evidence_id, "query": ev.query_id, "promql": ev.promql, "purpose": ev.description,
            "status": ev.status, "unit": ev.unit, "step_s": ev.step_s,
            "period": {"start": ev.window.start.isoformat(), "end": ev.window.end.isoformat()},
            "reference": ({"start": ev.baseline_window.start.isoformat(), "end": ev.baseline_window.end.isoformat()}
                          if ev.baseline_window else None),
            "series": rows[:MAX_SERIES_SHOWN]}
        if len(rows) > MAX_SERIES_SHOWN or ev.truncated:
            out["more_series_not_shown"] = max(len(rows) - MAX_SERIES_SHOWN, 0) or True
        if ev.filtered_series:
            out["series_filtered_by_policy"] = ev.filtered_series
        if ev.error:
            out["error"] = ev.error
        return out


def _rank(row: dict[str, Any]) -> tuple:
    ch = row.get("change_ratio")
    return (0 if ch is not None else 1, -(abs(ch) if ch is not None else (row.get("incident_max") or 0.0)))


def zero_series(s: SeriesSummary) -> bool:
    return all(not v for v in (s.baseline_mean, s.incident_mean, s.incident_max))


EXPLORE_TOOLS: tuple[type[Tool], ...] = (ListMetricsTool, ExploreMetricTool, QueryMetricsTool)
