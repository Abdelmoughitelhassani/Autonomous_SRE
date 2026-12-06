"""The Prometheus tools an agent can be granted.  Arguments are typed; PromQL is never accepted."""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, ClassVar

from pydantic import BaseModel

from ...contracts.agent import Permission
from ...contracts.common import Strict, utcnow
from ...contracts.evidence import Evidence, SeriesSummary
from ...topology import ServiceName
from ..base import Tool, ToolContext, ToolError, ToolOutput, ToolRegistry
from . import catalog
from .client import PrometheusError
from .evidence import evidence_id
from .guard import filter_alerts

MAX_SERIES_SHOWN = 6


def _r4(v: float | None) -> float | None:
    return None if v is None else float(f"{v:.4g}")


def _all_zero(s: SeriesSummary) -> bool:
    return all(not v for v in (s.baseline_mean, s.incident_mean, s.incident_max))


class ServiceArgs(Strict):
    service: ServiceName


class NoArgs(Strict):
    pass


def compact(ev: Evidence) -> dict[str, Any]:
    """What the LLM sees of a piece of evidence: ids, meaning, and per-series statistics.

    Kept small on purpose (the whole conversation is resent on every call and providers meter tokens
    per minute): at most ``MAX_SERIES_SHOWN`` series, 4 significant digits, all-zero series counted only.
    """
    zero = [s for s in ev.series if _all_zero(s)]
    series = sorted((s for s in ev.series if not _all_zero(s)),
                    key=lambda s: -(abs(s.change_ratio) if s.change_ratio is not None else (s.incident_max or 0.0)))
    shown = [{"labels": {k: v for k, v in s.labels.items() if k != "instance"},
              "baseline_mean": _r4(s.baseline_mean), "incident_mean": _r4(s.incident_mean),
              "incident_max": _r4(s.incident_max), "change_ratio": _r4(s.change_ratio)}
             for s in series[:MAX_SERIES_SHOWN]]
    out: dict[str, Any] = {"evidence_id": ev.evidence_id, "query": ev.query_id, "what": ev.description,
                           "unit": ev.unit, "status": ev.status, "series": shown}
    if zero:
        out["series_all_zero"] = len(zero)
    if len(series) > MAX_SERIES_SHOWN or ev.truncated:
        out["more_series_not_shown"] = True
    if ev.error:
        out["error"] = ev.error
    return out


class TemplateGroupTool(Tool):
    """Runs a fixed group of catalogue templates for the given arguments."""

    group: ClassVar[str]
    extra_groups: ClassVar[tuple[str, ...]] = ()
    required_permission = Permission.METRICS_READ

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        service = getattr(args, "service", None)
        collector = ctx.require_prometheus().collector
        evidence = []
        for template in (t for g in (self.group, *self.extra_groups) for t in catalog.GROUPS[g]):
            if template.needs_service and service is None:
                continue
            # QueryDenied propagates: the runtime records it as a policy violation.
            evidence.append(await collector.collect(template, tool=self.name, window=ctx.window,
                                                    service=service, ledger=ctx.ledger))
        return ToolOutput(content={"tool": self.name, "service": service,
                                   "window": {"start": ctx.window.start.isoformat(), "end": ctx.window.end.isoformat()},
                                   "evidence": [compact(e) for e in evidence]},
                          evidence_ids=[e.evidence_id for e in evidence])


class GoldenSignalsTool(TemplateGroupTool):
    name = "get_golden_signals"
    description = "Traffic, 5xx ratio, p50/p95/p99 latency and in-flight requests of one service (incident vs baseline)."
    args_model = ServiceArgs
    group = "golden"


class RouteBreakdownTool(TemplateGroupTool):
    name = "get_route_breakdown"
    description = "Request rate, 5xx rate and p95 latency per route of one service."
    args_model = ServiceArgs
    group = "routes"


class DependencySignalsTool(TemplateGroupTool):
    name = "get_dependency_signals"
    description = ("Outbound calls of one service to other services: p95 latency, error ratio, errors by type "
                   "(timeout, connection_error, http_5xx...), retries, dependency health checks.")
    args_model = ServiceArgs
    group = "dependency"


class DatabaseSignalsTool(TemplateGroupTool):
    name = "get_database_signals"
    description = ("Database view of one service: pool utilisation, pool acquire timeouts and wait time, query p95 "
                   "per operation, query errors; plus PostgreSQL-wide connections and backends per state.")
    args_model = ServiceArgs
    group = "database"


class RuntimeSignalsTool(TemplateGroupTool):
    name = "get_runtime_signals"
    description = "Scrape health, readiness, process/container restarts, CPU and memory of one service."
    args_model = ServiceArgs
    group = "runtime"


class BusinessSignalsTool(TemplateGroupTool):
    name = "get_business_signals"
    description = ("Platform-wide business signals: orders/min, payment success ratio, payment provider outcomes "
                   "and latency, payment failures and order rejections by reason, pending orders, event consumer lag.")
    args_model = NoArgs
    group = "business"


class ServiceGraphTool(TemplateGroupTool):
    name = "get_service_graph"
    description = "Call rate and failed-call rate per client -> server edge, derived from traces."
    args_model = NoArgs
    group = "service_graph"


class TriageTool(TemplateGroupTool):
    """Run by the harness before the LLM starts (deterministic); not offered to the LLM."""

    name = "triage_overview"
    description = "Request rate, error ratio, p95 latency, scrape health and readiness of every service."
    args_model = NoArgs
    group = "triage"


class TriageV2Tool(TemplateGroupTool):
    """Metrics v2 triage: v1 RED/health + saturation signals + Prometheus alerts (deterministic, harness-run)."""

    name = "triage_overview_v2"
    description = ("Every service: RED + health, connection pools, outbound calls, DB query latency, CPU, restarts, "
                   "consumer lag, PostgreSQL connections, and pending/firing Prometheus alerts.")
    args_model = NoArgs
    group = "triage"
    extra_groups = ("triage_v2",)


class FiringAlertsTool(Tool):
    name = "get_firing_alerts"
    description = "Prometheus alerts currently pending or firing (alert rules of the platform)."
    args_model = NoArgs
    required_permission = Permission.METRICS_READ

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        client = ctx.require_prometheus().client
        started = time.perf_counter()
        try:
            data, _ = await client.alerts()
        except PrometheusError as exc:
            raise ToolError(str(exc)) from None
        alerts, dropped = filter_alerts(data.get("alerts", []))
        alerts.sort(key=lambda a: (a.get("labels", {}).get("alertname", ""), json.dumps(a.get("labels", {}))))
        series = [SeriesSummary(labels={**{k: str(v) for k, v in a.get("labels", {}).items()},
                                        "state": str(a.get("state", "")), "active_at": str(a.get("activeAt", ""))},
                                points=1, incident_mean=1.0, incident_min=1.0, incident_max=1.0, incident_last=1.0)
                  for a in alerts[:50]]
        raw = json.dumps(alerts, sort_keys=True).encode()
        promql = "ALERTS (GET /api/v1/alerts)"
        ev = Evidence(evidence_id=evidence_id("alerts.firing", promql + raw.decode(), ctx.window), tool=self.name,
                      query_id="alerts.firing", description="Alerts pending or firing at investigation time",
                      unit="alert", promql=promql, window=ctx.window, baseline_window=None, step_s=0,
                      executed_at=utcnow(), status="ok" if series else "empty", series=series,
                      filtered_series=dropped, truncated=len(alerts) > 50,
                      raw_sha256=hashlib.sha256(raw).hexdigest(),
                      duration_ms=int((time.perf_counter() - started) * 1000))
        ev = ctx.ledger.add(ev, raw)
        return ToolOutput(content={"tool": self.name, "evidence": [compact(ev)]}, evidence_ids=[ev.evidence_id])


LLM_TOOLS: tuple[type[Tool], ...] = (
    GoldenSignalsTool, RouteBreakdownTool, DependencySignalsTool, DatabaseSignalsTool, RuntimeSignalsTool,
    BusinessSignalsTool, ServiceGraphTool, FiringAlertsTool,
)


def build_registry(*, phase0: bool = False) -> ToolRegistry:
    """The shared registry (``tools/registry.py``: Prometheus + Loki tools); kept here for existing callers."""
    from ..registry import build_registry as build_all  # local import: the registry imports this module

    return build_all(phase0=phase0)
