from __future__ import annotations

import httpx
import pytest
from pydantic import BaseModel, ValidationError

from sre_agents.contracts.agent import Permission
from sre_agents.tools.base import Tool, ToolContext, ToolRegistry, inline_schema
from sre_agents.tools.prometheus import catalog
from sre_agents.tools.prometheus.client import ForbiddenEndpoint, PrometheusReadClient
from sre_agents.tools.prometheus.evidence import EvidenceLedger, PrometheusEvidenceCollector
from sre_agents.tools.prometheus.guard import QueryDenied
from sre_agents.tools.prometheus.tools import (
    LLM_TOOLS,
    DatabaseSignalsTool,
    FiringAlertsTool,
    NoArgs,
    ServiceArgs,
    build_registry,
)
from tests.fakes import FakePrometheus, make_ctx, series, window


@pytest.mark.parametrize("path", ["/api/v1/targets", "/api/v1/series", "/api/v1/label/__name__/values",
                                  "/federate", "/api/v1/admin/tsdb/delete_series", "/-/reload", "/api/v1/status/config",
                                  "/scenarios", "/internal/faults"])
async def test_client_refuses_non_allowlisted_endpoints_without_sending(prom, path):
    client = prom.client()
    with pytest.raises(ForbiddenEndpoint):
        await client._get(path)
    assert prom.requests == []


@pytest.mark.parametrize("args", [
    {"service": "incident-simulator"}, {"service": "traffic-generator"}, {"service": "postgres"},
    {"service": "order-service", "promql": "fault_injection_active"}, {"service": 'order-service"} or up{'},
    {"query": "up"}, {},
])
def test_service_args_accept_only_known_services(args):
    with pytest.raises(ValidationError):
        ServiceArgs.model_validate(args)


def test_no_args_rejects_any_argument():
    with pytest.raises(ValidationError):
        NoArgs.model_validate({"promql": "up"})


def test_tool_schemas_are_inline_and_closed():
    for cls in LLM_TOOLS:
        schema = cls().spec().parameters
        assert "$ref" not in str(schema) and "$defs" not in schema
        assert schema.get("additionalProperties") is False
        assert "promql" not in str(schema).lower() and "query" not in schema.get("properties", {})


def test_registry_refuses_tools_with_side_effects():
    class Restart(Tool):
        name = "restart_service"
        description = "restart"
        args_model = ServiceArgs
        required_permission = Permission.METRICS_READ
        side_effects = "write"  # type: ignore[assignment]

        async def run(self, args, ctx):  # pragma: no cover
            raise AssertionError

    reg = ToolRegistry()
    with pytest.raises(ValueError, match="side effects"):
        reg.register(Restart())


def test_registry_resolves_by_allowlist_and_permission():
    reg = build_registry()
    assert reg.resolve(frozenset({"get_golden_signals", "nope"}), frozenset({Permission.METRICS_READ})).keys() \
        == {"get_golden_signals"}
    assert reg.resolve(frozenset({"get_golden_signals"}), frozenset()) == {}
    prom = {t.name for t in LLM_TOOLS} | {"triage_overview", "triage_overview_v2"} | {"list_metrics", "explore_metric", "query_metrics"}
    prom |= {"scan_anomalies"}    # Metrics v3.1: the v2 triage as an optional tool
    # the shared registry also holds the Loki tools (logs:read): never resolved with metrics:read
    assert set(reg.resolve(frozenset(reg.names()), frozenset({Permission.METRICS_READ}))) == prom


def test_inline_schema_resolves_nested_refs():
    class Inner(BaseModel):
        x: int

    class Outer(BaseModel):
        items: list[Inner]

    assert "$ref" not in str(inline_schema(Outer))


async def test_database_tool_records_evidence_with_baseline_and_filters_ground_truth():
    w = window()
    incident_start = w.start.timestamp()

    def data(promql, start, end):
        rows = [series({"service": "order-service", "state": "in_use"},
                       [10, 10, 10] if start >= incident_start else [2, 3, 2], start),
                series({"service": "incident-simulator"}, [1, 1], start),
                series({"__name__": "fault_injection_active", "service": "order-service"}, [1], start)]
        if "acquire_duration" in promql:
            rows.append(series({"service": "order-service"}, ["NaN", "+Inf", 0.5], start))
        return rows

    prom = FakePrometheus(series_fn=data)
    ctx = make_ctx(prom, w)
    out = await DatabaseSignalsTool().run(ServiceArgs(service="order-service"), ctx)
    assert len(out.evidence_ids) == len(catalog.DATABASE)
    ev = ctx.ledger.get(out.evidence_ids[1])           # db.pool_in_use
    assert ev.query_id == "db.pool_in_use" and ev.status == "ok"
    assert ev.promql == 'db_pool_connections{service="order-service",state="in_use"}'
    assert ev.filtered_series == 2 and len(ev.series) == 1
    s = ev.series[0]
    assert (s.baseline_mean, s.incident_mean, s.incident_max) == (pytest.approx(7 / 3, rel=1e-5), 10, 10)
    assert s.change_ratio == pytest.approx((10 - 7 / 3) / (7 / 3), rel=1e-5)
    assert ev.raw_sha256 and ev.evidence_id in ctx.ledger.raw
    assert b"incident-simulator" not in ctx.ledger.raw[ev.evidence_id]
    wait = ctx.ledger.get(out.evidence_ids[3])         # NaN / Inf are ignored
    assert [x.points for x in wait.series if x.labels == {"service": "order-service"}][-1] == 1
    content = str(out.content)
    assert "incident-simulator" not in content and "fault_injection" not in content
    assert set(prom.paths()) <= {"/api/v1/parse_query", "/api/v1/query_range"}


async def test_collector_denies_a_non_catalogue_query_before_running_it(prom):
    ctx = make_ctx(prom)
    for q in ("fault_injection_active", 'up{job=~"incident.*"}', "incident_scenario_active or up",
              'label_replace(up, "job", "x", "", "")', "node_cpu_seconds_total"):
        with pytest.raises(QueryDenied):
            await ctx.require_prometheus().collector.check(q)
    assert "/api/v1/query_range" not in prom.paths()


async def test_alerts_tool_filters_and_records(prom):
    prom.alerts = [{"labels": {"alertname": "HighErrorRate", "service": "order-service", "severity": "critical"},
                    "state": "firing", "activeAt": "2026-10-17T09:55:00Z"},
                   {"labels": {"alertname": "ServiceDown", "job": "incident-simulator"}, "state": "firing"}]
    ctx = make_ctx(prom)
    out = await FiringAlertsTool().run(NoArgs(), ctx)
    ev = ctx.ledger.get(out.evidence_ids[0])
    assert ev.filtered_series == 1 and [s.labels["alertname"] for s in ev.series] == ["HighErrorRate"]


async def test_prometheus_errors_become_error_evidence():
    fake = FakePrometheus()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/query_range":
            return httpx.Response(200, json={"status": "error", "errorType": "timeout", "error": "query timed out"})
        return fake.handler(request)

    client = PrometheusReadClient("http://prometheus:9090", transport=httpx.MockTransport(handler))
    ctx = ToolContext.for_prometheus(window(), EvidenceLedger(), client,
                                     PrometheusEvidenceCollector(client, max_series=50, max_points=240, min_step_s=15))
    out = await DatabaseSignalsTool().run(ServiceArgs(service="order-service"), ctx)
    ev = ctx.ledger.get(out.evidence_ids[0])
    assert ev.status == "error" and "timed out" in ev.error
