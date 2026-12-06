"""Tempo client, TraceQL guard, span projection, trace analysis and the five Tempo tools (fake Tempo, no network)."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from sre_agents.contracts.agent import Permission
from sre_agents.contracts.common import TimeWindow
from sre_agents.contracts.evidence import TraceEvidence
from sre_agents.tools.base import ObservabilitySources, TempoSource, ToolContext, ToolError
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.guard import LogQueryDenied
from sre_agents.tools.registry import build_registry
from sre_agents.tools.tempo.analysis import build_tree, critical_path, edges
from sre_agents.tools.tempo.client import (
    ForbiddenEndpoint,
    MalformedResponse,
    SpanRecord,
    TempoError,
    TempoReadClient,
    norm_trace_id,
    parse_search,
)
from sre_agents.tools.tempo.guard import TraceQueryDenied, assert_clean, check_traceql, project_span
from sre_agents.tools.tempo.tools import (
    TEMPO_TOOL_NAMES,
    GetTraceTool,
    SearchTracesTool,
    TraceAttributeValuesTool,
    TraceDependenciesTool,
    TraceStatsTool,
    register_tempo_tools,
)
from tests.tempo_fakes import END, START, FakeTempo, build_traces

W = TimeWindow(start=START, end=END)
LEAK = ("incident-simulator", "/internal/", "pg_sleep", "172.18.", "10.1.2.3", "10.0.0.1", "hunter2",
        "traffic-generator", "app_user", "42.00", "ref-123", "inject")


def ctx_for(fake: FakeTempo, window: TimeWindow = W) -> ToolContext:
    client = TempoReadClient("http://tempo:3200", transport=fake.transport())
    from sre_agents.tools.tempo.evidence import TempoEvidenceCollector
    return ToolContext(window=window, ledger=EvidenceLedger(),
                       sources=ObservabilitySources(tempo=TempoSource(collector=TempoEvidenceCollector(client))))


async def call(tool, ctx: ToolContext, **kw) -> dict:
    out = await tool.run(tool.args_model(purpose="test", **kw), ctx)
    assert_clean(out.content)
    return out.content


def ev_of(content: dict) -> dict:
    return content["evidence"][0]


# --- guard ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("q", [
    '{ } | count_over_time() by (resource.service.name, status)',
    '{ resource.service.name = "order-service" && kind = server && span.http.route = "/orders/{order_id}" }',
    '{ status = error && duration >= 250ms && span.http.response.status_code = 503 }',
    '{ name = "GET /products/{product_id}" } | select(resource.service.name, name, status, span.error.type)',
    '{ span.peer.service != "x" } | histogram_over_time(duration) by (span.http.route)',
])
def test_the_guard_accepts_the_queries_the_tools_render(q):
    check_traceql(q)


@pytest.mark.parametrize("q", [
    '{ name =~ ".*" }',                                         # regex
    '{ span.db.statement = "x" }',                              # attribute outside the allowlist
    '{ span.client.address = "1" }',
    '{ resource.service.name = "incident-simulator" }',         # denied component
    '{ resource.service.name = "tempo" }',                      # not an application service
    '{ name = "a" } || { name = "b" }',                         # structural / union
    '{ name = "a" } >> { name = "b" }',
    '{ name = "a" || name = "b" }',
    '{ span.http.route = "/internal/faults" }',                 # injection artefact
    '{ name = "pg_sleep" }',
    '{ name = "a" } | rate()',                                  # stage outside the allowlist
    '{ name = "a" } | select(span.db.statement)',
    '{ parent.name = "a" }',
    '{ name = "a\\" }',
    '{ name = "a" }\n| count_over_time()',
])
def test_the_guard_refuses_anything_else(q):
    with pytest.raises(TraceQueryDenied):
        check_traceql(q)


def test_trace_query_denied_is_a_query_denied_for_the_runtime():
    assert issubclass(TraceQueryDenied, LogQueryDenied)


def test_projection_masks_and_drops():
    view = project_span("order-service", "SELECT", "client", "ok", "error at 10.0.0.9 password=x",
                        {"db.system": "postgresql", "db.statement": "SELECT pg_sleep($1)", "db.user": "u",
                         "server.address": "172.18.0.5:5432", "client.address": "1.2.3.4"})
    text = json.dumps(view)
    assert "pg_sleep" not in text and "10.0.0.9" not in text and "172.18" not in text and "db.user" not in text
    assert view["attributes"]["db.statement_kind"] == "SELECT" and "db.statement_fingerprint" in view["attributes"]
    assert project_span("incident-simulator", "x", "internal", "unset", "", {}) is None
    assert project_span("api-gateway", "POST /internal/faults", "server", "unset", "", {}) is None
    # the load generator's user agent is never shown and does not drop the span (root spans would vanish)
    root = project_span("api-gateway", "POST /api/v1/orders", "server", "unset", "",
                        {"user_agent.original": "sre-traffic-generator/1.0", "http.route": "/api/v1/orders"})
    assert root is not None and "user_agent.original" not in json.dumps(root)
    host = project_span("order-service", "POST", "client", "unset", "", {"server.address": "payment-service:8000"})
    assert host["attributes"]["server.address"] == "payment-service"


# --- client ---------------------------------------------------------------------------------------------------
def test_trace_ids_are_normalised_and_validated():
    assert norm_trace_id("dfdad34977f17835cbdcf1d4a74e24d") == "0dfdad34977f17835cbdcf1d4a74e24d"
    with pytest.raises(MalformedResponse):
        norm_trace_id("not-hex")
    with pytest.raises(MalformedResponse):
        parse_search({"traces": [{"traceID": 12}]})
    assert issubclass(TempoError, ToolError)


async def test_the_client_only_reaches_its_endpoints():
    fake = FakeTempo(build_traces(START, END))
    c = TempoReadClient("http://tempo:3200", transport=fake.transport())
    for bad in ("/api/v2/search/tags", "/flush", "/api/echo", "/api/v2/traces/../../x", "/api/v2/search/tag/x/values"):
        with pytest.raises(ForbiddenEndpoint):
            await c._get(bad, {})
    with pytest.raises(ForbiddenEndpoint):
        await c.tag_values("span.db.statement; drop", "{ }", START, END)
    assert all(p != "/flush" for p, _ in fake.requests)


@pytest.mark.parametrize("mode", ["fail", "malformed", "timeout", "oversize"])
async def test_a_failing_tempo_becomes_an_error_record_never_an_exception(mode):
    fake = FakeTempo(build_traces(START, END), **{mode: True})
    ctx = ctx_for(fake)
    out = await call(TraceStatsTool(), ctx, service="all", group_by=["service"])
    ev = ev_of(out)
    assert ev["status"] == "error" and out["failed_queries"] == [ev["evidence_id"]]
    assert "10.0.0.1" not in json.dumps(out) and "<html>" not in json.dumps(out)
    rec = ctx.ledger.get(ev["evidence_id"])
    assert isinstance(rec, TraceEvidence) and rec.status == "error" and rec.error


# --- trace analysis -------------------------------------------------------------------------------------------
def _sp(sid, parent, svc, start, end, kind="server", status="unset", attrs=None, name="op"):
    return SpanRecord(trace_id="0" * 31 + "1", span_id=sid, parent_span_id=parent, service=svc, name=name, kind=kind,
                      status=status, status_message="", start_ns=start, end_ns=end, attributes=attrs or {})


def test_tree_self_time_critical_path_and_edges():
    a, b, c, d, e = ("%016x" % i for i in range(1, 6))
    spans = [_sp(a, None, "api-gateway", 0, 100),
             _sp(b, a, "api-gateway", 5, 95, kind="client"),
             _sp(c, b, "order-service", 6, 94),
             _sp(d, c, "order-service", 10, 20, kind="client", attrs={"db.system": "postgresql"}),
             _sp(e, c, "order-service", 30, 90, kind="client", status="error", attrs={"peer.service": "synthetic-psp"}),
             _sp("%016x" % 9, "%016x" % 99, "payment-service", 40, 50)]          # orphan
    nodes, roots, orphans = build_tree(spans)
    assert roots == [a] and orphans == ["%016x" % 9]
    assert nodes[c].depth == 2 and nodes[c].self_ns == (94 - 6) - (10 + 60)          # children 10..20, 30..90
    assert critical_path(nodes, a) == [a, b, c, e]                                   # the longest child each level
    got = {(x["caller"], x["callee"], x["error"]) for x in edges(nodes)}
    assert got == {("api-gateway", "order-service", False), ("order-service", "postgres", False),
                   ("order-service", "payment-provider", True)}


def test_overlapping_children_are_not_counted_twice():
    a, b, c = ("%016x" % i for i in range(1, 4))
    nodes, _, _ = build_tree([_sp(a, None, "api-gateway", 0, 100), _sp(b, a, "api-gateway", 10, 60, kind="client"),
                              _sp(c, a, "api-gateway", 40, 80, kind="client")])
    assert nodes[a].self_ns == 100 - 70


# --- tools ----------------------------------------------------------------------------------------------------
async def test_trace_stats_counts_errors_and_contrast_are_exact():
    spans = build_traces(START, END, fault="psp_timeout")
    ctx = ctx_for(FakeTempo(spans))
    out = await call(TraceStatsTool(), ctx, service="payment-service", kind="client", group_by=["service", "status"])
    rows = {r["status"]: r for r in ev_of(out)["rows"]}
    incident = [s for s in spans if s.service == "payment-service" and s.kind == "client"
                and START.timestamp() * 1e9 <= s.start < END.timestamp() * 1e9]
    assert rows["error"]["spans"] == rows["error"]["error_spans"] == len(incident) == 48
    assert rows["error"]["ref_spans"] == 0 and rows["error"]["errors_change"] == "NEW"
    assert rows["error"]["avg_ms"] == pytest.approx(3000, rel=1e-3) and rows["error"]["max_ms"] == pytest.approx(3000, rel=1e-3)
    assert rows["unset"]["spans"] == 0 and rows["unset"]["ref_spans"] == 48 and rows["unset"]["spans_change"] == "GONE"
    assert rows["error"]["p95_le_ms"] == pytest.approx(4294.967, rel=1e-3)       # power-of-two bucket upper bound


async def test_status_error_filter_does_not_double_count():
    """Regression (real Tempo, crash-loop window): status=error counted error spans twice."""
    ctx = ctx_for(FakeTempo(build_traces(START, END, fault="psp_timeout")))
    out = await call(TraceStatsTool(), ctx, service="payment-service", status="error", group_by=["name"])
    row = ev_of(out)["rows"][0]
    assert row["spans"] == row["error_spans"]


async def test_a_sub_period_is_compared_with_the_equal_period_before():
    ctx = ctx_for(FakeTempo(build_traces(START, END, fault="psp_timeout")))
    out = await call(TraceStatsTool(), ctx, service="payment-service", group_by=["status"], start_offset_s=120,
                     end_offset_s=240)
    ev = ev_of(out)
    assert ev["focus"]["offsets_s"] == [120, 240]
    assert ev["reference"]["start"] == (START + timedelta(seconds=0)).isoformat()
    with pytest.raises(ToolError):
        await call(TraceStatsTool(), ctx, service="all", start_offset_s=100, end_offset_s=120)  # < 60 s
    with pytest.raises(ToolError):
        await call(TraceStatsTool(), ctx, service="all", start_offset_s=0, end_offset_s=1200)   # out of range


async def test_search_get_trace_and_dependencies_on_a_failing_provider():
    ctx = ctx_for(FakeTempo(build_traces(START, END, fault="psp_timeout")))
    s = await call(SearchTracesTool(), ctx, service="payment-service", status="error", kind="client", limit=3)
    traces = ev_of(s)["traces"]
    assert len(traces) == 3 and all(t["matched_spans"][0]["attributes"]["psp.outcome"] == "timeout" for t in traces)
    tid = traces[0]["trace_id"]
    t = await call(GetTraceTool(), ctx, trace_id=tid)
    tv = ev_of(t)
    assert tv["root"] == {"service": "api-gateway", "name": "POST /api/v1/orders"}
    assert [p["service"] for p in tv["critical_path"]][-1] == "payment-service"
    assert tv["critical_path"][-1]["name"] == "POST" and tv["critical_path"][-1]["status"] == "error"
    assert {"caller": "payment-service", "callee": "payment-provider"}.items() <= next(
        e for e in tv["cross_service_calls"] if e["callee"] == "payment-provider").items()
    assert any(sp.get("events") for sp in tv["spans"])                    # exception event kept, masked
    d = await call(TraceDependenciesTool(), ctx, service="api-gateway", kind="server", sample=6)
    edge = next(e for e in ev_of(d)["edges"] if e["callee"] == "payment-provider")
    assert edge["calls"] == edge["error_calls"] == 6 and edge["baseline_error_calls"] == 0
    assert ev_of(d)["sampled_traces"] == {"focus": 6, "reference": 6}


async def test_get_trace_refuses_a_trace_outside_the_investigation():
    spans = build_traces(START, END)
    far = TimeWindow(start=START + timedelta(hours=2), end=END + timedelta(hours=2))
    ctx = ctx_for(FakeTempo(spans), far)
    with pytest.raises(ToolError):
        await call(GetTraceTool(), ctx, trace_id=spans[0].trace_id)
    unknown = await call(GetTraceTool(), ctx_for(FakeTempo(spans)), trace_id="ab" * 16)
    assert ev_of(unknown)["status"] == "empty"


async def test_attribute_values_and_discovery():
    ctx = ctx_for(FakeTempo(build_traces(START, END, fault="psp_timeout")))
    out = await call(TraceAttributeValuesTool(), ctx, service="payment-service", attribute="psp.outcome")
    assert ev_of(out)["values"] == ["timeout"]


async def test_identical_calls_are_served_from_the_ledger():
    fake = FakeTempo(build_traces(START, END))
    ctx = ctx_for(fake)
    first = await call(TraceStatsTool(), ctx, service="all", group_by=["service"])
    n = len(fake.requests)
    again = await call(TraceStatsTool(), ctx, service="all", group_by=["service"])
    assert len(fake.requests) == n and again["already_returned"][0]["evidence_id"] == ev_of(first)["evidence_id"]
    ctx.require_tempo().delivered.clear()                      # a new attempt: content again, no new query
    third = await call(TraceStatsTool(), ctx, service="all", group_by=["service"])
    assert len(fake.requests) == n and third["reused_without_new_query"] == [ev_of(first)["evidence_id"]]


async def test_hostile_spans_never_reach_the_model():
    ctx = ctx_for(FakeTempo(build_traces(START, END, fault="psp_timeout", hostile=True)))
    outs = [await call(TraceStatsTool(), ctx, service="all", group_by=["service", "name"]),
            await call(SearchTracesTool(), ctx, service="all", limit=20),
            await call(TraceDependenciesTool(), ctx, service="all", sample=6),
            await call(TraceAttributeValuesTool(), ctx, service="all", attribute="name")]
    tid = ev_of(outs[1])["traces"][0]["trace_id"]
    outs.append(await call(GetTraceTool(), ctx, trace_id=tid, max_spans=150))
    blob = json.dumps(outs) + json.dumps([e.model_dump(mode="json") for e in ctx.ledger.of_source("tempo")])
    blob += "".join(r.decode() for r in ctx.ledger.raw.values())
    for leak in LEAK:
        assert leak not in blob, leak
    assert ev_of(outs[4])["filtered_spans"] >= 2


def test_registration_is_separate_and_permission_bound():
    reg = build_registry()
    assert not TEMPO_TOOL_NAMES & set(reg.names())                       # the default registry is unchanged
    register_tempo_tools(reg)
    assert TEMPO_TOOL_NAMES <= set(reg.names())
    assert set(reg.resolve(TEMPO_TOOL_NAMES, frozenset({Permission.TRACES_READ}))) == TEMPO_TOOL_NAMES
    assert reg.resolve(TEMPO_TOOL_NAMES, frozenset({Permission.METRICS_READ, Permission.LOGS_READ})) == {}
    assert all(t.side_effects == "none" for t in reg.resolve(TEMPO_TOOL_NAMES, frozenset({Permission.TRACES_READ})).values())


async def test_without_a_tempo_source_tools_fail_as_tool_errors():
    ctx = ToolContext(window=W, ledger=EvidenceLedger())
    with pytest.raises(ToolError):
        await TraceStatsTool().run(TraceStatsTool.args_model(service="all", purpose="overview"), ctx)
