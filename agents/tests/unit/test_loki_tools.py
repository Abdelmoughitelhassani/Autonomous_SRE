"""Loki tools: typed arguments, LOGS_READ permission, LogEvidence provenance in the common ledger, hostile Loki."""

from __future__ import annotations

import hashlib
import json

import pytest
from pydantic import ValidationError

from sre_agents.contracts.agent import Permission
from sre_agents.contracts.common import TimeWindow
from sre_agents.contracts.evidence import LogEvidence, make_evidence_id
from sre_agents.tools.base import LokiSource, ObservabilitySources, ToolContext, ToolError
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki import catalog
from sre_agents.tools.loki.client import LokiReadClient
from sre_agents.tools.loki.evidence import LokiEvidenceCollector
from sre_agents.tools.loki.guard import LogQueryDenied
from sre_agents.tools.loki.tools import (
    LOKI_TOOLS, DatabaseLogsTool, LogSamplesTool, LogSignatureDetailTool, LogSignaturesTool, NoArgs,
    RequestArgs, RequestLogsTool, SignatureArgs, SignaturesArgs, TraceArgs, TraceLogsTool, contrast,
)
from sre_agents.tools.prometheus.tools import LLM_TOOLS, TriageTool, TriageV2Tool, build_registry
from tests.loki_fakes import END, RID, START, TID, FakeLoki, adversarial_corpus
from tests.unit.test_loki_guard import LEAK

W = TimeWindow(start=START, end=END)


def ctx_for(fake: FakeLoki, window: TimeWindow = W) -> ToolContext:
    client = LokiReadClient("http://loki:3100", transport=fake.transport())
    return ToolContext(window=window, ledger=EvidenceLedger(),
                       sources=ObservabilitySources(loki=LokiSource(client, LokiEvidenceCollector(client))))


CALLS = [
    (LogSignaturesTool(), SignaturesArgs()),
    (LogSignaturesTool(), SignaturesArgs(service="order-service")),
    (LogSignatureDetailTool(), SignatureArgs(service="order-service", event="http_request", level="ERROR",
                                             status="500")),
    (LogSamplesTool(), SignatureArgs(service="order-service", event="db_pool_acquire_timeout")),
    (RequestLogsTool(), RequestArgs(request_id=RID)),
    (TraceLogsTool(), TraceArgs(trace_id=TID)),
    (DatabaseLogsTool(), NoArgs()),
]


async def run_all(fake: FakeLoki) -> tuple[ToolContext, list]:
    ctx = ctx_for(fake)
    return ctx, [await tool.run(args, ctx) for tool, args in CALLS]


# --- behaviour on an honest Loki ------------------------------------------------------------------------
async def test_signatures_contrast_incident_with_baseline():
    ctx = ctx_for(FakeLoki())
    out = await LogSignaturesTool().run(SignaturesArgs(service="order-service"), ctx)
    (ev,) = out.content["evidence"]
    rows = {(r["event"], r["level"], r.get("status")): r for r in ev["signatures"]}
    pool = rows[("db_pool_acquire_timeout", "ERROR", None)]
    assert (pool["incident"], pool["baseline"], pool["change"]) == (12, 0, "NEW")
    assert rows[("http_request", "ERROR", "500")]["change"] == "NEW"
    assert rows[("http_request", "INFO", "200")]["incident"] == 0
    assert ev["signatures"][0]["change"] == "NEW"
    assert ev["evidence_id"].startswith("lg-") and out.evidence_ids == [ev["evidence_id"]]


def test_contrast_rules():
    assert contrast(12, 0)[0] == "NEW" and contrast(0, 12)[0] == "GONE"
    assert contrast(40, 10)[0] == "UP" and contrast(10, 40)[0] == "DOWN"
    assert contrast(3, 0)[0] == "none" and contrast(11, 10)[0] == "none"
    assert contrast(30_000, 10_000)[0] == "UP" and contrast(10_000, 10_100)[0] == "none"   # approximation path


async def test_detail_samples_request_trace_and_database():
    ctx, outs = await run_all(FakeLoki())
    detail = outs[2].content["evidence"]
    assert detail[0]["incident_lines"] == 12 and detail[0]["baseline_lines"] == 0
    assert sum(b[2] for b in detail[0]["buckets"]) == 12 and len(detail[1]["entries"]) == 3
    samples = outs[3].content["evidence"][0]["entries"]
    assert len(samples) == 10 and all(s["event"] == "db_pool_acquire_timeout" for s in samples)
    req = outs[4].content["evidence"][0]
    assert {e["service"] for e in req["entries"]} == {"order-service", "api-gateway"} and req["trace_ids"] == [TID]
    assert [e["timestamp"] for e in req["entries"]] == sorted(e["timestamp"] for e in req["entries"])
    trace = outs[5].content["evidence"][0]
    assert set(trace["spans"]) == {"47999663989dc5dc", "1111111111111111"} and trace["request_ids"] == [RID]
    db = outs[6].content["evidence"][0]["groups"]
    slow = [g for g in db if g["labels"].get("kind") == "slow_statement"]
    assert {g["labels"]["app"] for g in slow} == {"order-service", "inventory-service"}
    assert max(g["duration_ms_max"] for g in slow) == 2018.393


async def test_every_record_keeps_its_provenance_in_the_common_ledger():
    ctx, outs = await run_all(FakeLoki())
    ids = [i for o in outs for i in o.evidence_ids]
    evs = [ctx.ledger.get(i, source="loki") for i in ids]
    assert all(isinstance(e, LogEvidence) for e in evs) and ctx.ledger.of_source("prometheus") == []
    for e in evs:
        assert e.source == "loki" and e.evidence_id == make_evidence_id("loki", e.query_id, e.logql, W)
        assert e.query_id in catalog.ALL_TEMPLATES and e.window == W and e.status in ("ok", "empty")
        assert e.raw_sha256 == hashlib.sha256(ctx.ledger.raw[e.evidence_id]).hexdigest()
        raw = json.loads(ctx.ledger.raw[e.evidence_id])
        assert raw["logql"] == e.logql and all(len(h) == 64 for h in raw["response_sha256"])
    sig = ctx.ledger.get(outs[1].evidence_ids[0])
    assert sig.baseline_window == W.baseline() and sig.entries == sum(c.incident_count for c in sig.counts)


async def test_evidence_ids_are_stable_across_runs():
    a, outs_a = await run_all(FakeLoki())
    b, outs_b = await run_all(FakeLoki())
    assert [o.evidence_ids for o in outs_a] == [o.evidence_ids for o in outs_b]
    assert [e.raw_sha256 for e in a.ledger.all()] == [e.raw_sha256 for e in b.ledger.all()]
    assert [o.content for o in outs_a] == [o.content for o in outs_b]


async def test_loki_errors_become_error_evidence_without_echo():
    fake = FakeLoki()
    fake.handler = lambda r: __import__("httpx").Response(400, text="parse error near incident-simulator")
    ctx = ctx_for(fake)
    out = await LogSamplesTool().run(SignatureArgs(service="order-service", event="http_request"), ctx)
    ev = ctx.ledger.get(out.evidence_ids[0])
    assert ev.status == "error" and "HTTP 400" in ev.error and "simulator" not in json.dumps(out.content)


async def test_limits_are_reported_as_truncation():
    fake = FakeLoki()
    ctx = ctx_for(fake)
    ctx.sources.loki.collector.max_entries = 5
    out = await LogSamplesTool().run(SignatureArgs(service="order-service", event="db_pool_acquire_timeout"), ctx)
    assert out.content["evidence"][0]["truncated"] is True and len(out.content["evidence"][0]["entries"]) == 5


# --- hostile Loki: the result guard alone ---------------------------------------------------------------
async def test_a_hostile_loki_returning_everything_leaks_nothing():
    fake = FakeLoki(adversarial_corpus(), hostile=True)
    ctx, outs = await run_all(fake)
    blobs = [json.dumps(o.content).lower() for o in outs]
    blobs += [r.decode().lower() for r in ctx.ledger.raw.values()]
    blobs += [e.model_dump_json().lower() for e in ctx.ledger.all()]
    for blob in blobs:
        for marker in LEAK:
            assert marker not in blob, (marker, blob[:300])
    assert sum(e.filtered_entries for e in ctx.ledger.all()) > 0


# --- arguments and permissions --------------------------------------------------------------------------
@pytest.mark.parametrize("model,data", [
    (SignatureArgs, {"service": "incident-simulator", "event": "http_request"}),
    (SignatureArgs, {"service": "postgres", "event": "http_request"}),
    (SignatureArgs, {"service": "order-service", "event": 'x" | line_format "y'}),
    (SignatureArgs, {"service": "order-service", "event": "http_request", "status": "5|0"}),
    (SignatureArgs, {"service": "order-service", "event": "http_request", "logql": "{}"}),
    (SignaturesArgs, {"service": "traffic"}),
    (RequestArgs, {"request_id": 'x" | json'}), (TraceArgs, {"trace_id": "0" * 31}),
    (NoArgs, {"query": '{service_name="incident-simulator"}'}),
])
def test_tool_arguments_are_typed_and_strict(model, data):
    with pytest.raises(ValidationError):
        model.model_validate(data)


@pytest.mark.parametrize("event", ["fault_enabled", "fault_disabled", "cpu_burn_started", "scenario_started",
                                   "scenario_stopped", "internal_admin_enabled", "incident_opened", "traffic_progress"])
async def test_asking_for_a_control_plane_event_is_a_policy_violation(event):
    fake = FakeLoki()
    ctx = ctx_for(fake)
    for tool in (LogSamplesTool(), LogSignatureDetailTool()):
        with pytest.raises(LogQueryDenied):
            await tool.run(SignatureArgs(service="order-service", event=event), ctx)
    assert fake.requests == [] and len(ctx.ledger) == 0


async def test_loki_tools_fail_cleanly_without_a_loki_source():
    ctx = ToolContext(window=W, ledger=EvidenceLedger())
    for tool, args in CALLS:
        with pytest.raises(ToolError, match="Loki is not available"):
            await tool.run(args, ctx)


def test_loki_tools_require_logs_read_and_are_in_the_shared_registry():
    reg = build_registry()
    loki = {t.name for t in LOKI_TOOLS} | {"count_logs", "log_timeline", "search_logs", "get_log_overview"}
    prom = {t.name for t in LLM_TOOLS} | {TriageTool.name, TriageV2Tool.name} | {"list_metrics", "explore_metric", "query_metrics"}
    prom |= {"scan_anomalies"}    # Metrics v3.1 (metrics:read)
    names = frozenset(reg.names())
    assert set(names) == loki | prom and not loki & prom
    from sre_agents.tools.loki.dynamic import DYNAMIC_LOKI_TOOLS
    assert all(t.required_permission is Permission.LOGS_READ and t.side_effects == "none" for t in
               (c() for c in (*LOKI_TOOLS, *DYNAMIC_LOKI_TOOLS)))
    assert set(reg.resolve(names, frozenset({Permission.LOGS_READ}))) == loki
    assert set(reg.resolve(names, frozenset({Permission.METRICS_READ}))) == prom
    assert reg.resolve(names, frozenset({Permission.TRACES_READ})) == {}


def test_the_metrics_agent_cannot_reach_a_loki_tool():
    from sre_agents.agents.metrics_analysis.agent import PROFILES, build_spec
    from sre_agents.contracts.agent import Budget
    reg = build_registry()
    for profile in PROFILES:
        spec = build_spec(Budget(), profile)
        tools = reg.resolve(spec.allowed_tools | {t.name for t in LOKI_TOOLS}, spec.permissions)
        assert not set(tools) & {t.name for t in LOKI_TOOLS}
        assert spec.permissions == frozenset({Permission.METRICS_READ})
