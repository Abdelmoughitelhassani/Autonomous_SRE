"""Against the real Tempo (read-only GETs): the TraceQL the tools render is valid for this Tempo, the tools run,
their numbers agree with Tempo's own answers, and the guard holds on the real spans - fetched raw here by the
test itself (never by a tool) to make sure the restricted content really exists and really is filtered.

Needs the sandbox (``TEMPO_URL``, default http://localhost:3200).  No LLM is called."""

from __future__ import annotations

import json
import os
from datetime import timedelta

import httpx
import pytest

from sre_agents.agents.traces_analysis.agent import TracesAnalysisAgent
from sre_agents.agents.traces_analysis.runner import run_traces_investigation
from sre_agents.contracts.common import TimeWindow, utcnow
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.offline_traces import ReactiveTracesPolicy
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.base import ObservabilitySources, TempoSource, ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.registry import build_registry
from sre_agents.tools.tempo.client import TempoReadClient
from sre_agents.tools.tempo.evidence import TempoEvidenceCollector
from sre_agents.tools.tempo.guard import assert_clean
from sre_agents.tools.tempo.tools import (
    GetTraceTool,
    SearchTracesTool,
    TraceAttributeValuesTool,
    TraceDependenciesTool,
    TraceStatsTool,
    register_tempo_tools,
)

pytestmark = pytest.mark.integration
TEMPO_URL = os.environ.get("TEMPO_URL", "http://localhost:3200")
LEAK = ("incident-simulator", "traffic-generator", "agent-orchestrator", "/internal/", "pg_sleep", "172.18.",
        "user_agent", "client.address", "db.user", "psp.reference", "payment.amount")


@pytest.fixture(scope="module")
def tempo_url() -> str:
    # Not /ready: this Tempo answers "Ingester not ready ... waiting" on /ready while serving queries normally.
    try:
        r = httpx.get(f"{TEMPO_URL}/api/search", params={"q": "{ }", "limit": 1}, timeout=10)
        ok = r.status_code == 200 and "traces" in r.json()
    except (httpx.HTTPError, ValueError):
        ok = False
    if not ok:
        pytest.skip(f"Tempo not reachable at {TEMPO_URL}")
    return TEMPO_URL


def _window() -> TimeWindow:
    end = utcnow().replace(second=0, microsecond=0) - timedelta(minutes=2)
    return TimeWindow(start=end - timedelta(minutes=15), end=end)


def _ctx(url: str, w: TimeWindow) -> ToolContext:
    return ToolContext(window=w, ledger=EvidenceLedger(), sources=ObservabilitySources(
        tempo=TempoSource(collector=TempoEvidenceCollector(TempoReadClient(url)))))


async def test_every_tool_runs_on_the_real_tempo_and_its_output_is_clean(tempo_url):
    w = _window()
    ctx = _ctx(tempo_url, w)
    outs = []
    for tool, kw in ((TraceStatsTool(), {"service": "all", "group_by": ["service", "status"]}),
                     (TraceStatsTool(), {"service": "order-service", "kind": "server", "group_by": ["http.route"]}),
                     (TraceStatsTool(), {"service": "all", "status": "error", "group_by": ["service", "error.type"]}),
                     (SearchTracesTool(), {"service": "all", "limit": 10}),
                     (TraceDependenciesTool(), {"service": "api-gateway", "kind": "server", "sample": 5}),
                     (TraceAttributeValuesTool(), {"service": "all", "attribute": "name"})):
        out = await tool.run(tool.args_model(purpose="live test", **kw), ctx)
        assert_clean(out.content)
        ev = out.content["evidence"][0]
        assert ev["status"] in ("ok", "empty"), ev
        outs.append(out.content)
    traces = outs[3]["evidence"][0].get("traces") or []
    if traces:
        t = await GetTraceTool().run(GetTraceTool.args_model(trace_id=traces[0]["trace_id"], purpose="live"), ctx)
        assert t.content["evidence"][0]["status"] == "ok"
        assert t.content["evidence"][0]["root"] is not None          # the root span is not filtered
        outs.append(t.content)
    blob = json.dumps(outs) + "".join(r.decode() for r in ctx.ledger.raw.values())
    for leak in LEAK:
        assert leak not in blob, leak
    await ctx.require_tempo().collector.client.aclose()


async def test_trace_stats_agrees_with_tempo_itself(tempo_url):
    """The tool's total for a service equals Tempo's own count_over_time summed independently by the test."""
    w = _window()
    ctx = _ctx(tempo_url, w)
    out = await TraceStatsTool().run(TraceStatsTool.args_model(service="all", group_by=["service"],
                                                               purpose="live test"), ctx)
    rows = {r["service"]: r["spans"] for r in out.content["evidence"][0]["rows"]}
    r = httpx.get(f"{tempo_url}/api/metrics/query_range", timeout=30, params={
        "q": "{ } | count_over_time() by (resource.service.name)", "start": int(w.start.timestamp()),
        "end": int(w.end.timestamp()), "step": "15s"})
    r.raise_for_status()
    for s in r.json().get("series", []):
        svc = next((x["value"]["stringValue"] for x in s["labels"] if x["key"] == "resource.service.name"), None)
        if svc in rows:
            total = sum(float(p["value"]) for p in s["samples"] if "value" in p
                        and w.start.timestamp() * 1000 - 7500 <= int(p["timestampMs"]) < w.end.timestamp() * 1000 - 7500)
            assert rows[svc] == int(round(total)), svc
    await ctx.require_tempo().collector.client.aclose()


async def test_the_restricted_content_exists_raw_and_never_passes_the_guard(tempo_url):
    """The test (not a tool) reads raw spans with sensitive attributes, then checks the tools never show them."""
    end = utcnow()
    raw = httpx.get(f"{tempo_url}/api/search", timeout=30, params={
        "q": '{ span.user_agent.original != "" } | select(span.user_agent.original, span.client.address)',
        "start": int((end - timedelta(minutes=90)).timestamp()), "end": int(end.timestamp()), "limit": 5}).json()
    blob = json.dumps(raw)
    if "traffic-generator" not in blob and "172." not in blob:
        pytest.skip("no restricted attribute in the last 90 minutes")
    tid = raw["traces"][0]["traceID"]
    ctx = _ctx(tempo_url, TimeWindow(start=end - timedelta(minutes=60), end=end))   # + 60 min of baseline
    out = await GetTraceTool().run(GetTraceTool.args_model(trace_id=tid.rjust(32, "0"), max_spans=150,
                                                           purpose="live"), ctx)
    text = json.dumps(out.content)
    for leak in LEAK:
        assert leak not in text, leak
    assert out.content["evidence"][0]["status"] == "ok"
    await ctx.require_tempo().collector.client.aclose()


async def test_the_whole_harness_runs_on_real_traces_with_the_test_policy(tempo_url):
    w = _window()
    ctx = _ctx(tempo_url, w)
    reg = build_registry()
    register_tempo_tools(reg)
    result, runs = await run_traces_investigation(TracesAnalysisAgent(AgentRuntime(ReactiveTracesPolicy(), reg)), ctx,
                                                  "live", IncidentInput(title="Live check", detected_at=w.end,
                                                                        window=w), w)
    assert result.output is not None and result.validation is not None
    assert result.metadata.outcome in ("validated", "validated_with_warnings")
    assert not [v for r in runs for v in r.violations]
    await ctx.require_tempo().collector.client.aclose()
