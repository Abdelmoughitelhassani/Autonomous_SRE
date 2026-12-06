"""Metrics v3.1 harness against the REAL Prometheus (read-only GETs), driven by a scripted policy - no LLM.

The policy orients with ``scan_anomalies``, records a hypothesis on the strongest hint and commits to a check of
that hint's signal family in the SAME turn, resolves it with the scan's own (fresh) evidence, then submits.  What is
asserted is the harness on live data: tool guard, check anchoring and relevance, working view, enforcement - never
the quality of a diagnosis.  The window is the most recent 10 minutes (a live window always has data).
"""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta

import pytest

from sre_agents.agents.metrics_analysis import MetricsAnalysisAgent
from sre_agents.agents.metrics_analysis.agent import MetricsAgentInput
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.common import TimeWindow, utcnow
from sre_agents.contracts.incident import IncidentInput
from sre_agents.contracts.investigation import JOURNAL_TOOL
from sre_agents.llm.base import LLMResponse, LLMUsage, ToolCall
from sre_agents.llm.scripted import ScriptedLLM
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import PrometheusEvidenceCollector
from sre_agents.tools.prometheus.tools import build_registry

pytestmark = pytest.mark.integration


def _turn(*calls) -> LLMResponse:
    return LLMResponse(content=None, usage=LLMUsage(3000, 200), model="scripted",
                       tool_calls=tuple(ToolCall(f"k{i}", n, json.dumps(a)) for i, (n, a) in enumerate(calls)))


def test_v31_harness_on_live_prometheus(prometheus_url):
    end = utcnow().replace(microsecond=0) - timedelta(minutes=1)
    win = TimeWindow(start=end - timedelta(minutes=10), end=end)
    client = PrometheusReadClient(prometheus_url)
    from sre_agents.tools.base import ToolContext
    ctx = ToolContext.for_prometheus(win, EvidenceLedger(), client,
                                     PrometheusEvidenceCollector(client, max_series=50, max_points=240, min_step_s=15))
    seen: dict = {}

    def t2(messages, tools):
        last = max(i for i, m in enumerate(messages) if m.role == "assistant")
        scan = next(json.loads(m.content) for m in messages[last + 1:]
                    if m.role == "tool" and '"tool":"scan_anomalies"' in (m.content or ""))
        seen["scan"] = scan
        hints = scan["anomalies"]
        top = hints[0] if hints else None
        targets = {"http_server", "db_pool", "cpu", "payment_provider"}
        ev = top["evidence_id"] if top and top.get("family") in targets else None
        resolve = [{"id": "c1", "outcome": "done", "evidence_ids": [ev], "result": "hint confirmed by the scan",
                    "effect": "supports"}] if ev else [{"id": "c1", "outcome": "not_possible", "evidence_ids": [],
                                                       "result": "no hint in the targeted families", "effect": "neutral"}]
        report = {"incident_detected": "uncertain" if top else "no", "anomaly_observed": bool(top),
                  "summary": "live harness check", "inconclusive_reason": "scripted policy" if top else None,
                  "observations": [{"id": "o1", "statement": "strongest scan deviation", "signal": "latency",
                                    "direction": "increase", "evidence_ids": [top["evidence_id"]]}] if top else []}
        return _turn((JOURNAL_TOOL, {"resolved_checks": resolve, "decision": "conclude", "note": "submit"}),
                     ("submit_findings", report))

    first = _turn(("scan_anomalies", {}),
                  (JOURNAL_TOOL, {"hypotheses": [{"id": "h1", "statement": "the strongest hint is the incident",
                                                  "status": "open"}],
                                  "planned_checks": [{"id": "c1", "hypothesis_ids": ["h1"], "kind": "confirm",
                                                      "goal": "confirm the strongest scan hint",
                                                      "targets": ["http_server", "db_pool", "cpu",
                                                                  "payment_provider"]}],
                                  "decision": "continue", "note": "scan then check"}))
    agent = MetricsAnalysisAgent(AgentRuntime(ScriptedLLM([first, t2]), build_registry()),
                                 Budget(max_llm_calls=8, max_tool_calls=16, max_input_tokens=60_000), profile="v3.1")
    async def go():
        try:
            return await agent.investigate(
                MetricsAgentInput(incident=IncidentInput(title="investigate the live window"), window=win), ctx)
        finally:
            await client.aclose()
    result = asyncio.run(go())
    assert result.status == "completed", result.error
    assert result.usage.tool_calls == 1 and result.evidence_ids                      # the scan ran on live data
    checks = {c["id"]: c for c in result.journal[-1]["checks"]}
    assert checks["c1"]["status"] in ("done", "not_possible")                         # never silently open
    o = result.output
    assert o.executed_checks == sorted(i for i, c in checks.items() if c["status"] == "done")
    assert o.rca_status in ("none", "unverified", "probable") and o.verified_root_cause is None
    assert all(e in ctx.ledger for e in result.evidence_ids)                          # provenance kept
    # DET-2 queried the real Prometheus (fixed read-only SLO expressions) and decided the detection axis
    assert o.detection_level in ("confirmed", "persistent", "spike", "none"), o.detection_basis
    assert o.detection_basis[0] == f"DET-2 level {o.detection_level}"
    assert (o.incident_detected == "yes") == (o.detection_level == "confirmed")
