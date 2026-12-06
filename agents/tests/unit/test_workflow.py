"""The LangGraph workflow end to end, on a fake Prometheus, without any LLM key."""

from __future__ import annotations

import json
import re

from sre_agents.agents.metrics_analysis import MetricsAnalysisAgent
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.base import ChatMessage
from sre_agents.llm.offline import OfflineHeuristicLLM
from sre_agents.llm.scripted import ScriptedLLM, tool_call
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.prometheus.tools import build_registry
from sre_agents.topology import APP_SERVICES
from sre_agents.workflow.graph import MAX_ATTEMPTS, run_investigation
from tests.fakes import FakePrometheus, make_ctx, series, window

W = window()
T0 = W.start.timestamp()

# (baseline, incident) values per (query fragment, service); default flat.
POOL_INCIDENT = {
    ("service:http_error_ratio:rate1m", "order-service"): (0.0, 0.6),
    ("service:http_error_ratio:rate1m", "api-gateway"): (0.0, 0.3),
    ("service:http_latency_p95:rate1m", "order-service"): (0.05, 5.0),
    ("db_pool_acquire_timeouts_total", "order-service"): (0.0, 2.0),
    ("service:db_pool_utilization", "order-service"): (0.2, 1.0),
}


def platform(anomalies: dict) -> FakePrometheus:
    def fn(promql: str, start: float, end: float):
        incident = start >= T0
        if "{" in promql and ('service=~"' in promql or 'job=~"' in promql):
            services = APP_SERVICES
        else:
            services = tuple(re.findall(r'(?:service|job|container_name)="([a-z-]+)"', promql)[:1]) or ("",)
        out = []
        for svc in services:
            default = 1.0 if promql.startswith(("up", "service_ready", "service_dependency_up")) else 0.1
            values = next((v for (frag, s), v in anomalies.items() if frag in promql and s == svc), (default, default))
            val = values[1] if incident else values[0]
            labels = {"service": svc} if svc else {}
            out.append(series(labels, [val] * 4, start))
        return out
    return FakePrometheus(series_fn=fn)


async def investigate(llm, prom, budget=None):
    ctx = make_ctx(prom, W)
    agent = MetricsAnalysisAgent(AgentRuntime(llm, build_registry()), budget or Budget())
    state = await run_investigation(agent, ctx, "0" * 32, IncidentInput(title="checkout failing"), W)
    return state, ctx


async def test_offline_pipeline_finds_pool_exhaustion_with_evidence():
    state, ctx = await investigate(OfflineHeuristicLLM(), platform(POOL_INCIDENT))
    assert state["outcome"] == "validated", state["validation"]
    f = state["findings"]
    assert f.status == "anomaly_found"
    top = f.hypotheses[0]
    assert (top.component.name, top.component.subsystem, top.category) == ("order-service", "db_pool", "database")
    cited = {e for o in f.observations for e in o.evidence_ids}
    assert cited and all(ctx.ledger.get(e).status == "ok" for e in cited)
    assert {ctx.ledger.get(e).query_id for e in cited} >= {"db.acquire_timeouts", "triage.error_ratio"}
    run = state["agent_runs"][-1]
    assert run.status == "completed" and run.violations == [] and len(state["agent_runs"]) == 1


async def test_offline_pipeline_reports_no_anomaly_on_a_healthy_platform():
    state, _ = await investigate(OfflineHeuristicLLM(), platform({}))
    assert state["outcome"] == "validated"
    assert state["findings"].status == "no_anomaly" and state["findings"].hypotheses == []


def _triage_evidence(messages: list[ChatMessage]) -> dict:
    line = next(ln for m in messages if m.role == "user" and m.content
                for ln in m.content.splitlines() if ln.startswith("TRIAGE_JSON: "))
    triage = json.loads(line[len("TRIAGE_JSON: "):])
    return next(e for e in triage["evidence"] if e["query"] == "triage.error_ratio")


def _submit(value_offset: float):
    def step(messages, tools):
        ev = _triage_evidence(messages)
        s = next(x for x in ev["series"] if x["labels"]["service"] == "order-service")
        out = {"status": "inconclusive", "summary": "order-service answers 5xx",
               "observations": [{"id": "o1", "statement": "order-service 5xx ratio up", "signal": "errors",
                                 "direction": "increase", "incident_value": s["incident_mean"] + value_offset,
                                 "evidence_ids": [ev["evidence_id"]]}]}
        return tool_call("submit_findings", out)
    return step


async def test_validator_feedback_triggers_one_retry():
    llm = ScriptedLLM([_submit(+3.0), _submit(0.0)])
    state, _ = await investigate(llm, platform(POOL_INCIDENT))
    assert [r.status for r in state["agent_runs"]] == ["completed", "completed"]
    assert state["outcome"] == "validated"
    retry_prompt = next(m.content for m in llm.calls[1].messages if m.role == "user")
    assert "rejected by the report validator" in retry_prompt and "value_mismatch" in retry_prompt


async def test_workflow_terminates_when_the_agent_never_gets_it_right():
    llm = ScriptedLLM([_submit(+3.0)] * 10)
    state, _ = await investigate(llm, platform(POOL_INCIDENT))
    assert len(state["agent_runs"]) == MAX_ATTEMPTS
    assert state["outcome"] == "unvalidated"


async def test_agent_failure_ends_the_workflow():
    from sre_agents.llm.base import LLMError
    llm = ScriptedLLM([LLMError("HTTP 401", retryable=False)])
    state, ctx = await investigate(llm, platform({}))
    assert state["outcome"] == "agent_failed" and len(state["agent_runs"]) == 1
    assert len(ctx.ledger) > 0     # the deterministic triage evidence is still kept


async def test_offline_pipeline_in_structured_final_mode():
    ctx = make_ctx(platform(POOL_INCIDENT), W)
    rt = AgentRuntime(OfflineHeuristicLLM(), build_registry(), final_output_mode="json_schema")
    agent = MetricsAnalysisAgent(rt, Budget(max_llm_calls=3))      # forces an early (structured) finalisation
    state = await run_investigation(agent, ctx, "1" * 32, IncidentInput(title="checkout failing"), W)
    assert state["agent_runs"][-1].status == "completed", state["agent_runs"][-1].stop_reason
    assert state["outcome"] in ("validated", "validated_with_warnings")


# --- Phase 1: a retry is validated on what IT obtained -------------------------------------------------------------
def _db_evidence(messages: list[ChatMessage]) -> dict | None:
    for m in messages:
        if m.role == "tool" and m.content:
            for e in json.loads(m.content).get("evidence", []):
                if e.get("query") == "db.acquire_timeouts":
                    return e
    return None


def _pool_submit(offset: float, memory: dict):
    """Submit an observation of order-service's acquire timeouts; ``memory`` keeps the evidence across attempts
    (what a model could do with an id quoted in the validator's feedback)."""
    def step(messages, tools):
        ev = _db_evidence(messages) or memory["ev"]
        memory["ev"] = ev
        s = next(x for x in ev["series"] if x["labels"].get("service") == "order-service")
        return tool_call("submit_findings", {
            "status": "inconclusive", "summary": "order-service pool acquire timeouts",
            "observations": [{"id": "o1", "statement": "acquire timeouts appear", "signal": "database",
                              "direction": "increase", "service": "order-service",
                              "incident_value": s["incident_mean"] + offset, "evidence_ids": [ev["evidence_id"]]}]})
    return step


DB_CALL = ("get_database_signals", {"service": "order-service"})


async def test_a_retry_cannot_cite_evidence_only_the_rejected_attempt_obtained():
    mem: dict = {}
    llm = ScriptedLLM([tool_call(*DB_CALL), _pool_submit(+3.0, mem), _pool_submit(0.0, mem)])
    state, ctx = await investigate(llm, platform(POOL_INCIDENT))
    assert [r.status for r in state["agent_runs"]] == ["completed", "completed"]
    codes = {i.code for i in state["validation"].issues if i.severity == "error"}
    assert state["outcome"] == "unvalidated" and "stale_evidence" in codes, state["validation"]
    eid = mem["ev"]["evidence_id"]
    assert eid in ctx.ledger.ids_for("metrics_analysis", 1) and eid not in ctx.ledger.ids_for("metrics_analysis", 2)


async def test_a_retry_that_queries_again_is_validated():
    mem: dict = {}
    llm = ScriptedLLM([tool_call(*DB_CALL), _pool_submit(+3.0, mem), tool_call(*DB_CALL), _pool_submit(0.0, mem)])
    state, ctx = await investigate(llm, platform(POOL_INCIDENT))
    assert state["outcome"] == "validated", state["validation"]
    assert mem["ev"]["evidence_id"] in ctx.ledger.ids_for("metrics_analysis", 2)


async def test_every_attempt_is_attributed_in_the_ledger():
    state, ctx = await investigate(ScriptedLLM([_submit(+3.0), _submit(0.0)]), platform(POOL_INCIDENT))
    first, second = ctx.ledger.ids_for("metrics_analysis", 1), ctx.ledger.ids_for("metrics_analysis", 2)
    assert first and first == second          # the harness triage is re-run (same ids) by each attempt
    assert set(ctx.ledger.ids_for("metrics_analysis")) == {e.evidence_id for e in ctx.ledger.all()}
    assert all(p.agent == "metrics_analysis" and p.attempt in (1, 2)
               for e in ctx.ledger.with_provenance() for p in e.provenance)
