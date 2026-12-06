"""Metrics v3.1: journal anchoring and relevance, working memory, budget visibility, detection / RCA contract,
harness enforcement, repair instead of redo, and the regression replay of Experiment 1's journal rejections.

The scripted "model" below is a reactive policy (it reads the tool results it received and decides): these tests
prove what the HARNESS accepts and refuses, not what a real model would do.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest
import structlog
from pydantic import ValidationError

from sre_agents.agents.metrics_analysis import MetricsAnalysisAgent
from sre_agents.agents.metrics_analysis.agent import MetricsAgentInput, build_spec
from sre_agents.agents.metrics_analysis.v31 import (
    CONFIDENCE_CAP_OPEN_CHECK,
    CONFIDENCE_CAP_REFUTED,
    check_relevance,
    enforce_output,
)
from sre_agents.contracts.agent import AgentResult, Budget
from sre_agents.contracts.findings_v31 import MetricsAnalysisOutputV31
from sre_agents.contracts.incident import IncidentInput
from sre_agents.contracts.investigation import JOURNAL_TOOL
from sre_agents.llm.base import ChatMessage, LLMResponse, LLMUsage, ToolCall
from sre_agents.llm.scripted import ScriptedLLM
from sre_agents.runtime.context import STATE_HEADER, working_view
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.prometheus.tools import build_registry
from sre_agents.workflow.graph import run_investigation
from sre_agents.workflow.validation_v31 import validate_v31
from sre_eval.replay_v31 import replay_journal
from tests.fakes import make_ctx
from tests.unit.test_dynamic_agents import W, world

POOL = 'service:db_pool_utilization{service="order-service"}'
LAT = "service:http_latency_p95:rate1m"
CPU = 'rate(process_cpu_seconds_total{job="order-service"}[1m])'
BUDGET = Budget(max_llm_calls=8, max_tool_calls=16, max_input_tokens=60_000, max_output_tokens=8_000)
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "metrics_v3_exp1_actions.json"


# --- helpers -------------------------------------------------------------------------------------------------------
def turn(*calls: tuple[str, dict[str, Any]], tokens: int = 100) -> LLMResponse:
    return LLMResponse(content=None, usage=LLMUsage(tokens, 20), model="scripted",
                       tool_calls=tuple(ToolCall(id=f"t{i}_{n}_{abs(hash(json.dumps(a, sort_keys=True))) % 10**6}",
                                                 name=n, arguments=json.dumps(a)) for i, (n, a) in enumerate(calls)))


def q(promql: str, purpose: str = "look") -> tuple[str, dict[str, Any]]:
    return "query_metrics", {"promql": promql, "purpose": purpose}


def step(**kw: Any) -> tuple[str, dict[str, Any]]:
    return JOURNAL_TOOL, {"hypotheses": [], "planned_checks": [], "resolved_checks": [], "decision": "continue",
                          "note": "next", **kw}


def hyp(i: str, status: str = "open", statement: str | None = "order-service pool is saturated",
        ev: tuple[str, ...] = ()) -> dict[str, Any]:
    d: dict[str, Any] = {"id": i, "status": status, "evidence_ids": list(ev)}
    if statement:
        d["statement"] = statement
    return d


def chk(i: str, targets: list[str], hyps: tuple[str, ...] = ("h1",), kind: str = "discriminate",
        service: str | None = None) -> dict[str, Any]:
    d: dict[str, Any] = {"id": i, "hypothesis_ids": list(hyps), "kind": kind, "goal": "tell the hypotheses apart",
                         "targets": targets}
    if service:
        d["service"] = service
    return d


def res(i: str, ev: list[str], outcome: str = "done", effect: str = "supports") -> dict[str, Any]:
    return {"id": i, "outcome": outcome, "evidence_ids": ev, "result": "observed", "effect": effect}


def results(messages: list[ChatMessage]) -> list[dict[str, Any]]:
    """Tool results of the last assistant turn (in the order they were appended)."""
    last = max(i for i, m in enumerate(messages) if m.role == "assistant")
    return [json.loads(m.content) for m in messages[last + 1:] if m.role == "tool"]


def evidence_of(messages: list[ChatMessage], promql_part: str) -> dict[str, Any]:
    for r in results(messages):
        for e in r.get("evidence", []):
            if promql_part in (e.get("promql") or ""):
                return e
    raise AssertionError(f"no evidence for {promql_part}")


def report(ev_pool: str, ev_lat: str, **kw: Any) -> dict[str, Any]:
    out = {
        "incident_detected": "yes", "anomaly_observed": True, "summary": "order-service pool saturated",
        "observations": [
            {"id": "o1", "statement": "pool utilisation of order-service rose", "service": "order-service",
             "signal": "saturation", "direction": "increase", "baseline_value": 0.2, "incident_value": 1.0,
             "evidence_ids": [ev_pool]},
            {"id": "o2", "statement": "order-service latency rose", "service": "order-service", "signal": "latency",
             "direction": "increase", "baseline_value": 0.1, "incident_value": 5.0, "evidence_ids": [ev_lat]}],
        "hypotheses": [{"id": "h1", "summary": "order-service connection pool exhausted",
                        "component": {"kind": "service", "name": "order-service", "subsystem": "db_pool"},
                        "category": "database", "confidence": 0.9, "supporting_observation_ids": ["o1", "o2"],
                        "refutation_checks": ["c1: pool utilisation"]}],
        "suspected_root_cause": "h1", "verified_root_cause": "h1", "supporting_evidence": [ev_pool, ev_lat],
        "affected_services": ["order-service"]}
    out.update(kw)
    return out


async def run_v31(steps, budget: Budget = BUDGET, prom=None):
    ctx = make_ctx(prom or world("pool"))
    agent = MetricsAnalysisAgent(AgentRuntime(ScriptedLLM(steps), build_registry()), budget, profile="v3.1")
    result = await agent.investigate(MetricsAgentInput(incident=IncidentInput(title="investigate"), window=W), ctx)
    return result, ctx, agent


def ledger_checks(result: AgentResult) -> dict[str, dict[str, Any]]:
    return {c["id"]: c for c in result.journal[-1]["checks"]}


def rejected(result: AgentResult) -> list[str]:
    return [r["reason"] for e in result.journal if e["type"] == "step" for r in e["rejected"]]


@pytest.fixture(autouse=True)
def _quiet():
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    yield
    structlog.reset_defaults()


# --- 1. contract -------------------------------------------------------------------------------------------------
def test_v31_status_and_rca_status_are_derived_and_never_trusted_from_input():
    o = MetricsAnalysisOutputV31.model_validate(report("ev-aaaaaa", "ev-bbbbbb", verified_root_cause=None,
                                                       inconclusive_reason="c1 not run"))
    assert (o.status, o.rca_status, o.confidence) == ("anomaly_found", "probable", 0.9)
    dumped = o.model_dump(mode="json")
    assert dumped["status"] == "anomaly_found" and dumped["rca_status"] == "probable"
    tampered = {**dumped, "status": "no_anomaly", "rca_status": "verified", "confidence": 0.0}
    again = MetricsAnalysisOutputV31.model_validate(tampered)
    assert (again.status, again.rca_status, again.confidence) == ("anomaly_found", "probable", 0.9)


@pytest.mark.parametrize("change, match", [
    ({"verified_root_cause": "h2"}, "verified_root_cause must equal"),
    ({"incident_detected": "no"}, "cannot have a suspected root cause"),
    ({"verified_root_cause": None}, "inconclusive_reason is required"),
    ({"suspected_root_cause": "h9"}, "must be the id of a listed hypothesis"),
    ({"observations": [], "hypotheses": [], "suspected_root_cause": None, "verified_root_cause": None},
     "requires anomaly_observed and at least one observation"),
    ({"supporting_evidence": ["not-an-id"]}, "not evidence ids"),
])
def test_v31_contract_rules(change, match):
    with pytest.raises(ValidationError, match=match):
        MetricsAnalysisOutputV31.model_validate(report("ev-aaaaaa", "ev-bbbbbb", **change))


def test_a_plausible_hypothesis_is_not_a_verified_cause_and_uncertain_detection_states_why():
    o = MetricsAnalysisOutputV31.model_validate(report("ev-aaaaaa", "ev-bbbbbb", incident_detected="uncertain",
                                                       verified_root_cause=None, inconclusive_reason="c1 open"))
    assert o.status == "inconclusive" and o.rca_status == "probable" and o.verified_root_cause is None


def test_v31_output_round_trips_through_agent_result():
    o = MetricsAnalysisOutputV31.model_validate(report("ev-aaaaaa", "ev-bbbbbb"))
    r = AgentResult(agent="metrics_analysis", agent_version="0.3.1", prompt_version="x", status="completed",
                    stop_reason="submitted", output=o, usage={}, provider="p", model="m")
    back = AgentResult.model_validate_json(r.model_dump_json())
    assert back.output_model == "MetricsAnalysisOutputV31" and back.output == o


# --- 2. journal anchoring and relevance (real runtime loop) ------------------------------------------------------
def test_a_check_planned_in_the_same_turn_as_its_query_is_resolved_by_that_query():
    """Experiment 1's 34 rejections: the model listed the data call BEFORE the journal call of the same turn."""
    seen: dict[str, str] = {}

    def t2(messages, tools):
        seen["pool"] = evidence_of(messages, "db_pool_utilization")["evidence_id"]
        seen["lat"] = evidence_of(messages, "http_latency_p95")["evidence_id"]
        return turn(step(hypotheses=[hyp("h1", "well_supported", None, (seen["pool"],))],
                         resolved_checks=[res("c1", [seen["pool"]])], decision="conclude"),
                    ("submit_findings", report(seen["pool"], seen["lat"])))
    steps = [turn(q(POOL), q(LAT), step(hypotheses=[hyp("h1")],
                                         planned_checks=[chk("c1", ["db_pool"], kind="refute",
                                                             service="order-service")])),
             t2]
    result, _, _ = asyncio_run(run_v31(steps))
    assert result.status == "completed", result.error
    assert ledger_checks(result)["c1"]["status"] == "done" and not rejected(result)
    assert result.output.rca_status == "verified" and result.output.executed_checks == ["c1"]


def test_evidence_obtained_before_the_plan_never_resolves_it():
    seen: dict[str, str] = {}

    def t2(messages, tools):
        seen["pool"] = evidence_of(messages, "db_pool_utilization")["evidence_id"]
        return turn(step(planned_checks=[chk("c1", ["db_pool"])]))

    def t3(messages, tools):
        return turn(step(resolved_checks=[res("c1", [seen["pool"]])]))
    steps = [turn(q(POOL), step(hypotheses=[hyp("h1")])), t2, t3, *[turn(q(CPU, f"cpu {i}")) for i in range(6)]]
    result, _, _ = asyncio_run(run_v31(steps))
    assert any("obtained after the check was planned" in r for r in rejected(result))
    assert ledger_checks(result)["c1"]["status"] != "done"


def test_a_check_cannot_be_resolved_with_evidence_it_has_not_seen_yet():
    steps = [turn(step(hypotheses=[hyp("h1")], planned_checks=[chk("c1", ["db_pool"])],
                       resolved_checks=[res("c1", ["ev-0123456789"])]), q(POOL)),
             *[turn(q(CPU, f"cpu {i}")) for i in range(6)]]
    result, _, _ = asyncio_run(run_v31(steps))
    assert any("never returned" in r for r in rejected(result))
    assert ledger_checks(result)["c1"]["status"] != "done"


def test_fresh_but_irrelevant_evidence_does_not_resolve_a_check():
    seen: dict[str, str] = {}

    def t2(messages, tools):
        seen["pool"] = evidence_of(messages, "db_pool_utilization")["evidence_id"]
        return turn(step(resolved_checks=[res("c1", [seen["pool"]])]))
    steps = [turn(q(POOL), step(hypotheses=[hyp("h1")], planned_checks=[chk("c1", ["cpu"])])), t2,
             *[turn(q(CPU, f"cpu {i}")) for i in range(6)]]
    result, _, _ = asyncio_run(run_v31(steps))
    assert any("measures the check's targets" in r for r in rejected(result))
    assert ledger_checks(result)["c1"]["status"] != "done"


def test_check_relevance_rules():
    ctx = make_ctx(world("pool"))
    from sre_agents.tools.prometheus.explore import QueryMetricsArgs, QueryMetricsTool
    out = asyncio_run(QueryMetricsTool().run(QueryMetricsArgs(promql=POOL, purpose="pool"), ctx))
    ids = out.evidence_ids
    assert check_relevance(ids, {"targets": ["db_pool"]}, ctx.ledger)
    assert check_relevance(ids, {"targets": ["db_pool"], "service": "order-service"}, ctx.ledger)
    assert not check_relevance(ids, {"targets": ["db_pool"], "service": "payment-service"}, ctx.ledger)
    assert not check_relevance(ids, {"targets": ["cpu", "http_client"]}, ctx.ledger)
    assert not check_relevance([], {"targets": ["db_pool"]}, ctx.ledger)


def test_journal_rules_unknown_family_open_cap_statement_and_idempotent_restatement():
    plans = [chk(f"c{i}", ["db_pool"]) for i in range(1, 4)]
    steps = [turn(step(hypotheses=[hyp("h1"), hyp("h2", statement=None)],
                       planned_checks=[chk("c9", ["no_such_family"]), *plans])),
             turn(step(planned_checks=[chk("c1", ["db_pool"]),                     # restating an open check
                                       chk("c4", ["db_pool"])]), q(POOL)),         # a 4th open check

             *[turn(q(CPU, f"cpu {i}")) for i in range(6)]]
    result, _, _ = asyncio_run(run_v31(steps))
    reasons = rejected(result)
    assert any("unknown signal families" in r for r in reasons)
    assert any("a new hypothesis needs a statement" in r for r in reasons)
    assert any("checks already open" in r for r in reasons)                   # max 3 open at once
    checks = ledger_checks(result)
    assert set(checks) == {"c1", "c2", "c3"} and checks["c1"]["planned_at_step"] == 1


def test_a_done_check_needs_evidence_by_schema():
    steps = [turn(step(hypotheses=[hyp("h1")], planned_checks=[chk("c1", ["db_pool"])]), q(POOL)),
             turn(step(resolved_checks=[{"id": "c1", "outcome": "done", "evidence_ids": [], "result": "ok",
                                         "effect": "supports"}])),
             *[turn(q(CPU, f"cpu {i}")) for i in range(6)]]
    result, _, _ = asyncio_run(run_v31(steps))
    assert any(v.rule == "invalid_journal" for v in result.violations)
    assert ledger_checks(result)["c1"]["status"] != "done"


def test_journal_only_turns_are_flagged_from_the_second_one():
    steps = [turn(step(hypotheses=[hyp("h1")])), turn(step(note="again")), turn(step(note="and again")),
             *[turn(q(CPU, f"cpu {i}")) for i in range(6)]]
    result, _, _ = asyncio_run(run_v31(steps))
    assert sum(v.rule == "journal_only_turn" for v in result.violations) == 2
    assert result.journal[-1]["journal_only_turns"] == 3


# --- 3. budget visibility, forced submission ---------------------------------------------------------------------
def test_tool_results_and_state_show_the_token_budget():
    captured: dict[str, Any] = {}

    def t2(messages, tools):
        captured["result"] = next(r for r in results(messages) if "budget_left" in r)
        captured["state"] = messages[-1].content
        return turn(q(CPU))
    steps = [turn(step(hypotheses=[hyp("h1")]), q(POOL), tokens=5000), t2, *[turn(q(CPU, f"c{i}")) for i in range(6)]]
    asyncio_run(run_v31(steps))
    left = captured["result"]["budget_left"]
    assert left["input_tokens_used"] == 5000 and left["input_tokens_before_forced_submit"] == 48_000 - 5000
    assert left["turns_left_estimate"] >= 1
    assert captured["state"].startswith(STATE_HEADER) and "input tokens used" in captured["state"]


def test_an_exhausted_budget_never_turns_a_hypothesis_into_a_verified_cause():
    seen: dict[str, str] = {}

    def t2(messages, tools):            # the budget runs out here: only submit_findings is offered
        assert [t.name for t in tools] == ["submit_findings"]
        seen["pool"] = evidence_of(messages, "db_pool_utilization")["evidence_id"]
        seen["lat"] = evidence_of(messages, "http_latency_p95")["evidence_id"]
        return turn(("submit_findings", report(seen["pool"], seen["lat"])))
    steps = [turn(q(POOL), q(LAT), step(hypotheses=[hyp("h1")], planned_checks=[chk("c1", ["db_pool"])]),
                  tokens=50_000), t2]
    result, _, _ = asyncio_run(run_v31(steps))
    o = result.output
    assert result.status == "completed" and o.verified_root_cause is None and o.rca_status == "probable"
    assert o.confidence == CONFIDENCE_CAP_OPEN_CHECK and o.open_checks == ["c1"]
    assert "budget exhausted" in o.inconclusive_reason
    assert ledger_checks(result)["c1"]["result"].startswith("not executed: budget exhausted")


# --- 4. enforcement (unit) ---------------------------------------------------------------------------------------
def _ledger_with(prom=None):
    ctx = make_ctx(prom or world("pool"))
    from sre_agents.tools.prometheus.explore import QueryMetricsArgs, QueryMetricsTool
    pool = asyncio_run(QueryMetricsTool().run(QueryMetricsArgs(promql=POOL, purpose="pool"), ctx)).evidence_ids[0]
    lat = asyncio_run(QueryMetricsTool().run(QueryMetricsArgs(promql=LAT, purpose="lat"), ctx)).evidence_ids[0]
    return ctx.ledger, pool, lat


def _state(status="done", effect="supports", kind="refute", hstatus="well_supported"):
    return {"hypotheses": {"h1": {"id": "h1", "statement": "pool", "status": hstatus, "evidence_ids": []}},
            "checks": {"c1": {"id": "c1", "hypothesis_ids": ["h1"], "kind": kind, "goal": "pool", "status": status,
                              "effect": effect, "targets": ["db_pool"]}}}


def test_enforcement_keeps_a_legitimately_verified_cause():
    ledger, pool, lat = _ledger_with()
    o = enforce_output(MetricsAnalysisOutputV31.model_validate(report(pool, lat)), _state(), False, ledger)
    assert o.rca_status == "verified" and o.confidence == 0.9 and o.executed_checks == ["c1"]
    assert o.harness_adjustments == []


@pytest.mark.parametrize("state, cap, why", [
    (_state(status="open"), CONFIDENCE_CAP_OPEN_CHECK, "checks are not all done"),
    (_state(status="unresolved"), CONFIDENCE_CAP_OPEN_CHECK, "checks are not all done"),
    (_state(effect="refutes"), CONFIDENCE_CAP_REFUTED, "checks are not all done"),
    (_state(kind="confirm"), None, "no refutation / discrimination check"),
    (_state(hstatus="supported"), None, "well_supported"),
])
def test_enforcement_downgrades_an_unverified_claim(state, cap, why):
    ledger, pool, lat = _ledger_with()
    o = enforce_output(MetricsAnalysisOutputV31.model_validate(report(pool, lat)), state, False, ledger)
    assert o.verified_root_cause is None and o.rca_status != "verified"
    assert any(why in a for a in o.harness_adjustments) and o.inconclusive_reason
    if cap is not None:
        assert o.confidence == cap


def test_enforcement_overwrites_the_check_lists_written_by_the_model():
    ledger, pool, lat = _ledger_with()
    claimed = report(pool, lat, executed_checks=["c1", "c7"], open_checks=[])
    o = enforce_output(MetricsAnalysisOutputV31.model_validate(claimed), _state(status="open"), False, ledger)
    assert o.executed_checks == [] and o.open_checks == ["c1"]
    assert any("replaced by the harness" in a for a in o.harness_adjustments)


def test_a_control_with_normal_variation_is_not_an_incident():
    """'yes' needs a STRONG deviation in a cited series; a flat world only gives normal variation."""
    flat_ledger, pool, lat = _ledger_with(world("cpu"))       # order-service pool and latency stay flat in 'cpu'
    claimed = report(pool, lat, suspected_root_cause=None, verified_root_cause=None, hypotheses=[])
    o = enforce_output(MetricsAnalysisOutputV31.model_validate(claimed), {"hypotheses": {}, "checks": {}}, False,
                       flat_ledger)
    assert o.incident_detected == "uncertain" and o.status == "inconclusive"
    assert any("no cited series shows a strong deviation" in a for a in o.harness_adjustments)
    ledger, pool, lat = _ledger_with(world("pool"))
    kept = enforce_output(MetricsAnalysisOutputV31.model_validate(claimed), {"hypotheses": {}, "checks": {}}, False,
                          ledger)
    assert kept.incident_detected == "yes"


def test_a_doubled_inbound_traffic_is_strong_a_moderate_change_is_not():
    from datetime import UTC, datetime

    from sre_agents.agents.metrics_analysis.v31 import strong_deviation
    from sre_agents.contracts.evidence import Evidence, SeriesSummary

    def ev(change):
        s = SeriesSummary(labels={"service": "order-service"}, points=4, baseline_mean=2.0,
                          incident_mean=2.0 * (1 + change), incident_max=2.0 * (1 + change),
                          incident_min=2.0 * (1 + change), incident_last=2.0 * (1 + change), change_ratio=change)
        return Evidence(evidence_id="ev-00000000aa", tool="get_golden_signals", query_id="golden.request_rate",
                        description="rate", unit="req/s", promql="x", window=W, baseline_window=W.baseline(), step_s=15,
                        executed_at=datetime.now(UTC), status="ok", series=[s]), s
    assert strong_deviation(*ev(2.5)) and strong_deviation(*ev(-0.6))
    assert not strong_deviation(*ev(0.7)) and not strong_deviation(*ev(0.34))


def test_the_validator_catches_a_report_that_bypassed_enforcement():
    ledger, pool, lat = _ledger_with()
    bypass = MetricsAnalysisOutputV31.model_validate(report(pool, lat, executed_checks=["c1"]))
    journal = [{"type": "step"}, {"type": "check_ledger", "checks": [{**_state(status="open")["checks"]["c1"]}],
                                  "hypotheses": [{"id": "h1", "status": "supported"}]}]
    codes = {i.code for i in validate_v31(bypass, ledger, journal).issues if i.severity == "error"}
    assert {"checks_not_from_ledger", "verified_without_checks", "confidence_above_cap"} <= codes


# --- 5. working memory ---------------------------------------------------------------------------------------------
def test_the_working_view_keeps_ids_decisive_rows_errors_rejections_and_state():
    big = {"status": "ok", "tool": "get_golden_signals", "service": "order-service", "evidence": [
        {"evidence_id": "ev-000001", "query": "golden.request_rate", "unit": "req/s", "status": "ok",
         "series": [{"labels": {"service": "order-service"}, "baseline_mean": 1.0, "incident_mean": 1.01,
                     "incident_max": 1.1, "change_ratio": 0.01}]},
        {"evidence_id": "ev-000002", "query": "golden.latency_p95", "unit": "s", "status": "ok",
         "series": [{"labels": {"service": "order-service", "route": f"/r{i}"}, "baseline_mean": 0.1,
                     "incident_mean": 5.0 + i, "incident_max": 6.0 + i, "change_ratio": 49.0 + i} for i in range(5)]},
        {"evidence_id": "ev-000003", "query": "golden.error_ratio", "unit": "ratio", "status": "ok",
         "series": [{"labels": {"service": "order-service", "code": str(c)}, "baseline_mean": 0.0,
                     "incident_mean": 0.5, "incident_max": 0.6, "change_ratio": None} for c in range(4)]}]}
    msgs = [ChatMessage("system", "s"), ChatMessage("user", "u"),
            ChatMessage("assistant", None, (ToolCall("a", "get_golden_signals", '{"service":"order-service"}'),
                                            ToolCall("j", JOURNAL_TOOL, '{"long":"' + "x" * 500 + '"}'),
                                            ToolCall("e", "query_metrics", '{"promql":"bad"}'))),
            ChatMessage("tool", json.dumps(big), tool_call_id="a"),
            ChatMessage("tool", json.dumps({"status": "recorded", "step": 1, "rejected": [{"id": "c1", "reason": "r"}],
                                            "open_checks": ["c2"]}), tool_call_id="j"),
            ChatMessage("tool", json.dumps({"status": "error", "error": "query denied by policy"}), tool_call_id="e"),
            ChatMessage("assistant", None, (ToolCall("b", "get_runtime_signals", "{}"),)),
            ChatMessage("tool", json.dumps({"status": "ok", "evidence": []}), tool_call_id="b")]
    original = [m.content for m in msgs]
    state = {"hypotheses": {"h1": {"id": "h1", "statement": "pool", "status": "refuted", "evidence_ids": ["ev-000003"]}},
             "checks": {"c2": {"id": "c2", "hypothesis_ids": ["h1"], "kind": "refute", "goal": "g", "status": "open",
                               "targets": ["db_pool"], "priority": 1}}}
    view = working_view(msgs, state, JOURNAL_TOOL, {"input_tokens_used": 1, "input_tokens_before_forced_submit": 2,
                                                     "est_tokens_per_turn": 3, "turns_left_estimate": 4})
    assert [m.content for m in msgs] == original                                  # the transcript is untouched
    assert [(m.role, m.tool_call_id) for m in view[:-1]] == [(m.role, m.tool_call_id) for m in msgs]  # pairing
    digest = json.loads(view[3].content)
    sent = json.dumps(digest)
    assert all(i in sent for i in ("ev-000001", "ev-000002", "ev-000003"))         # every id survives
    rows = {e["evidence_id"]: e["rows"] for e in digest["evidence"]}
    assert len(rows["ev-000002"]) == 2 and len(rows["ev-000003"]) == 4            # decisive evidence: all rows
    assert rows["ev-000002"][0][1:] == [0.1, 5.0, 6.0, 49.0]                       # exact statistics
    assert json.loads(view[4].content)["rejected"] == [{"id": "c1", "reason": "r"}]  # rejections kept
    assert json.loads(view[5].content)["error"] == "query denied by policy"         # errors verbatim
    assert view[2].tool_calls[1].arguments == '{"recorded":"see STATE"}'
    assert view[-2] is msgs[-1]                                                     # latest turn verbatim
    st = view[-1].content
    assert st.startswith(STATE_HEADER) and "- h1 [refuted]" in st and "- c2 OPEN" in st and "4 exploration" in st
    assert len(json.dumps([m.content for m in view])) < len(json.dumps(original)) + len(st)


# --- 6. repair instead of redo --------------------------------------------------------------------------------------
def _graph_steps(second_submit_ids):
    """Investigate once; submit with a mistyped evidence id; on repair, resubmit with ``second_submit_ids``."""
    seen: dict[str, str] = {}

    def t2(messages, tools):
        seen["pool"] = evidence_of(messages, "db_pool_utilization")["evidence_id"]
        seen["lat"] = evidence_of(messages, "http_latency_p95")["evidence_id"]
        bad = report(seen["pool"], "ev-9999999999", verified_root_cause=None, inconclusive_reason="c1 open")
        return turn(step(hypotheses=[hyp("h1", "supported", None, (seen["pool"],))],
                         resolved_checks=[res("c1", [seen["pool"]])], decision="conclude"),
                    ("submit_findings", bad))

    def repair(messages, tools):
        assert "do NOT redo the investigation" in json.dumps([m.content for m in messages])
        pool, lat = second_submit_ids(seen)
        return turn(("submit_findings", report(pool, lat, verified_root_cause=None, inconclusive_reason="h1 not "
                                                                                                    "well_supported")))
    first = turn(q(POOL), q(LAT), step(hypotheses=[hyp("h1")],
                                       planned_checks=[chk("c1", ["db_pool"], kind="refute")]))
    return [first, t2, repair]


def test_a_rejected_report_is_repaired_with_its_evidence_not_redone():
    llm = ScriptedLLM(_graph_steps(lambda s: (s["pool"], s["lat"])))
    ctx = make_ctx(world("pool"))
    agent = MetricsAnalysisAgent(AgentRuntime(llm, build_registry()), BUDGET, profile="v3.1")
    state = asyncio_run(run_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), W))
    runs = state["agent_runs"]
    assert len(runs) == 2 and runs[1].stop_reason.endswith("(repair 1)")
    assert runs[1].usage.tool_calls == 0 and len(llm.calls) == 3                   # nothing was queried again
    assert state["validation"].verdict != "invalid", state["validation"].issues
    assert ledger_checks(runs[1])["c1"]["status"] == "done"                        # finished checks are kept
    assert len(runs[1].transcript) > len(runs[0].transcript)                       # same conversation, continued
    assert set(runs[0].evidence_ids) <= set(runs[1].evidence_ids)


def test_a_repair_never_makes_invalid_evidence_acceptable():
    llm = ScriptedLLM(_graph_steps(lambda s: (s["pool"], "ev-9999999999")))
    ctx = make_ctx(world("pool"))
    agent = MetricsAnalysisAgent(AgentRuntime(llm, build_registry()), BUDGET, profile="v3.1")
    state = asyncio_run(run_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), W))
    assert state["validation"].verdict == "invalid" and state["outcome"] == "unvalidated"
    assert any(i.code == "unknown_evidence" for i in state["validation"].issues)


# --- 7. regression: Experiment 1 journal rejections, v3 reproducibility ------------------------------------------
def test_exp1_replay_reproduces_v3_and_v31_accepts_the_same_turn_plans():
    runs = json.loads(FIXTURE.read_text())["runs"]
    assert len(runs) == 18
    tot = {m: {} for m in ("v3", "v31")}
    done = {"v3": 0, "v31": 0}
    for r in runs:
        for m, counts in tot.items():
            o = replay_journal(r["turns"], m)
            for k, v in o["rejections"].items():
                counts[k] = counts.get(k, 0) + v
            done[m] += o["checks"].get("done", 0)
    # v3 rules on the recorded actions give exactly what Experiment 1 recorded
    assert tot["v3"] == {"evidence_not_after_plan": 34, "no_open_check": 13, "unknown_evidence": 1}
    assert done["v3"] == 22
    # v3.1: a plan recorded with its own turn's queries is satisfied by them; what remains is real retro-fitting
    assert tot["v31"].get("evidence_not_after_plan", 0) <= 4 and done["v31"] >= 45
    assert tot["v31"].get("no_open_check") == 13 and tot["v31"].get("unknown_evidence") == 1   # unchanged rules


def test_v3_keeps_its_recorded_behaviour():
    """Experiment 1 must stay reproducible: v3 still anchors a plan where its step is processed."""
    spec = build_spec(Budget(), "v3")
    assert (spec.journal_mode, spec.context_policy, spec.output_enforcer, spec.compact_schemas) == (
        "v3", "full", None, False)
    one = [[{"id": "a", "name": "query_metrics", "evidence_ids": ["ev-1"]},
            {"id": "j", "name": JOURNAL_TOOL, "evidence_ids": [], "arguments": json.dumps(
                {"hypotheses": [{"id": "h1", "statement": "pool saturated", "status": "open"}],
                 "planned_checks": [{"id": "c1", "hypothesis_ids": ["h1"], "kind": "refute", "goal": "pool utilisation"}],
                 "resolved_checks": [], "next_action": "look", "decision": "continue", "rationale": "see results"})}],
           [{"id": "k", "name": JOURNAL_TOOL, "evidence_ids": [], "arguments": json.dumps(
               {"hypotheses": [], "planned_checks": [], "next_action": "look", "decision": "continue",
                "rationale": "see results", "resolved_checks": [{"id": "c1", "outcome": "done", "evidence_ids": ["ev-1"],
                                                       "result": "seen", "effect": "supports"}]})}]]
    assert replay_journal(one, "v3")["rejections"] == {"evidence_not_after_plan": 1}
    assert replay_journal(one, "v31")["rejections"] == {}


def test_experiment_manifests_keep_their_approval_hashes():
    from sre_campaign.plan import load_manifest
    root = Path(__file__).resolve().parents[2] / "campaign"
    eq = load_manifest(root / "experiments" / "manifest.dynamic-equal-budget-2026-12.json")
    assert eq.metrics_dynamic_profile == "v3"
    assert eq.sha256() in ("9ac5590d21a72eb75a8de2a48e254ed2ca7d44cd6caab82bfa7ff20fbbf784fd",   # as built
                           "f2165a6fff007fec2ebc5e11e280451f9255d8a633f92a18af3bbb7b3d904343")   # as approved / run
    assert load_manifest(root / "manifest.dynamic-compare-2026-12.json").sha256() == \
        "373d1d164fc6dd9371629e374f6595870b33707aa3d399a22ba0077bc5abb234"
    v31 = eq.model_copy(update={"metrics_dynamic_profile": "v3.1"})
    assert v31.sha256() != eq.sha256()                                              # a v3.1 run needs a new approval


def test_v31_controls_are_scored_on_the_detection_axis_only():
    from sre_campaign.scoring import score_metrics
    for detected, outcome in (("no", "TN"), ("yes", "FP"), ("uncertain", "INCONCLUSIVE")):
        f = report("ev-aaaaaa", "ev-bbbbbb", verified_root_cause=None, inconclusive_reason="x")
        if detected == "no":
            f.update(suspected_root_cause=None, hypotheses=[], incident_detected="no")
        f["incident_detected"] = detected
        findings = MetricsAnalysisOutputV31.model_validate(f).model_dump(mode="json")
        s = score_metrics({"findings": findings, "status": "completed"}, True, None)
        assert s["outcome"] == outcome and s["v31"]["incident_detected"] == detected


def asyncio_run(coro):
    import asyncio
    return asyncio.run(coro)


# --- 8. DET-2 is applied by the harness after the agent, and re-checked by the validator ------------------------
def test_det2_runs_after_the_agent_and_the_agent_cannot_pre_fill_it():
    seen: dict[str, str] = {}

    def t2(messages, tools):
        seen["pool"] = evidence_of(messages, "db_pool_utilization")["evidence_id"]
        seen["lat"] = evidence_of(messages, "http_latency_p95")["evidence_id"]
        r = report(seen["pool"], seen["lat"], verified_root_cause=None, inconclusive_reason="c1 open",
                   detection_level="none", detection_basis=["the model says so"])
        return turn(("submit_findings", r))
    steps = [turn(q(POOL), q(LAT), step(hypotheses=[hyp("h1")], planned_checks=[chk("c1", ["db_pool"])]),
                  tokens=50_000), t2]
    result, _, _ = asyncio_run(run_v31(steps))
    o = result.output
    # this fake Prometheus cannot answer the SLO expressions (it raises on a query without a service label): DET-2
    # must then decide NOTHING - level "unknown", the summary rule stands - and never keep the model's own value
    assert o.detection_level == "unknown" and o.detection_basis[0].startswith("DET-2 unavailable")
    assert any("DET-2 unavailable" in a for a in o.harness_adjustments)
    assert "the model says so" not in o.detection_basis
    assert any("harness-only fields" in a for a in o.harness_adjustments)


def test_the_validator_rejects_yes_when_det2_found_no_slo_condition():
    ledger, pool, lat = _ledger_with()
    o = MetricsAnalysisOutputV31.model_validate(report(pool, lat, verified_root_cause=None,
                                                       inconclusive_reason="x", detection_level="spike",
                                                       detection_basis=["DET-2 level spike"]))
    codes = {i.code for i in validate_v31(o, ledger, [{"type": "step"}, {"type": "check_ledger", "checks": []}]).issues}
    assert "detection_not_harness_confirmed" in codes
