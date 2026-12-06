"""Metrics v3.2 hardening (pilot v3.1 r2 post-mortem, 2026-12-05): identical calls, recoverable query refusals,
structured submission errors, partial journal steps, repairs that do not re-enforce commitments, and the harness's
INCONCLUSIVE fallback report.  Every v3.2 option is off for v3.1 (its behaviour is re-asserted here).

The scripted "model" is a reactive policy: these tests prove what the HARNESS does, not what a model would do.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx
import pytest
import structlog

from sre_agents.agents.metrics_analysis import MetricsAnalysisAgent
from sre_agents.agents.metrics_analysis.agent import PROFILES, MetricsAgentInput, build_spec
from sre_agents.agents.metrics_analysis.det2 import Det2Result
from sre_agents.agents.metrics_analysis.prompts import LIMITS_V32, SYSTEM_PROMPT_V31, SYSTEM_PROMPT_V32
from sre_agents.agents.metrics_analysis.v32 import (
    FALLBACK_MARK,
    allowed_by_family,
    build_fallback,
    denial_help,
    fallback_eligible,
)
from sre_agents.contracts.agent import AgentResult, Budget, Violation
from sre_agents.contracts.common import utcnow
from sre_agents.contracts.findings import Observation
from sre_agents.contracts.incident import IncidentInput
from sre_agents.contracts.investigation_v31 import PlannedCheckV31
from sre_agents.llm.base import LLMError
from sre_agents.llm.scripted import ScriptedLLM
from sre_agents.runtime.runtime import AgentRuntime, describe_validation_errors, salvage_step
from sre_agents.tools.prometheus.guard import RECOVERABLE_DENIALS, QueryDenied, check_ast, check_dynamic_text
from sre_agents.tools.prometheus.tools import build_registry
from sre_agents.workflow.graph import run_investigation
from sre_agents.workflow.validation_v31 import validate_v31
from tests.fakes import FakePrometheus, make_ctx
from tests.unit.test_dynamic_agents import W, world
from tests.unit.test_metrics_v31 import (
    BUDGET,
    LAT,
    POOL,
    asyncio_run,
    chk,
    evidence_of,
    hyp,
    ledger_checks,
    q,
    report,
    res,
    results,
    step,
    turn,
)

GS = ("get_golden_signals", {"service": "order-service"})


@pytest.fixture(autouse=True)
def _quiet():
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    yield
    structlog.reset_defaults()


async def run_profile(steps, profile: str, budget: Budget = BUDGET, prom=None):
    ctx = make_ctx(prom or world("pool"))
    agent = MetricsAnalysisAgent(AgentRuntime(ScriptedLLM(steps), build_registry()), budget, profile=profile)
    result = await agent.investigate(MetricsAgentInput(incident=IncidentInput(title="investigate"), window=W), ctx)
    return result, ctx, agent


def rules(result: AgentResult) -> list[str]:
    return [v.rule for v in result.violations]


def submit_minimal(messages, tools):
    return turn(step(decision="conclude"), ("submit_findings", {"incident_detected": "uncertain", "anomaly_observed": False,
                                     "summary": "nothing conclusive", "observations": [], "hypotheses": [],
                                     "inconclusive_reason": "not enough evidence"}))


# --- 1. profiles: v3.1 unchanged, v3.2 opts in ---------------------------------------------------------------------
def test_v31_spec_keeps_every_v31_behaviour_and_v32_opts_in():
    s31, s32 = build_spec(BUDGET, "v3.1"), build_spec(BUDGET, "v3.2")
    assert (s31.repeat_policy, s31.recoverable_denials, s31.structured_output_errors, s31.max_format_repairs,
            s31.partial_journal, s31.repair_enforces_commitments, s31.journal_description_extra) == (
        "violation", False, False, 0, False, True, "")
    assert (s32.repeat_policy, s32.recoverable_denials, s32.structured_output_errors, s32.partial_journal,
            s32.repair_enforces_commitments) == ("reuse", True, True, True, False)
    assert s32.budget == s31.budget
    assert s32.budget.max_policy_violations == s31.budget.max_policy_violations      # no limit relaxed
    assert PROFILES["v3.1"].fallback is False and PROFILES["v3.2"].fallback is True
    assert s32.prompt_version != s31.prompt_version and SYSTEM_PROMPT_V32.startswith(SYSTEM_PROMPT_V31)


def test_v32_prompt_states_the_contract_limits_exactly():
    assert Observation.model_fields["evidence_ids"].metadata[-1].max_length == 5 and "evidence_ids 1..5" in LIMITS_V32
    assert Observation.model_fields["unit"].metadata[-1].max_length == 20 and "unit <= 20 characters" in LIMITS_V32
    assert PlannedCheckV31.model_fields["targets"].metadata[-1].max_length == 4 and "1..4 targets" in LIMITS_V32
    # the example objects in the prompt are themselves valid
    obs = json.loads(LIMITS_V32.split("observation: ", 2)[2].split("\n  planned check")[0].replace("\n   ", ""))
    Observation.model_validate(obs)
    PlannedCheckV31.model_validate(json.loads(LIMITS_V32.split("planned check: ")[1].split("\nPromQL")[0]
                                              .replace("\n   ", "")))


# --- 2. identical calls ----------------------------------------------------------------------------------------------
def test_v31_still_refuses_and_counts_an_identical_call():
    result, _, _ = asyncio_run(run_profile([turn(GS), turn(GS), submit_minimal], "v3.1"))
    assert rules(result).count("repeated_call") == 1


def test_v32_answers_an_identical_call_from_its_result_without_a_violation_or_a_query():
    seen = {}

    def second(messages, tools):
        seen["first"] = results(messages)[0]
        return turn(GS)

    def check(messages, tools):
        seen["second"] = results(messages)[0]
        return submit_minimal(messages, tools)
    prom = world("pool")
    result, ctx, _ = asyncio_run(run_profile([turn(GS), second, check], "v3.2", prom=prom))
    first, again = seen["first"], seen["second"]
    assert again["status"] == "ok" and again["reused"] is True and "nothing was queried again" in again["note"]
    assert again["evidence_ids"] == [e["evidence_id"] for e in first["evidence"]]
    assert "cannot resolve as done a check planned after that call" in again["note"]
    for e in again["evidence"]:                                             # exact statistics, from the ledger
        ev = ctx.ledger.get(e["evidence_id"])
        assert e["series"][0]["incident_mean"] == ev.series[0].incident_mean
    assert result.usage.tool_calls == 1                                     # no tool call spent on the repeat
    assert "repeated_call" not in rules(result) and rules(result).count("reused_call") == 1
    assert result.status == "completed" and result.journal[-1]["reused_calls"] == 1


def test_v32_reuse_is_bounded_then_a_violation_and_a_forced_submission():
    budget = BUDGET.model_copy(update={"max_llm_calls": 12})
    steps = [turn(GS)] + [turn(GS)] * 7 + [submit_minimal, submit_minimal]
    result, _, agent = asyncio_run(run_profile(steps, "v3.2", budget))
    assert agent.spec.max_reused_calls == 6
    assert rules(result).count("reused_call") == 6 and rules(result).count("repeated_call") >= 1
    assert result.status == "completed"                                       # forced submission, not a loop


def test_v32_never_reuses_a_result_whose_window_is_not_settled(monkeypatch):
    import sre_agents.runtime.runtime as rt
    monkeypatch.setattr(rt.time, "time", lambda: W.end.timestamp() + 60)     # the window ended a minute ago
    result, _, _ = asyncio_run(run_profile([turn(GS), turn(GS), submit_minimal], "v3.2"))
    assert result.usage.tool_calls == 2 and "reused_call" not in rules(result)   # executed again
    assert "repeated_call" not in rules(result)


def test_reused_evidence_never_resolves_a_check_planned_after_it():
    def plan_then_reuse(messages, tools):
        return turn(step(hypotheses=[hyp("h1")], planned_checks=[chk("c1", ["db_pool"])]), q(POOL))

    def resolve(messages, tools):
        eid = results(messages)[1]["evidence_ids"][0]
        return turn(step(resolved_checks=[res("c1", [eid])]))
    result, _, _ = asyncio_run(run_profile([turn(q(POOL)), plan_then_reuse, resolve, submit_minimal,
                                            submit_minimal], "v3.2"))
    c1 = ledger_checks(result)["c1"]
    assert c1["status"] != "done"                                            # the freshness rule is unchanged


# --- 3. refused queries ----------------------------------------------------------------------------------------------
def test_denial_kinds():
    with pytest.raises(QueryDenied) as e:
        check_ast({"type": "vectorSelector", "name": "nope_total", "matchers": []}, frozenset({"up"}))
    assert e.value.kind == "unknown_metric"
    for bad in ({"type": "vectorSelector", "name": "fault_injection_active", "matchers": []},
                {"type": "vectorSelector", "name": "up",
                 "matchers": [{"name": "job", "type": "=", "value": "incident-simulator"}]},
                {"type": "call", "func": {"name": "label_replace"}, "args": []}):
        with pytest.raises(QueryDenied) as e:
            check_ast(bad, frozenset({"up", "fault_injection_active"}))
        assert e.value.kind == "security"
    with pytest.raises(QueryDenied) as e:
        check_dynamic_text("rate(up[1m] offset 5m)")
    assert e.value.kind == "limit"
    assert "security" not in RECOVERABLE_DENIALS and QueryDenied("x").kind == "security"


def test_v31_still_counts_an_unknown_metric_as_a_policy_violation():
    result, _, _ = asyncio_run(run_profile([turn(q("rate(container_cpu_usage_seconds_total[1m])")), submit_minimal],
                                           "v3.1"))
    assert rules(result).count("denied_query") == 1


def test_v32_unknown_metric_is_recoverable_with_the_allowed_metrics_and_bounded():
    seen = {}

    def look(messages, tools):
        seen["r"] = results(messages)[0]
        return submit_minimal(messages, tools)
    result, _, _ = asyncio_run(run_profile([turn(q("rate(container_cpu_usage_seconds_total[1m])")), look],
                                           "v3.2"))
    r = seen["r"]
    assert r["status"] == "error" and r["kind"] == "unknown_metric" and r["recoverable"] is True
    assert "container_cpu_utilization_ratio" in [m["name"] for m in r["closest_allowed_metrics"]]
    assert r["allowed_metrics_by_family"]["cpu"] and "reformulate" in r["action"]
    assert rules(result) == ["rejected_query"] and result.status == "completed"


def test_v32_never_relaxes_a_security_refusal():
    steps = [turn(q("fault_injection_active")), turn(q('up{job="incident-simulator"}')),
             turn(q("label_replace(up, \"a\", \"b\", \"c\", \"d\")")), submit_minimal]
    result, _, _ = asyncio_run(run_profile(steps, "v3.2"))
    assert rules(result).count("denied_query") == 3 and result.status == "aborted_policy"
    assert result.output is None


def test_v32_rejected_queries_have_a_strict_limit_then_force_the_submission():
    budget = BUDGET.model_copy(update={"max_llm_calls": 12, "max_consecutive_tool_errors": 10})
    steps = [turn(q(f"rate(no_such_metric_{i}_total[1m])")) for i in range(5)] + [submit_minimal]
    result, _, agent = asyncio_run(run_profile(steps, "v3.2", budget))
    assert rules(result).count("rejected_query") == agent.spec.max_rejected_queries == 4
    assert result.status == "completed" and len(result.transcript) < 20


def test_v32_an_identical_refused_query_is_not_sent_again():
    bad = q("rate(no_such_metric_total[1m])")
    result, _, _ = asyncio_run(run_profile([turn(bad), turn(bad), submit_minimal], "v3.2"))
    assert rules(result) == ["rejected_query", "reused_call"] and result.usage.tool_calls == 1


class ParseFailingPrometheus(FakePrometheus):
    """Prometheus rejecting any text that is not PromQL (a catalogue query id written as a query)."""

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/parse_query" and "." in request.url.params.get("query", "").split("{")[0]:
            self.requests.append(request)
            return httpx.Response(400, json={"status": "error", "errorType": "bad_data",
                                             "error": "1:7: parse error: unexpected character: '.'"})
        return super().handler(request)


def test_v32_a_query_id_written_as_promql_gets_a_syntax_error_with_the_query_promql():
    seen = {}

    def look(messages, tools):
        seen["r"] = results(messages)[0]
        return submit_minimal(messages, tools)
    prom = ParseFailingPrometheus(series_fn=world("pool").series_fn)
    result, _, _ = asyncio_run(run_profile([turn(q("triage.error_ratio")), look], "v3.2", prom=prom))
    r = seen["r"]
    assert r["kind"] == "syntax" and "not PromQL" in r["hint"] and "triage.error_ratio" in r["query_ids"]
    assert r["query_ids"]["triage.error_ratio"]["metrics"]
    assert rules(result) == ["rejected_query"]


def test_denial_help_never_lists_a_denied_metric():
    names = [n for fam in allowed_by_family().values() for n in fam]
    assert names and not any(n.startswith(("fault_injection", "incident_", "traffic_", "sre_")) for n in names)
    h = denial_help("query_metrics", json.dumps({"promql": "fault_injection_active"}),
                    QueryDenied("metric 'fault_injection_active' is not in the catalogue allowlist",
                                kind="unknown_metric"), True)
    assert all(not m["name"].startswith("fault_") for m in h["closest_allowed_metrics"])


# --- 4. structured submission errors ---------------------------------------------------------------------------------
def _too_many_ids(ev: str) -> dict[str, Any]:
    r = report(ev, ev, verified_root_cause=None, inconclusive_reason="checks open")
    r["observations"][0]["evidence_ids"] = [ev] * 8
    r["observations"][1]["unit"] = "requests per second per service"
    return r


def test_v32_a_formal_rejection_is_structured_and_nothing_is_truncated():
    seen = {}

    def bad(messages, tools):
        seen["pool"] = evidence_of(messages, "db_pool_utilization")["evidence_id"]
        return turn(("submit_findings", _too_many_ids(seen["pool"])))

    def look(messages, tools):
        seen["r"] = results(messages)[0]
        return submit_minimal(messages, tools)
    result, _, _ = asyncio_run(run_profile([turn(q(POOL)), bad, look], "v3.2"))
    r = seen["r"]
    assert r["status"] == "rejected" and "nothing was changed or truncated" in r["kept"]
    by_field = {e["field"]: e for e in r["errors"]}
    ev = by_field["observations.0.evidence_ids"]
    assert (ev["kind"], ev["limit"], ev["got"]) == ("formal", 5, 8) and "split" in ev["fix"]
    unit = by_field["observations.1.unit"]
    assert (unit["kind"], unit["limit"], unit["got"]) == ("formal", 20, 31)
    assert result.journal[-1]["format_repairs"] == 1
    assert result.journal[-1]["rejected_items"][0]["formal_only"] is True


def test_semantic_errors_are_classified_semantic_and_never_auto_fixed():
    from pydantic import ValidationError

    from sre_agents.contracts.findings_v31 import MetricsAnalysisOutputV31
    with pytest.raises(ValidationError) as e:
        MetricsAnalysisOutputV31.model_validate({**report("ev-0000000001", "ev-0000000002"), "incident_detected": "no",
                                                 "verified_root_cause": None, "inconclusive_reason": "x"})
    d = describe_validation_errors(e.value)
    assert d[0]["kind"] == "semantic" and "do not invent values" in d[0]["fix"]


def test_v32_formal_repairs_have_their_own_bound_then_the_run_stops_invalid():
    def bad(messages, tools):
        return turn(("submit_findings", _too_many_ids(evidence_of(messages, "db_pool_utilization")["evidence_id"])
                     if any(m.role == "tool" and "db_pool" in (m.content or "") for m in messages) else {}))
    budget = BUDGET.model_copy(update={"max_llm_calls": 12})
    pool = turn(q(POOL))
    keep = {}

    def first_bad(messages, tools):
        keep["ev"] = evidence_of(messages, "db_pool_utilization")["evidence_id"]
        return turn(("submit_findings", _too_many_ids(keep["ev"])))

    def again(messages, tools):
        return turn(("submit_findings", _too_many_ids(keep["ev"])))
    result, _, _ = asyncio_run(run_profile([pool, first_bad, again, again, again, again], "v3.2", budget))
    # 2 formal repairs (own bound) + max_output_repairs (1) more, then invalid_output: bounded
    assert result.status == "invalid_output" and rules(result).count("invalid_output") == 4


# --- 5. partial journal steps ----------------------------------------------------------------------------------------
def test_v32_an_invalid_journal_item_is_rejected_alone_and_recorded():
    bad = chk("c2", ["db_pool", "db_query", "postgres", "cpu", "http_client"])
    seen = {}

    def look(messages, tools):
        seen["r"] = results(messages)[0]
        return submit_minimal(messages, tools)
    steps = [turn(step(hypotheses=[hyp("h1")], planned_checks=[chk("c1", ["db_pool"]), bad]), q(POOL)), look,
             submit_minimal]
    result, _, _ = asyncio_run(run_profile(steps, "v3.2"))
    r = seen["r"]
    assert r["status"] == "recorded" and r["open_checks"] == ["c1"]
    item = next(x for x in r["rejected"] if x.get("id") == "c2")
    assert item["errors"][0]["field"] == "targets" and item["errors"][0]["limit"] == 4
    assert result.journal[-1]["rejected_items"][0]["type"] == "journal_items"
    assert "c1" in ledger_checks(result) and "c2" not in ledger_checks(result)


def test_v31_still_refuses_the_whole_invalid_step():
    bad = chk("c2", ["db_pool", "db_query", "postgres", "cpu", "http_client"])
    result, _, _ = asyncio_run(run_profile([turn(step(hypotheses=[hyp("h1")], planned_checks=[chk("c1", ["db_pool"]),
                                                                                              bad]), q(POOL)),
                                            submit_minimal, submit_minimal], "v3.1"))
    assert ledger_checks(result) == {} and "invalid_journal" in rules(result)


def test_salvage_refuses_a_step_whose_valid_part_is_invalid():
    assert salvage_step("not json") is None
    assert salvage_step(json.dumps({"decision": "maybe", "note": "x", "planned_checks": [{"id": "bad"}]})) is None
    assert salvage_step(json.dumps({"decision": "continue", "note": "fine"})) is None   # nothing to salvage


# --- 6. repair without re-enforced commitments ----------------------------------------------------------------------
def test_v32_repair_does_not_reopen_the_investigation_and_keeps_the_caps():
    seen: dict[str, str] = {}

    def t2(messages, tools):
        if "pool" not in seen:
            seen["pool"] = evidence_of(messages, "db_pool_utilization")["evidence_id"]
            seen["lat"] = evidence_of(messages, "http_latency_p95")["evidence_id"]
        bad = report(seen["pool"], "ev-9999999999", verified_root_cause=None, inconclusive_reason="c2 open")
        return turn(("submit_findings", bad))

    def repair(messages, tools):
        return turn(("submit_findings", report(seen["pool"], seen["lat"], verified_root_cause=None,
                                               inconclusive_reason="c2 not run")))
    first = turn(q(POOL), q(LAT), step(hypotheses=[hyp("h1")],
                                       planned_checks=[chk("c2", ["postgres"], kind="refute")]))
    # first run: both profiles enforce the commitment (2 refusals, then c2 is closed as not executed)
    for profile in ("v3.2", "v3.1"):
        llm = ScriptedLLM([first, t2, t2, t2, repair] if profile == "v3.2" else [first, t2, t2, t2, repair, repair,
                                                                                  repair])
        ctx = make_ctx(world("pool"))
        agent = MetricsAnalysisAgent(AgentRuntime(llm, build_registry()), BUDGET, profile=profile)
        state = asyncio_run(run_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), W))
        last = state["agent_runs"][-1]
        if profile == "v3.2":
            assert last.stop_reason.endswith("(repair 1)") and last.usage.tool_calls == 0
            f = state["findings"]
            assert f.verified_root_cause is None and f.hypotheses[0].confidence <= 0.7     # capped: c2 not run
            assert "c2" in f.open_checks
            assert ledger_checks(last)["c2"]["result"].startswith("not executed: validator repair")
        else:
            assert any(v.rule == "open_commitments" for v in last.violations)            # v3.1 re-enforces


# --- 7. fallback report ----------------------------------------------------------------------------------------------
def _failed_run(status="aborted_policy", rules_=("repeated_call",) * 3, journal=None) -> AgentResult:
    from sre_agents.contracts.agent import Usage
    return AgentResult(agent="metrics_analysis", agent_version="0.3.2", prompt_version="p", status=status,
                       stop_reason="3 policy violations", output=None, usage=Usage(), provider="x", model="y",
                       violations=[Violation(rule=r, detail="d", at=utcnow()) for r in rules_],
                       journal=journal or [{"type": "check_ledger", "checks": [], "commitment_rejections": 0}])


def test_fallback_eligibility_excludes_security_stops_and_failures():
    assert fallback_eligible(_failed_run())
    assert fallback_eligible(_failed_run("budget_exhausted", ()))
    assert fallback_eligible(_failed_run("invalid_output", ("invalid_output",)))
    assert not fallback_eligible(_failed_run(rules_=("denied_query", "repeated_call", "repeated_call")))
    assert not fallback_eligible(_failed_run(rules_=("tool_not_allowed",) * 3))
    assert not fallback_eligible(_failed_run("failed", ()))            # e.g. an uncertain billing status
    assert not fallback_eligible(_failed_run("completed", ()))


def _evidence_run(profile: str):
    """Plan, query, then repeat the same call until the policy stops the run (v3.1) or the script ends (v3.2)."""
    first = turn(q(POOL), q(LAT), GS, step(hypotheses=[hyp("h1", statement="order-service pool saturated")],
                                           planned_checks=[chk("c1", ["postgres"], kind="refute")]))
    if profile == "v3.1":
        return [first, turn(GS, GS, GS)]
    return [first, turn(GS, GS, GS), LLMError("spending guard: budget exhausted", code="budget_exhausted", retryable=False)]


@pytest.mark.parametrize("profile", ["v3.1", "v3.2"])
def test_a_run_without_report_but_with_evidence(profile):
    ctx = make_ctx(world("pool"))
    agent = MetricsAnalysisAgent(AgentRuntime(ScriptedLLM(_evidence_run(profile)), build_registry()), BUDGET,
                                 profile=profile)
    agent._det2 = Det2Result(level="confirmed", confirmed=[{"alert": "DbPoolSaturated", "subject": "order-service",
                                                            "held_s": 240, "for_s": 120}])
    state = asyncio_run(run_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), W))
    if profile == "v3.1":
        assert state["outcome"] == "agent_failed" and state["findings"] is None
        return
    assert state["agent_runs"][-1].status == "budget_exhausted"            # the run itself stays what it was
    assert state["outcome"] == "inconclusive_fallback" and state["validation"].verdict != "invalid"
    f = state["findings"]
    assert f.incident_detected == "uncertain" and f.status == "inconclusive" and f.rca_status == "none"
    assert f.hypotheses == [] and f.suspected_root_cause is None and f.verified_root_cause is None
    assert f.detection_level == "confirmed" and FALLBACK_MARK in f.summary and FALLBACK_MARK in f.inconclusive_reason
    assert f.open_checks == ["c1"] and any("NOT a conclusion" in u and "h1" in u for u in f.uncertainties)
    ids = ctx.ledger.ids_for("metrics_analysis", 1)
    for o in f.observations:                                                 # every figure copied from its record
        assert o.evidence_ids[0] in ids
        ev = ctx.ledger.get(o.evidence_ids[0])
        assert any(s.incident_mean == o.incident_value and s.baseline_mean == o.baseline_value for s in ev.series)
    assert any(o.direction == "increase" and o.service == "order-service" for o in f.observations)
    facts = [(o.service, o.incident_value, o.baseline_value) for o in f.observations]
    assert len(facts) == len(set(facts))                                     # one fact per series value


def test_fallback_is_none_without_usable_evidence_and_never_cites_unknown_evidence():
    ctx = make_ctx(world("pool"))
    assert build_fallback([], ctx.ledger, [], None, status="aborted_policy", reason="r") is None
    assert build_fallback(["ev-0000000001"], ctx.ledger, [], None, status="aborted_policy", reason="r") is None


def test_a_fallback_report_is_never_scored_correct():
    from sre_campaign.scoring import score_metrics
    from sre_eval.ground_truth import Expectation
    ctx = make_ctx(world("pool"))
    agent = MetricsAnalysisAgent(AgentRuntime(ScriptedLLM(_evidence_run("v3.2")), build_registry()), BUDGET,
                                 profile="v3.2")
    agent._det2 = Det2Result(level="confirmed")
    state = asyncio_run(run_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), W))
    f = state["findings"].model_dump(mode="json")
    rec = {"findings": f, "status": "budget_exhausted", "error": None, "outcome": "inconclusive_fallback"}
    assert score_metrics(rec, True, None)["outcome"] == "INCONCLUSIVE"
    from sre_eval.ground_truth import Pattern
    exp = Expectation(root_cause="x", category="database", correct=(Pattern("service", "order-service", "db_pool"),),
                      partial=(), discriminators=frozenset())
    assert score_metrics(rec, False, exp)["outcome"] == "NO_HYPOTHESIS"


def test_a_fallback_contains_no_ground_truth_vocabulary():
    from tests.unit.test_dynamic_agents import ROOT_CAUSES, SCENARIO_IDS
    ctx = make_ctx(world("pool"))
    agent = MetricsAnalysisAgent(AgentRuntime(ScriptedLLM(_evidence_run("v3.2")), build_registry()), BUDGET,
                                 profile="v3.2")
    agent._det2 = Det2Result(level="none")
    state = asyncio_run(run_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), W))
    text = json.dumps(state["findings"].model_dump(mode="json")) + SYSTEM_PROMPT_V32 + json.dumps(allowed_by_family())
    assert not any(s in text for s in (*SCENARIO_IDS, *ROOT_CAUSES, "ground_truth", "fault_injection"))


# --- 8. planner ------------------------------------------------------------------------------------------------------
def test_v32_is_priced_like_v31_first_run_plus_a_repair():
    from sre_campaign.plan import agent_worst_case
    from tests.unit.test_pilot_budget_cap import pilot
    m, _ = pilot()
    w31 = agent_worst_case("metrics_dynamic", m)
    w32 = agent_worst_case("metrics_dynamic", m.model_copy(update={"metrics_dynamic_profile": "v3.2"}))
    assert w31 == w32


# --- 9. independent validation (2026-12-05): classification, halts, strict stop, limits ------------------------------
def _sel(name, **matchers):
    return {"type": "vectorSelector", "name": name,
            "matchers": [{"name": k, "type": "=", "value": v} for k, v in matchers.items()]}


def test_a_query_mixing_an_unknown_metric_and_a_denied_selector_is_a_security_refusal():
    ast = {"type": "binaryExpr", "args": [_sel("nope_total"), _sel("up", job="incident-simulator")]}
    with pytest.raises(QueryDenied) as e:
        check_ast(ast, frozenset({"up"}))
    assert e.value.kind == "security" and "incident-simulator" in str(e.value)
    ast = {"type": "binaryExpr", "args": [_sel("nope_total"), _sel("fault_injection_active")]}
    with pytest.raises(QueryDenied) as e:
        check_ast(ast, frozenset({"up"}))
    assert e.value.kind == "security"
    with pytest.raises(QueryDenied) as e:                          # single-rule messages are unchanged
        check_ast({"type": "binaryExpr", "args": [_sel("nope_total")]}, frozenset({"up"}))
    assert str(e.value) == "metric 'nope_total' is not in the catalogue allowlist"


def test_a_limit_refusal_whose_text_names_denied_data_is_a_security_refusal():
    for text in ('up{job="incident-simulator"} offset 5m', "rate(fault_injection_active[2h])",
                 "traffic_load_multiplier @ 100"):
        with pytest.raises(QueryDenied) as e:
            check_dynamic_text(text)
        assert e.value.kind == "security", text
    with pytest.raises(QueryDenied) as e:
        check_dynamic_text('rate(http_requests_total{service="order-service"}[2h])')
    assert e.value.kind == "limit"


def test_unparsable_text_naming_denied_data_is_a_security_refusal_and_counts():
    prom = ParseFailingPrometheus(series_fn=world("pool").series_fn)
    steps = [turn(q("traffic_load.multiplier")), turn(q("incident_state.x")), turn(q("fault_injection.y")),
             submit_minimal]
    result, _, _ = asyncio_run(run_profile(steps, "v3.2", prom=prom))
    assert rules(result).count("denied_query") == 3 and result.status == "aborted_policy" and result.output is None


def test_no_fallback_after_a_halted_campaign_or_an_uncertain_billing():
    for code in ("budget_halted", "budget_uncertain", "budget_unknown_model"):
        run = _failed_run("budget_exhausted", ())
        run = run.model_copy(update={"stop_reason": f"spending guard refused the next request ({code}): "
                                                    "investigation incomplete"})
        assert not fallback_eligible(run), code
    ok = _failed_run("budget_exhausted", ()).model_copy(update={
        "stop_reason": "spending guard refused the next request (budget_investigation_cap): investigation incomplete"})
    assert fallback_eligible(ok)


def test_a_halted_campaign_leaves_the_investigation_failed_without_any_report():
    ctx = make_ctx(world("pool"))
    steps = [turn(q(POOL), q(LAT), step(hypotheses=[hyp("h1")])),
             LLMError("campaign halted: request x cost above its guaranteed bound", code="budget_halted",
                      retryable=False)]
    agent = MetricsAnalysisAgent(AgentRuntime(ScriptedLLM(steps), build_registry()), BUDGET, profile="v3.2")
    agent._det2 = Det2Result(level="confirmed")
    state = asyncio_run(run_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), W))
    assert state["outcome"] == "agent_failed" and state["findings"] is None


@pytest.mark.parametrize("profile", ["v3.1", "v3.2"])
def test_a_submission_in_the_turn_of_the_third_security_violation(profile):
    bad = [q("fault_injection_active"), q('up{job="incident-simulator"}'), q("label_replace(up, \"a\", \"b\", \"c\", "
                                                                             "\"d\")")]
    seen = {}

    def go(messages, tools):
        seen["pool"] = evidence_of(messages, "db_pool_utilization")["evidence_id"]
        return turn(*bad, q(LAT), step(decision="conclude"), ("submit_findings", {
            "incident_detected": "uncertain", "anomaly_observed": False, "summary": "nothing conclusive",
            "inconclusive_reason": "not enough evidence"}))
    prom = world("pool")
    result, _, _ = asyncio_run(run_profile([turn(q(POOL)), go], profile, prom=prom))
    if profile == "v3.2":
        assert result.status == "aborted_policy" and result.output is None
        assert result.usage.tool_calls == 4      # the data tool after the limit was not run
    else:
        assert result.status == "completed"      # v3.1 behaviour, unchanged (documented limit of v3.1)


def test_every_limit_stated_in_the_v32_prompt_is_the_schema_limit():
    from sre_agents.contracts.findings import Hypothesis
    from sre_agents.contracts.findings_v31 import MetricsAnalysisOutputV31 as Out
    from sre_agents.contracts.investigation import CheckResolution
    from sre_agents.contracts.investigation_v31 import InvestigationStepV31

    def mx(model, field):
        return next(m.max_length for m in model.model_fields[field].metadata if getattr(m, "max_length", None))

    def mn(model, field):
        return next(m.min_length for m in model.model_fields[field].metadata if getattr(m, "min_length", None))
    stated = {
        f"evidence_ids {mn(Observation, 'evidence_ids')}..{mx(Observation, 'evidence_ids')}": True,
        f"unit <= {mx(Observation, 'unit')} characters": True,
        f"statement <= {mx(Observation, 'statement')} characters": True,
        f"at most {mx(Out, 'observations')} observations": True,
        f"hypotheses: at most {mx(Out, 'hypotheses')}": True,
        f"summary <= {mx(Hypothesis, 'summary')} characters": True,
        f"refutation_checks <= {mx(Hypothesis, 'refutation_checks')} items": True,
        f"at most {mx(InvestigationStepV31, 'planned_checks')} planned_checks": True,
        f"{mn(PlannedCheckV31, 'targets')}..{mx(PlannedCheckV31, 'targets')} targets": True,
        f"goal <= {mx(PlannedCheckV31, 'goal')} characters": True,
        f"at most {mx(InvestigationStepV31, 'resolved_checks')} resolved_checks": True,
        f"citing <= {mx(CheckResolution, 'evidence_ids')} evidence ids": True,
        f"contradictions: at most {mx(InvestigationStepV31, 'contradictions')}": True,
        f"summary <= {mx(Out, 'summary')} characters": True,
        f"supporting / contradicting_evidence <= {mx(Out, 'supporting_evidence')} ids": True,
        f"inconclusive_reason <= {mx(Out, 'inconclusive_reason')}": True,
    }
    text = " ".join(LIMITS_V32.split())
    missing = [s for s in stated if s not in text]
    assert not missing, missing
    assert mx(Out, "contradicting_evidence") == mx(Out, "supporting_evidence")


def test_salvage_limits_come_from_the_schema():
    from sre_agents.runtime.runtime import _MAX_CONTRADICTIONS, _STEP_LISTS
    assert dict((n, lim) for n, _, lim in _STEP_LISTS) == {"hypotheses": 6, "planned_checks": 4,
                                                            "resolved_checks": 6}
    assert _MAX_CONTRADICTIONS == 3


def test_the_fallback_makes_no_llm_call_and_states_what_it_left_out():
    ctx = make_ctx(world("pool"))
    llm = ScriptedLLM(_evidence_run("v3.2"))
    agent = MetricsAnalysisAgent(AgentRuntime(llm, build_registry()), BUDGET, profile="v3.2")
    agent._det2 = Det2Result(level="confirmed")
    state = asyncio_run(run_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), W))
    assert state["outcome"] == "inconclusive_fallback"
    assert len(llm.calls) == 3                     # the 3 scripted requests; the fallback sent none
    f = state["findings"]
    assert "other series facts not listed" in f.summary
    assert any("distinct series facts listed" in a for a in f.harness_adjustments)


def test_errors_beyond_the_listed_ones_are_announced_and_classified():
    from pydantic import BaseModel, Field, ValidationError, model_validator

    from sre_agents.runtime.runtime import describe_validation_errors, is_formal_only

    class M(BaseModel):
        a: list[str] = Field(max_length=1)
        b: list[str] = Field(max_length=1)
        c: int = 0

        @model_validator(mode="after")
        def _rule(self):
            raise ValueError("c contradicts a")
    with pytest.raises(ValidationError) as e:
        M(a=["x", "y"], b=["x", "y"])
    formal_only = describe_validation_errors(e.value, limit=1)
    assert len(formal_only) == 2 and formal_only[-1]["field"] == "(more errors)"
    with pytest.raises(ValidationError) as e:
        M(a=["x"], b=["x"])
    assert not is_formal_only(e.value)
    with pytest.raises(ValidationError) as e:
        M(a=["x", "y"], b=["x"], c="not-an-int")
    assert is_formal_only(e.value)
    details = describe_validation_errors(e.value, limit=1)
    assert details[-1]["problem"].startswith("1 more error(s) not listed")


def test_v32_a_repeat_of_a_call_without_evidence_is_executed_again_not_reused():
    lm = ("list_metrics", {})
    seen = {}

    def again(messages, tools):
        seen["second"] = results(messages)[-1]
        return submit_minimal(messages, tools)
    result, _, _ = asyncio_run(run_profile([turn(lm), turn(lm), again], "v3.2"))
    assert "reused_call" not in rules(result) and "repeated_call" not in rules(result)
    assert seen["second"].get("reused") is None and seen["second"]["status"] == "ok"
    assert result.usage.tool_calls == 2


# --- 10. final code review (2026-12-05): text security classifier, guard stop reason, every attempt -----------------
@pytest.mark.parametrize("text", [
    'up{job=~"incident.*"} offset 5m',                       # identity regex reaching a denied component + limit
    "up{job=~'traffic-gen.*'}[2h]",                          # single-quoted regex + limit
    '{__name__=~"fault.+"}[2h]',                             # non-'=' name matcher + limit
    'label_replace(up, "a", "b", "c", "d") offset 1m',       # label-rewriting function + limit
    "rate(sre_agent_calls_total[2h])",                       # denied metric prefix + limit
])
def test_a_limit_refusal_with_any_security_signal_is_a_security_refusal(text):
    with pytest.raises(QueryDenied) as e:
        check_dynamic_text(text)
    assert e.value.kind == "security", text


@pytest.mark.parametrize("text", [
    'rate(http_requests_total{service=~"order.*"}[2h])',     # legitimate identity regex: stays a limit
    'up{job!="x"} offset 1m',
    "sum(rate(http_requests_total[1m])) offset 5m",
])
def test_a_limit_refusal_without_security_signal_stays_recoverable(text):
    with pytest.raises(QueryDenied) as e:
        check_dynamic_text(text)
    assert e.value.kind == "limit", text


def test_an_unparsable_query_with_a_name_regex_is_a_security_refusal_and_counts():
    prom = ParseFailingPrometheus(series_fn=world("pool").series_fn)
    # the fake parser refuses any text with a '.' before its first '{' (the real parser: integration test)
    steps = [turn(q('x.y{__name__=~"fault.+"}')), turn(q('x.y{job=~"incident.*"}')), turn(q("label_replace(x.y)")),
             submit_minimal]
    result, _, _ = asyncio_run(run_profile(steps, "v3.2", prom=prom))
    assert rules(result).count("denied_query") == 3 and "rejected_query" not in rules(result)
    assert result.status == "aborted_policy" and result.output is None


def test_the_guard_stop_reason_has_one_definition_parsed_by_the_fallback():
    from sre_agents.runtime.runtime import guard_stop_code, guard_stop_reason
    for code in ("budget_halted", "budget_uncertain", "budget_unknown_model", "budget_exhausted"):
        assert guard_stop_code(guard_stop_reason(code)) == code
    assert guard_stop_code("LLM call budget exhausted") is None and guard_stop_code(None) is None
    from sre_agents.agents.metrics_analysis.v32 import HALT_CODES
    for code in HALT_CODES:
        run = _failed_run("budget_exhausted", ()).model_copy(update={"stop_reason": guard_stop_reason(code)})
        assert not fallback_eligible(run)


def test_no_fallback_when_an_earlier_attempt_was_halted_or_stopped_for_security():
    from sre_agents.agents.metrics_analysis.v32 import fallback_eligible_runs
    from sre_agents.runtime.runtime import guard_stop_reason
    ok = _failed_run("budget_exhausted", ())
    halted = ok.model_copy(update={"stop_reason": guard_stop_reason("budget_halted")})
    security = _failed_run(rules_=("denied_query",) * 3)
    failed = _failed_run("failed", ())
    assert fallback_eligible_runs([ok]) and fallback_eligible_runs([ok, ok])
    assert not fallback_eligible_runs([])
    for earlier in (halted, security, failed):
        assert not fallback_eligible_runs([earlier, ok])
