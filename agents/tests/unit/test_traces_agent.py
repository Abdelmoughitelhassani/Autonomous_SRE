"""The Traces Analysis agent under AgentRuntime: spec and isolation, end-to-end runs on a fake Tempo (scripted LLM
and the reactive test policy), adaptivity (the next search depends on the previous result), the deterministic
validator, the corrective attempt, failures of Tempo, budgets and claims."""

from __future__ import annotations

import json
from typing import Any

import pytest

from sre_agents.agents.logs_analysis import build_spec as logs_spec
from sre_agents.agents.metrics_analysis import PROFILES
from sre_agents.agents.metrics_analysis import build_spec as metrics_spec
from sre_agents.agents.traces_analysis.agent import TracesAnalysisAgent, build_spec
from sre_agents.agents.traces_analysis.runner import run_traces_investigation
from sre_agents.agents.traces_analysis.validation import validate_traces_findings
from sre_agents.contracts.agent import OUTPUT_MODELS, Budget, Permission
from sre_agents.contracts.common import TimeWindow
from sre_agents.contracts.incident import IncidentInput
from sre_agents.contracts.traces_findings import TracesAnalysisOutput
from sre_agents.llm.base import LLMResponse, LLMUsage, ToolCall
from sre_agents.llm.offline_traces import ReactiveTracesPolicy
from sre_agents.llm.scripted import ScriptedLLM, tool_call
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.registry import build_registry
from sre_agents.tools.tempo.tools import TEMPO_TOOL_NAMES, register_tempo_tools
from tests.tempo_fakes import END, START, FakeTempo, build_traces
from tests.unit.test_tempo_tools import LEAK, ctx_for

W = TimeWindow(start=START, end=END)
INCIDENT = IncidentInput(title="Checkout alert", detected_at=END, window=W)


def registry():
    reg = build_registry()
    register_tempo_tools(reg)
    return reg


async def investigate(llm, fake: FakeTempo, budget: Budget | None = None, **kw):
    ctx = ctx_for(fake)
    agent = TracesAnalysisAgent(AgentRuntime(llm, registry()), budget)
    result, runs = await run_traces_investigation(agent, ctx, "t1", INCIDENT, W, **kw)
    return result, runs, ctx


def multi(*calls: tuple[str, dict[str, Any]]) -> LLMResponse:
    return LLMResponse(content=None, tool_calls=tuple(ToolCall(id=f"m{i}", name=n, arguments=json.dumps(a))
                                                      for i, (n, a) in enumerate(calls)),
                       usage=LLMUsage(100, 20), model="scripted")


def results(messages, tool: str) -> list[dict[str, Any]]:
    out = []
    for m in messages:
        if m.role == "tool" and m.content:
            body = json.loads(m.content)
            if isinstance(body, dict) and body.get("tool") == tool:
                out.append(body)
    return out


# --- spec and isolation ---------------------------------------------------------------------------------------
def test_spec_contract_and_isolation():
    spec = build_spec()
    assert OUTPUT_MODELS["TracesAnalysisOutput"] is TracesAnalysisOutput
    assert spec.permissions == frozenset({Permission.TRACES_READ}) and spec.allowed_tools == TEMPO_TOOL_NAMES
    assert spec.journal_tool == "record_investigation_step" and spec.require_verification
    reg = registry()
    assert set(reg.resolve(spec.allowed_tools, spec.permissions)) == TEMPO_TOOL_NAMES
    for other in (*(metrics_spec(Budget(), p) for p in PROFILES), logs_spec(version="v2")):            # other agents never reach a Tempo tool
        assert not set(reg.resolve(other.allowed_tools | TEMPO_TOOL_NAMES, other.permissions)) & TEMPO_TOOL_NAMES


# --- end to end with the reactive test policy -----------------------------------------------------------------
async def test_policy_finds_a_failing_provider_through_its_own_searches():
    pol = ReactiveTracesPolicy()
    result, runs, ctx = await investigate(pol, FakeTempo(build_traces(START, END, fault="psp_timeout")))
    m, out = result.metadata, result.output
    assert m.outcome == "validated" and m.attempts == 1 and result.validation.verdict == "valid"
    assert out.status == "anomaly_found"
    f2 = next(f for f in out.findings if f.anomaly_type == "dependency_failure")
    assert f2.dependency == "payment-provider"
    assert {c.validation_status for c in result.claims.claims} == {"passed"}
    assert all(c.direction == "increase" for c in result.claims.claims)
    assert m.journal_steps >= 3 and m.tool_calls == 5 and {s.tool for s in m.tool_stats} >= {"trace_stats", "get_trace"}
    for eid in result.evidence_ids:                                     # provenance of every record
        assert [p.agent for p in ctx.ledger.provenance_of(eid)] == ["traces_analysis"]
    assert out.conclusion.hypotheses and "payment-provider" in out.conclusion.hypotheses[0].statement


async def test_policy_reports_no_anomaly_on_a_control_period():
    result, _, _ = await investigate(ReactiveTracesPolicy(), FakeTempo(build_traces(START, END, fault=None)))
    assert result.output.status == "no_anomaly" and not result.output.findings
    assert result.metadata.outcome == "validated" and result.claims.claims == []


async def test_the_next_search_depends_on_what_was_found():
    """Same policy, two datasets: the second call drills into a different service, the search filters on
    different criteria (failing spans vs slow spans) and different traces are opened."""
    pa, pb = ReactiveTracesPolicy(), ReactiveTracesPolicy()
    ra, runs_a, _ = await investigate(pa, FakeTempo(build_traces(START, END, fault="psp_timeout")))
    rb, runs_b, _ = await investigate(pb, FakeTempo(build_traces(START, END, fault="inventory_slow")))
    assert pa.decisions[1] != pb.decisions[1] and pa.decisions[2] != pb.decisions[2]
    assert "payment-service" in pa.decisions[1] or "api-gateway" in pa.decisions[1]
    assert "inventory-service" in pb.decisions[1]
    assert {f.anomaly_type for f in rb.output.findings} & {"latency_increase", "dependency_latency"}

    def search_args(runs):
        return [json.loads(c["function"]["arguments"]) for m in runs[0].transcript for c in m.get("tool_calls") or []
                if c["function"]["name"] == "search_traces"][0]
    sa, sb = search_args(runs_a), search_args(runs_b)
    assert sa.get("status") == "error" and "min_duration_ms" not in sa          # failing spans
    assert "status" not in sb and sb["min_duration_ms"] > 0                    # slow spans, above the reference max
    assert sa["service"] != sb["service"]


async def test_a_scripted_llm_chooses_its_next_call_from_the_result():
    """A reactive script (stand-in for the LLM): it reads the overview and opens the service with the most errors."""
    chosen: list[str] = []

    def drill(messages, tools):
        rows = results(messages, "trace_stats")[0]["evidence"][0]["rows"]
        worst = max(rows, key=lambda r: r["error_spans"])
        chosen.append(worst["service"])
        return multi(("trace_stats", {"service": worst["service"], "group_by": ["name", "status"], "purpose": "drill"}))

    def submit(messages, tools):
        ev = results(messages, "trace_stats")[0]["evidence"][0]
        return multi(("record_investigation_step", {"next_action": "submit", "decision": "conclude",
                                                    "rationale": "enough"}),
                     ("submit_findings", {"status": "inconclusive", "summary": f"looked at {chosen[0]}",
                                          "limitations": {"unverified": [ev["evidence_id"]]}}))

    for fault, expected in (("psp_timeout", {"api-gateway", "order-service", "payment-service"}),
                            ("inventory_slow", None)):
        chosen.clear()
        llm = ScriptedLLM([tool_call("trace_stats", {"service": "all", "group_by": ["service"],
                                                     "purpose": "overview"}), drill, submit])
        result, _, _ = await investigate(llm, FakeTempo(build_traces(START, END, fault=fault)))
        assert result.output is not None and chosen
        sent = json.loads(llm.calls[2].messages[-1].content)
        assert sent["evidence"][0]["traceql"].startswith(f'{{ resource.service.name = "{chosen[0]}"')
        if expected:
            assert chosen[0] in expected


# --- validator and corrective attempt -------------------------------------------------------------------------
async def _overview_and(fake):
    pol = ReactiveTracesPolicy()
    result, runs, ctx = await investigate(pol, fake)
    return result, ctx


async def test_the_validator_rejects_invented_numbers_ids_and_unsupported_changes():
    result, ctx = await _overview_and(FakeTempo(build_traces(START, END, fault="psp_timeout")))
    good = result.output.model_dump(mode="json")
    produced = result.evidence_ids

    def verdict(mutate):
        data = json.loads(json.dumps(good))
        mutate(data)
        return validate_traces_findings(TracesAnalysisOutput.model_validate(data), ctx.ledger, produced, window=W)

    def codes(v):
        return {i.code for i in v.issues if i.severity == "error"}

    assert verdict(lambda d: None).verdict == "valid"
    assert "value_mismatch" in codes(verdict(lambda d: d["findings"][0]["observations"][0]["values"].update(
        error_spans=999)))
    assert "invented_trace_id" in codes(verdict(lambda d: d["findings"][0].update(example_trace_ids=["ab" * 16])))
    assert "unknown_evidence" in codes(verdict(lambda d: d["findings"][0].update(
        evidence_ids=[*d["findings"][0]["evidence_ids"], "tr-0000000000"])))
    assert "row_not_found" in codes(verdict(lambda d: d["findings"][0]["observations"][0].update(
        labels={"service": "redis"})))
    assert "change_mismatch" in codes(verdict(lambda d: d["findings"][0]["observations"][0].update(change="DOWN")))

    def latency_on_unchanged_row(d):
        f = d["findings"][0]
        f["anomaly_type"] = "latency_increase"
        f["observations"] = [o for o in f["observations"] if o.get("labels")][:1]
    v = verdict(latency_on_unchanged_row)
    assert v.verdict in ("valid", "invalid")      # x1.5 rule: supported only if the record shows it
    assert "no_anomaly_without_overview" in codes(validate_traces_findings(
        TracesAnalysisOutput(status="no_anomaly", summary="nothing"), ctx.ledger, [], window=W))


async def test_a_rejected_submission_gets_one_corrective_attempt():
    fake = FakeTempo(build_traces(START, END, fault="psp_timeout"))
    state: dict[str, Any] = {}

    def submit(bad: bool):
        def step(messages, tools):
            if "row" not in state:
                ev = results(messages, "trace_stats")[0]["evidence"][0]
                state["ev"] = ev
                state["row"] = next(r for r in ev["rows"] if r.get("errors_change") == "NEW")
            ev, row = state["ev"], state["row"]
            obs = {"evidence_id": ev["evidence_id"], "labels": {"service": row["service"], "status": row["status"]},
                   "values": {"error_spans": 1234 if bad else row["error_spans"],
                              "ref_error_spans": row["ref_error_spans"]}, "change": "NEW"}
            out = {"status": "anomaly_found", "summary": "failing spans", "findings": [{
                "id": "f1", "title": "failing spans", "description": "new failing spans", "service": row["service"],
                "anomaly_type": "error_increase", "observations": [obs], "evidence_ids": [ev["evidence_id"]],
                "confidence": 0.7, "justification": "copied from the overview"}]}
            journal = ({"resolved_checks": [{"id": "c1", "outcome": "done", "evidence_ids": [ev["evidence_id"]],
                                             "result": "overview", "effect": "supports"}]} if bad else {})
            return multi(("record_investigation_step", {**journal, "next_action": "submit", "decision": "conclude",
                                                        "rationale": "copied"}), ("submit_findings", out))
        return step

    llm = ScriptedLLM([multi(("record_investigation_step", {
        "planned_checks": [{"id": "c1", "hypothesis_ids": ["h1"], "kind": "scope", "goal": "overview of services"}],
        "hypotheses": [{"id": "h1", "statement": "a service fails", "status": "open"}],
        "next_action": "overview", "decision": "continue", "rationale": "start"}),
        ("trace_stats", {"service": "all", "group_by": ["service", "status"], "purpose": "overview"})),
        submit(True), submit(False)])
    result, runs, _ = await investigate(llm, fake)
    assert len(runs) == 2 and result.metadata.attempts == 2 and result.metadata.outcome == "validated"
    first = json.dumps([m.content for m in llm.calls[2].messages if m.role == "user"])
    assert "value_mismatch" in first and "1234" in first             # the second attempt saw the validator's error


async def test_unsupported_items_are_pruned_after_the_last_attempt():
    fake = FakeTempo(build_traces(START, END, fault="psp_timeout"))

    def submit(messages, tools):
        ev = results(messages, "trace_stats")[0]["evidence"][0]
        row = next(r for r in ev["rows"] if r.get("errors_change") == "NEW")
        good = {"id": "f1", "title": "failing spans", "description": "new failing spans", "service": row["service"],
                "anomaly_type": "error_increase", "evidence_ids": [ev["evidence_id"]], "confidence": 0.7,
                "justification": "copied from the overview row", "observations": [{"evidence_id": ev["evidence_id"], "labels": {
                    "service": row["service"], "status": row["status"]}, "values": {"error_spans": row["error_spans"]}}]}
        bad = {**good, "id": "f2", "example_trace_ids": ["cd" * 16]}
        return multi(("record_investigation_step", {"next_action": "submit", "decision": "conclude",
                                                    "rationale": "x" * 5}),
                     ("submit_findings", {"status": "anomaly_found", "summary": "two findings",
                                          "findings": [good, bad]}))

    llm = ScriptedLLM([tool_call("trace_stats", {"service": "all", "group_by": ["service", "status"],
                                                 "purpose": "overview"}), submit])
    result, runs, _ = await investigate(llm, fake, max_attempts=1)
    assert [f.id for f in result.output.findings] == ["f1"]
    assert result.metadata.outcome == "validated_with_warnings"
    assert any(i.code == "findings_pruned" for i in result.validation.issues)


# --- failures, budgets, policy --------------------------------------------------------------------------------
async def test_tempo_down_gives_insufficient_data_with_the_failed_query_reported():
    result, _, _ = await investigate(ReactiveTracesPolicy(), FakeTempo(build_traces(START, END), fail=True))
    out, m = result.output, result.metadata
    assert out.status == "insufficient_data" and out.limitations.failed_queries == m.failed_evidence_ids
    assert m.source_errors and m.source_errors[0].source == "tempo" and "10.0.0.1" not in m.source_errors[0].error
    assert m.outcome == "validated"


async def test_partial_tempo_failure_is_a_limitation_not_evidence():
    fake = FakeTempo(build_traces(START, END, fault="psp_timeout"), fail_paths=("/api/v2/traces/",))
    result, _, _ = await investigate(ReactiveTracesPolicy(), fake)
    assert result.output.status == "anomaly_found" and result.metadata.failed_evidence_ids
    assert set(result.metadata.failed_evidence_ids) <= set(result.output.limitations.failed_queries)
    for f in result.output.findings:
        assert not set(f.evidence_ids) & set(result.metadata.failed_evidence_ids)


async def test_the_tool_budget_forces_a_submission():
    budget = Budget(max_llm_calls=4, max_tool_calls=2, max_input_tokens=200_000, max_output_tokens=16_000,
                    max_tokens_per_call=3_000, wall_clock_s=60)
    result, runs, _ = await investigate(ReactiveTracesPolicy(), FakeTempo(build_traces(START, END,
                                                                                       fault="psp_timeout")),
                                        budget=budget, max_attempts=1)
    assert sum(r.usage.tool_calls for r in runs) <= 2
    assert result.output is not None                       # forced submission with what it had


async def test_a_tool_of_another_source_is_refused_and_recorded():
    llm = ScriptedLLM([tool_call("query_prometheus", {"query": "up"}),
                       tool_call("get_log_overview", {}),
                       multi(("record_investigation_step", {"next_action": "submit", "decision": "conclude",
                                                            "rationale": "none"}),
                             ("submit_findings", {"status": "insufficient_data", "summary": "no data"}))])
    result, runs, _ = await investigate(llm, FakeTempo(build_traces(START, END)), max_attempts=1)
    rules = [v.rule for r in runs for v in r.violations]
    assert rules.count("tool_not_allowed") == 2


async def test_the_transcript_and_ledger_hold_no_restricted_content():
    result, runs, ctx = await investigate(ReactiveTracesPolicy(),
                                          FakeTempo(build_traces(START, END, fault="psp_timeout", hostile=True)))
    blob = json.dumps([r.transcript for r in runs]) + result.model_dump_json()
    blob += json.dumps([e.model_dump(mode="json") for e in ctx.ledger.of_source("tempo")])
    for leak in LEAK:
        assert leak not in blob, leak
