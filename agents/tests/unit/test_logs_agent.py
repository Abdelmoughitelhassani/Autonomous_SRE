"""Logs Analysis agent: permissions, functioning, limits, failures, contracts and evidence (no network, no LLM).

The "LLM" here is ``ScriptedLLM``: these tests check the harness (what the agent may call, what it sees, what is
validated and recorded), NOT the quality of an LLM's reasoning - that is measured separately
(``sre_eval.logs_eval`` on the captures, and ``tests/live`` with a real model).
"""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from sre_agents.agents.logs_analysis import (
    ALLOWED_TOOLS, PERMISSIONS, LogsAgentInput, LogsAnalysisAgent, build_spec, run_logs_investigation,
    validate_logs_findings,
)
from sre_agents.agents.metrics_analysis import PROFILES
from sre_agents.agents.metrics_analysis import build_spec as metrics_spec
from sre_agents.contracts.agent import OUTPUT_MODELS, AgentResult, Budget, Permission
from sre_agents.contracts.common import TimeWindow
from sre_agents.contracts.incident import IncidentInput
from sre_agents.contracts.logs_findings import LogsAnalysisOutput
from sre_agents.contracts.report import AgentFindings
from sre_agents.llm.base import LLMError
from sre_agents.llm.offline_logs import OfflineLogsLLM
from sre_agents.llm.scripted import ScriptedLLM, tool_call
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.base import LokiSource, ObservabilitySources, ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.client import LokiReadClient
from sre_agents.tools.loki.evidence import LokiEvidenceCollector
from sre_agents.tools.loki.tools import CONTRAST_KEYS, LOKI_TOOLS
from sre_agents.tools.prometheus.tools import LLM_TOOLS, build_registry
from tests.loki_fakes import END, RID, START, FakeLoki, adversarial_corpus

WINDOW = TimeWindow(start=START, end=END)
INCIDENT = IncidentInput(title="Log review", detected_at=END, window=WINDOW)
ROW_NUMBERS = {"incident", "baseline", "change", "log2_ratio", "p"}
LEAKS = ("incident-simulator", "scenario", "fault_", "cpu_burn", "pg_sleep", "log_file_name", "172.19.",
         "/internal/", "ground truth", "ground_truth", "InjectedFailure", "alice@example.com", "abc.def.ghi")


# --- helpers ------------------------------------------------------------------------------------------------
def ctx_for(transport: httpx.AsyncBaseTransport | None, ledger: EvidenceLedger | None = None) -> ToolContext:
    sources = ObservabilitySources()
    if transport is not None:
        client = LokiReadClient("http://loki:3100", transport=transport)
        sources = ObservabilitySources(loki=LokiSource(client, LokiEvidenceCollector(client)))
    return ToolContext(window=WINDOW, ledger=ledger or EvidenceLedger(), sources=sources)


def agent_with(steps: list, budget: Budget | None = None) -> tuple[LogsAnalysisAgent, ScriptedLLM]:
    llm = ScriptedLLM(steps)
    return LogsAnalysisAgent(AgentRuntime(llm, build_registry()), budget), llm


def tool_results(messages) -> list[dict[str, Any]]:
    return [json.loads(m.content) for m in messages if m.role == "tool" and m.content]


def overview_rows(messages) -> list[tuple[str, dict[str, Any]]]:
    return [(ev["evidence_id"], r) for res in tool_results(messages) if res.get("tool") == "get_log_signatures"
            for ev in res["evidence"] for r in ev.get("signatures", [])]


def finding(eid: str, row: dict[str, Any], fid: str = "f1", **over) -> dict[str, Any]:
    labels = {k: str(v) for k, v in row.items() if k not in ROW_NUMBERS}
    f = {"id": fid, "title": f"{row['event']} on {row['service']}", "service": row["service"],
         "description": f"{row['incident']} lines in the incident window vs {row['baseline']} before.",
         "anomaly_type": "resource_saturation", "evidence_ids": [eid], "confidence": 0.8,
         "justification": "copied from the signature overview",
         "observations": [{"evidence_id": eid, "labels": labels, "incident_count": row["incident"],
                           "baseline_count": row["baseline"], "change": row["change"]}]}
    f.update(over)
    return f


def pool_row(messages) -> tuple[str, dict[str, Any]]:
    return next((e, r) for e, r in overview_rows(messages) if r["event"] == "db_pool_acquire_timeout")


def submit(build) -> Any:
    """A scripted step that builds the submission from what the agent has seen so far."""
    return lambda messages, tools: tool_call("submit_findings", build(messages), "s1")


def change_items(messages) -> list[dict[str, Any]]:
    """The severe NEW/UP rows the overview listed in changes_to_report (deduplicated)."""
    seen, out = set(), []
    for res in tool_results(messages):
        for item in (res.get("changes_to_report") or {}).get("items", []):
            key = (item["evidence_id"], json.dumps(item["labels"], sort_keys=True))
            if key not in seen:
                seen.add(key)
                out.append(item)
    return out


def other_findings(messages, skip_events: set[str], start: int = 2) -> list[dict[str, Any]]:
    """One finding per severe change not already reported (what a complete answer must contain)."""
    out = []
    for item in change_items(messages):
        if item["labels"]["event"] in skip_events:
            continue
        row = {**item["labels"], "incident": item["incident_count"], "baseline": item["baseline_count"],
               "change": item["change"]}
        out.append(finding(item["evidence_id"], row, f"f{start + len(out)}",
                           anomaly_type="new_error" if item["change"] == "NEW" else "error_increase"))
    return out


def submit_pool(messages) -> dict[str, Any]:
    eid, row = pool_row(messages)
    return {"status": "anomaly_found", "summary": "order-service logs new pool acquisition timeouts",
            "findings": [finding(eid, row), *other_findings(messages, {"db_pool_acquire_timeout"})],
            "conclusion": {"most_significant": ["f1"]}}


async def investigate(steps: list, transport=None, budget: Budget | None = None, ledger=None):
    agent, llm = agent_with(steps, budget)
    ctx = ctx_for(FakeLoki().transport() if transport is None else transport, ledger)
    result, runs = await run_logs_investigation(agent, ctx, "0" * 32, INCIDENT, WINDOW)
    return result, runs, ctx, llm


def RETRY(build) -> list:
    """The corrective run starts from a fresh context: it queries again, then submits."""
    return [tool_call("get_log_signatures", {}), submit(build)]


def all_text(runs: list[AgentResult]) -> str:
    return json.dumps([m for r in runs for m in r.transcript])


# --- permissions and isolation ----------------------------------------------------------------------------
def test_the_spec_grants_logs_read_and_exactly_the_six_loki_tools():
    spec = build_spec()
    assert spec.permissions == frozenset({Permission.LOGS_READ}) == PERMISSIONS
    assert spec.allowed_tools == ALLOWED_TOOLS == {t.name for t in LOKI_TOOLS}
    assert len(ALLOWED_TOOLS) == 6 and spec.output_model is LogsAnalysisOutput
    resolved = build_registry().resolve(spec.allowed_tools, spec.permissions)
    assert set(resolved) == ALLOWED_TOOLS
    # even if a Metrics tool were listed, logs:read could not resolve it
    assert build_registry().resolve(frozenset({"get_golden_signals", "triage_overview_v2"}), spec.permissions) == {}


@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_the_metrics_agent_never_gets_logs_read_nor_a_loki_tool(profile):
    spec = metrics_spec(Budget(), profile)
    assert Permission.LOGS_READ not in spec.permissions
    assert not spec.allowed_tools & ALLOWED_TOOLS
    assert build_registry().resolve(ALLOWED_TOOLS, spec.permissions) == {}


async def test_the_model_is_offered_only_the_loki_tools_and_submit():
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(submit_pool)])
    offered = {t.name for t in llm.calls[0].tools}
    assert offered == ALLOWED_TOOLS | {"submit_findings"}
    assert not offered & {t.name for t in LLM_TOOLS}


async def test_a_prometheus_tool_call_is_refused_and_records_nothing():
    result, runs, ctx, _ = await investigate([tool_call("get_golden_signals", {"service": "order-service"}),
                                              tool_call("get_log_signatures", {}), submit(submit_pool)])
    assert [v.rule for v in runs[0].violations] == ["tool_not_allowed"]
    assert {e.source for e in ctx.ledger.all()} == {"loki"}
    assert result.metadata.outcome == "validated"


def test_the_agent_input_carries_nothing_but_the_incident_window_and_feedback():
    assert set(LogsAgentInput.model_fields) == {"incident", "window", "feedback", "previous_output"}
    with pytest.raises(ValidationError):
        LogsAgentInput(incident=INCIDENT, window=WINDOW, scenario_id="db_pool_exhaustion")
    with pytest.raises(ValidationError):
        IncidentInput(title="x review", ground_truth={"root_cause": "pool"})


# --- functioning ------------------------------------------------------------------------------------------
async def test_overview_then_deep_dive_then_a_validated_submission():
    def deep_dive(messages, tools):
        # the next call is chosen from the overview the agent was shown (the most frequent NEW error)
        eid, row = max(((e, r) for e, r in overview_rows(messages) if r["change"] == "NEW" and r["level"] == "ERROR"),
                       key=lambda x: (x[1]["incident"], x[1]["event"]))
        return tool_call("get_log_signature_detail", {"service": row["service"], "event": row["event"],
                                                      "level": row["level"]}, "c2")

    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}, "c1"), deep_dive,
                                               submit(submit_pool)])
    md = result.metadata
    assert md.outcome == "validated" and md.status == "completed" and md.attempts == 1
    assert md.tool_calls == 2 and md.llm_calls == 3 and md.agent_name == "logs_analysis"
    assert md.window == WINDOW and md.baseline_window == WINDOW.baseline()
    detail = tool_results(llm.calls[2].messages)[-1]
    assert detail["tool"] == "get_log_signature_detail"
    assert {e["query"] for e in detail["evidence"]} == {"logs.signature_timeline", "logs.signature_samples"}
    assert result.output.findings[0].service == "order-service"
    assert set(result.evidence_ids) == {e.evidence_id for e in ctx.ledger.all()}
    assert all(e.startswith("lg-") for e in result.evidence_ids)
    user = runs[0].transcript[1]["content"]
    assert WINDOW.start.isoformat() in user and WINDOW.baseline().start.isoformat() in user


async def test_a_request_id_seen_in_an_entry_is_followed_across_services():
    def follow(messages, tools):
        entries = [x for res in tool_results(messages) for ev in res["evidence"] for x in ev.get("entries", [])]
        rid = next(x["request_id"] for x in entries if "request_id" in x)
        return tool_call("get_request_logs", {"request_id": rid}, "c3")

    result, runs, ctx, llm = await investigate([
        tool_call("get_log_signatures", {}), tool_call("get_log_samples", {"service": "order-service",
                                                                           "event": "db_pool_acquire_timeout"}),
        follow, submit(submit_pool)])
    req = tool_results(llm.calls[3].messages)[-1]
    assert req["tool"] == "get_request_logs" and req["request_id"] == RID
    services = {x["service"] for x in req["evidence"][0]["entries"]}
    assert {"order-service", "api-gateway"} <= services and req["evidence"][0]["trace_ids"]
    assert result.metadata.outcome == "validated"


async def test_the_database_summary_shows_no_sql_and_its_rows_can_be_cited():
    def submit_db(messages):
        db = next(r for r in tool_results(messages) if r["tool"] == "get_database_logs")["evidence"][0]
        g = next(x for x in db["groups"] if x["labels"].get("app") == "order-service"
                 and x["labels"].get("kind") == "slow_statement")
        labels = g["labels"]                                  # since v7.3: a ready "labels" object per group
        assert not set(labels) & set(CONTRAST_KEYS) and not any(k.startswith("duration") for k in labels)
        eid, row = pool_row(messages)
        return {"status": "anomaly_found", "summary": "pool timeouts and slow statements on order-service",
                "findings": [finding(eid, row), {
                    "id": "f2", "title": "slow statements from order-service", "service": "postgres",
                    "description": "PostgreSQL logs slow statements of order-service in the window.",
                    "anomaly_type": "database", "evidence_ids": [db["evidence_id"]], "confidence": 0.5,
                    "justification": "database summary group",
                    "observations": [{"evidence_id": db["evidence_id"], "labels": labels,
                                      "incident_count": g["incident"], "baseline_count": g["baseline"]}]},
                    *other_findings(messages, {"db_pool_acquire_timeout"}, start=3)],
                "conclusion": {"most_significant": ["f2", "f1"],
                               "hypotheses": [{"statement": "slow statements may hold the pool connections",
                                               "supporting_finding_ids": ["f1", "f2"]}]}}

    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}),
                                               tool_call("get_database_logs", {}), submit(submit_db),
                                               tool_call("get_log_signatures", {}),
                                               tool_call("get_database_logs", {}), submit(submit_db)])
    # 1 slow statement vs 0: too few lines for a contrast class - not a demonstrated change, rejected twice...
    final = _verdict(runs, ctx, 1)
    assert [(i.code, i.ref) for i in final.issues if i.severity == "error"] == [("change_not_demonstrated", "f2")]
    # ... then removed deterministically: the supported findings are kept (not lost with the weak one)
    assert result.metadata.outcome == "validated_with_warnings"
    assert "findings_pruned" in _codes(result.validation, "warning")
    assert [f.id for f in result.output.findings] == ["f1", "f3", "f4"]
    assert result.output.conclusion.most_significant == ["f1"]
    assert result.output.conclusion.hypotheses[0].supporting_finding_ids == ["f1"]
    assert result.output.summary.startswith("[validator removed unsupported finding(s) f2]")
    assert "status=anomaly_found: 3 change finding(s)" in result.metadata.headline
    db_msg = json.dumps(tool_results(llm.calls[2].messages)[-1])
    assert "pg_sleep" not in db_msg.lower() and "SELECT id, name" not in db_msg and "alice" not in db_msg
    assert '"statement_kind": "SELECT"' in db_msg


async def test_the_agent_can_stop_after_the_overview():
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(submit_pool)])
    assert result.metadata.tool_calls == 1 and result.metadata.llm_calls == 2 and len(llm.calls) == 2


async def test_a_repeated_call_is_refused_and_reuses_the_evidence():
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}),
                                               tool_call("get_log_signatures", {}), submit(submit_pool)])
    assert [v.rule for v in runs[0].violations] == ["repeated_call"]
    assert result.metadata.tool_calls == 1
    assert "already executed" in tool_results(llm.calls[2].messages)[-1]["error"]


# --- limits -----------------------------------------------------------------------------------------------
async def test_the_tool_call_budget_is_enforced_and_the_agent_must_submit():
    calls = [tool_call("get_log_signatures", {"service": s}, f"c{i}")
             for i, s in enumerate(("order-service", "api-gateway", "payment-service", "inventory-service"))]
    budget = Budget(max_tool_calls=2, max_llm_calls=10)
    result, runs, ctx, llm = await investigate([*calls, submit(submit_pool)], budget=budget)
    assert result.metadata.tool_calls == 2
    assert "tool_budget_exhausted" in [v.rule for v in runs[0].violations]
    assert result.output is not None and llm.calls[-1].tool_choice == "submit_findings"


async def test_the_llm_call_budget_forces_the_submission():
    budget = Budget(max_llm_calls=3, max_tool_calls=10)
    steps = [tool_call("get_log_signatures", {}), submit(submit_pool)]
    result, runs, ctx, llm = await investigate(steps, budget=budget)
    # 3 calls - 2 reserved for the submission: after the first tool turn only submit_findings is offered
    assert [t.name for t in llm.calls[1].tools] == ["submit_findings"]
    assert result.metadata.outcome == "validated"


async def test_the_token_budget_stops_the_run():
    budget = Budget(max_input_tokens=1_000, max_llm_calls=10)
    steps = [tool_call("get_log_signatures", {}, input_tokens=1_200)]
    result, runs, ctx, llm = await investigate(steps, budget=budget)
    assert result.metadata.status == "budget_exhausted" and result.output is None
    # hardening 2026-12-03 (F3): the input projection stops the run BEFORE sending a prompt larger than the budget
    # (before: the call was sent, 1 200 tokens were spent, then the run stopped)
    assert result.metadata.outcome == "agent_failed" and result.metadata.input_tokens == 0
    assert any("budget_exhausted" in e for e in result.metadata.errors)


def test_the_logs_budget_comes_from_the_settings():
    from sre_agents.settings import Settings
    s = Settings(logs_max_tool_calls=3, logs_max_llm_calls=5, logs_max_input_tokens=9_000, logs_timeout_s=33,
                 logs_max_output_tokens=900, logs_max_tokens_per_call=400)
    b = s.logs_budget()
    assert (b.max_tool_calls, b.max_llm_calls, b.max_input_tokens, b.wall_clock_s, b.max_output_tokens,
            b.max_tokens_per_call) == (3, 5, 9_000, 33, 900, 400)
    assert build_spec(b).budget == b


# --- empty, partial, unavailable, malformed ---------------------------------------------------------------
def insufficient(messages) -> dict[str, Any]:
    failed = sorted({ev["evidence_id"] for r in tool_results(messages) for ev in r.get("evidence", [])
                     if ev.get("status") == "error"})
    return {"status": "insufficient_data", "summary": "the logs could not be read",
            "limitations": {"failed_queries": failed, "missing_data": ["application log signatures"]}}


async def test_no_data_is_not_reported_as_no_anomaly():
    no_anomaly = submit(lambda m: {"status": "no_anomaly", "summary": "nothing unusual"})
    result, runs, ctx, llm = await investigate(
        [tool_call("get_log_signatures", {}), no_anomaly, submit(insufficient)], transport=FakeLoki([]).transport())
    assert {e.status for e in ctx.ledger.all()} == {"empty"}
    assert result.metadata.attempts == 2                      # rejected once by the validator
    assert "no_anomaly_without_data" in runs[1].transcript[1]["content"]
    assert result.output.status == "insufficient_data" and result.metadata.outcome == "validated"


def _failing_db(fake: FakeLoki) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if "|= \" app=\"" in request.url.params.get("query", ""):
            return httpx.Response(500, text="boom: SELECT secret FROM t")
        return fake.handler(request)
    return httpx.MockTransport(handler)


async def test_a_partial_failure_is_reported_and_never_used_as_evidence():
    def submit_partial(messages):
        out = submit_pool(messages)
        out["limitations"] = {"failed_queries": insufficient(messages)["limitations"]["failed_queries"]}
        return out

    result, runs, ctx, llm = await investigate(
        [tool_call("get_log_signatures", {}), tool_call("get_database_logs", {}), submit(submit_partial)],
        transport=_failing_db(FakeLoki()))
    db = tool_results(llm.calls[2].messages)[-1]["evidence"][0]
    assert db["status"] == "error" and db["error"] == "loki returned HTTP 500 (non-JSON body)"
    assert "SELECT" not in json.dumps(db)
    assert result.metadata.failed_evidence_ids == [db["evidence_id"]]
    assert result.metadata.outcome == "validated"


async def test_a_failed_query_cited_as_evidence_is_rejected():
    def cite_failure(messages):
        failed = insufficient(messages)["limitations"]["failed_queries"]
        out = submit_pool(messages)
        out["findings"][0]["evidence_ids"].append(failed[0])
        return out

    result, runs, ctx, llm = await investigate(
        [tool_call("get_log_signatures", {}), tool_call("get_database_logs", {}), submit(cite_failure),
         tool_call("get_log_signatures", {}), tool_call("get_database_logs", {}), submit(cite_failure)],
        transport=_failing_db(FakeLoki()))
    assert "failed_query_as_evidence" in {i.code for i in result.validation.issues}
    assert result.metadata.outcome == "unvalidated" and result.metadata.attempts == 2


def _down(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("connection refused", request=request)


@pytest.mark.parametrize("handler,error", [
    (_down, "loki unreachable: ConnectError"),
    (lambda r: httpx.Response(200, content=b"<html>proxy</html>"), "loki returned a malformed response"),
    (lambda r: httpx.Response(503, text="Ingester not ready"), "loki returned HTTP 503 (non-JSON body)"),
    (lambda r: httpx.Response(500, json={"status": "error", "errorType": "scenario_started x", "error": "x"}),
     "loki error of an unrecognised type (HTTP 500)"),
])
async def test_loki_down_or_malformed_gives_a_controlled_insufficient_data(handler, error):
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(insufficient)],
                                               transport=httpx.MockTransport(handler))
    assert {e.error for e in ctx.ledger.all()} == {error}
    assert result.output.status == "insufficient_data" and result.metadata.outcome == "validated"
    assert len(result.metadata.failed_evidence_ids) == 4
    assert "proxy" not in all_text(runs) and "scenario_started" not in all_text(runs)


async def test_without_a_loki_source_the_tools_fail_as_tool_errors():
    agent, llm = agent_with([tool_call("get_log_signatures", {}), submit(insufficient)])
    ctx = ctx_for(None)
    result, runs = await run_logs_investigation(agent, ctx, "0" * 32, INCIDENT, WINDOW)
    msg = tool_results(llm.calls[1].messages)[-1]
    assert msg["status"] == "error" and "Loki is not available" in msg["error"]
    assert result.output.status == "insufficient_data" and len(ctx.ledger) == 0


# --- malformed model output ----------------------------------------------------------------------------------
async def test_a_malformed_submission_gets_one_repair_round():
    bad = tool_call("submit_findings", {"status": "anomaly_found", "summary": "x findings", "findings": []}, "s0")
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), bad, submit(submit_pool)])
    assert "invalid_output" in [v.rule for v in runs[0].violations]
    assert result.metadata.outcome == "validated" and result.metadata.attempts == 1


async def test_invalid_tool_arguments_are_refused_before_any_query():
    fake = FakeLoki()
    result, runs, ctx, llm = await investigate(
        [tool_call("get_log_samples", {"service": "order-service", "event": 'x"} | line_format "{{.sql}}'}),
         tool_call("get_log_samples", {"service": "incident-simulator", "event": "scenario_started"}),
         tool_call("get_log_signatures", {}), submit(submit_pool)], transport=fake.transport())
    assert [v.rule for v in runs[0].violations][:2] == ["invalid_tool_arguments", "invalid_tool_arguments"]
    assert all("line_format" not in r.url.params.get("query", "") for r in fake.requests)


async def test_a_denied_event_is_refused_by_policy():
    result, runs, ctx, llm = await investigate([tool_call("get_log_samples", {"service": "order-service",
                                                                              "event": "fault_enabled"}),
                                               tool_call("get_log_signatures", {}), submit(submit_pool)])
    assert "denied_query" in [v.rule for v in runs[0].violations]


async def test_an_llm_failure_is_an_agent_failure_not_a_crash():
    result, runs, ctx, llm = await investigate([LLMError("provider down", retryable=False)])
    assert result.metadata.outcome == "agent_failed" and result.output is None and result.validation is None
    assert any("llm_error" in e for e in result.metadata.errors)


# --- contracts and evidence -----------------------------------------------------------------------------------
async def test_an_invented_evidence_id_is_rejected_then_corrected():
    def invented(messages):
        out = submit_pool(messages)
        out["findings"][0]["evidence_ids"] = ["lg-0123456789"]
        out["findings"][0]["observations"][0]["evidence_id"] = "lg-0123456789"
        return out

    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(invented),
                                               tool_call("get_log_signatures", {}), submit(submit_pool)])
    first = validate_logs_findings(runs[0].output, ctx.ledger, runs[0].evidence_ids)
    assert "unknown_evidence" in {i.code for i in first.issues}
    assert "unknown_evidence" in runs[1].transcript[1]["content"]          # feedback to the corrective run
    assert "lg-0123456789" in runs[1].transcript[1]["content"]             # its previous submission
    assert result.metadata.outcome == "validated" and result.metadata.attempts == 2


@pytest.mark.parametrize("mutate,code", [
    (lambda f: f["observations"][0].update(incident_count=f["observations"][0]["incident_count"] + 1),
     "observation_mismatch"),
    (lambda f: f["observations"][0].update(baseline_count=7), "observation_mismatch"),
    (lambda f: f["observations"][0].update(change="UP"), "observation_mismatch"),
    (lambda f: f["observations"][0]["labels"].update(event="db_pool_released"), "observation_not_in_evidence"),
    (lambda f: f.update(evidence_ids=["lg-ffffffffff"]), "observation_not_cited"),
    (lambda f: f.update(description="The query SELECT * FROM orders WHERE id = 1 was slow."), "raw_sql"),
    (lambda f: f.update(period={"start": (START - timedelta(hours=2)).isoformat(), "end": END.isoformat()}),
     "period_out_of_range"),
])
async def test_the_validator_checks_every_claim_against_the_ledger(mutate, code):
    def build(messages):
        out = submit_pool(messages)
        mutate(out["findings"][0])
        return out
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)])
    assert code in {i.code for i in result.validation.issues if i.severity == "error"}
    assert result.metadata.outcome == "unvalidated"


async def test_other_sources_and_other_agents_evidence_cannot_be_cited():
    from tests.fakes import FakePrometheus, make_ctx
    from sre_agents.tools.prometheus.tools import GoldenSignalsTool, ServiceArgs
    ledger = EvidenceLedger()
    pctx = make_ctx(FakePrometheus())
    pctx = ToolContext(window=WINDOW, ledger=ledger, sources=pctx.sources)
    prom_id = (await GoldenSignalsTool().run(ServiceArgs(service="order-service"), pctx)).evidence_ids[0]
    other = ctx_for(FakeLoki().transport(), ledger)                 # an earlier, other Loki reader
    from sre_agents.tools.loki.tools import LogSamplesTool, SignatureArgs
    other_id = (await LogSamplesTool().run(SignatureArgs(service="api-gateway", event="upstream_retry"),
                                           other)).evidence_ids[0]

    def build(messages):
        out = submit_pool(messages)
        out["findings"][0]["evidence_ids"].append(other_id)
        return out
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)],
                                               ledger=ledger)
    assert "not_this_investigation" in {i.code for i in result.validation.issues}
    # a Prometheus id is refused by the contract itself (lg- ids only), before the validator
    def with_prom(messages):
        out = submit_pool(messages)
        out["findings"][0]["evidence_ids"].append(prom_id)
        return out
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(with_prom),
                                               submit(with_prom)], ledger=ledger)
    assert prom_id.startswith("ev-") and runs[0].status == "invalid_output" and result.output is None
    assert "invalid_output" in [v.rule for v in runs[0].violations]


async def test_conclusions_name_real_findings_and_causal_claims_are_flagged():
    def build(messages):
        out = submit_pool(messages)
        out["summary"] = "The root cause is the database."
        out["conclusion"] = {"most_significant": ["f9"], "hypotheses": [
            {"statement": "The pool may be too small for the load.", "supporting_finding_ids": ["f1", "f7"]}]}
        return out
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)])
    codes = {(i.severity, i.code) for i in result.validation.issues}
    assert ("error", "unknown_finding") in codes and ("warning", "causal_claim") in codes


def test_the_output_contract_is_strict():
    ok = {"status": "no_anomaly", "summary": "nothing unusual"}
    LogsAnalysisOutput.model_validate(ok)
    f = {"id": "f1", "title": "pool timeouts", "description": "ten lines of timeouts", "service": "order-service",
         "anomaly_type": "resource_saturation", "evidence_ids": ["lg-0123456789"], "confidence": 0.5,
         "justification": "seen in the overview"}
    for bad in ({**ok, "root_cause": "db"}, {**ok, "findings": [f]}, {"status": "anomaly_found", "summary": "xxxxx"},
                {"status": "anomaly_found", "summary": "xxxxx", "findings": [f, f]},
                {"status": "anomaly_found", "summary": "xxxxx", "findings": [{**f, "evidence_ids": ["ev-0123456789"]}]},
                {"status": "anomaly_found", "summary": "xxxxx", "findings": [{**f, "service": "incident-simulator"}]},
                {"status": "anomaly_found", "summary": "xxxxx", "findings": [{**f, "confidence": 1.5}]},
                {**ok, "status": "fixed"}):
        with pytest.raises(ValidationError):
            LogsAnalysisOutput.model_validate(bad)
    assert OUTPUT_MODELS["LogsAnalysisOutput"] is LogsAnalysisOutput


async def test_the_result_round_trips_through_the_report_contracts():
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(submit_pool)])
    r = AgentResult.model_validate_json(runs[0].model_dump_json())
    assert type(r.output) is LogsAnalysisOutput and r.output_model == "LogsAnalysisOutput"
    a = AgentFindings.model_validate_json(AgentFindings(agent="logs_analysis", findings=result.output,
                                                        validation=result.validation).model_dump_json())
    assert a.findings == result.output
    from sre_agents.contracts.logs_result import LogsInvestigationResult
    assert LogsInvestigationResult.model_validate_json(result.model_dump_json()) == result


async def test_ids_are_stable_and_every_record_keeps_its_provenance():
    ids = []
    for _ in range(2):
        result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(submit_pool)])
        ids.append(result.evidence_ids)
        for e in ctx.ledger.all():
            assert e.logql and e.query_id.startswith("logs.") and e.window == WINDOW and e.raw_sha256
            assert e.baseline_window == WINDOW.baseline()
    assert ids[0] == ids[1]


async def test_nothing_denied_reaches_the_model_on_an_adversarial_corpus():
    steps = [tool_call("get_log_signatures", {}),
             tool_call("get_log_signature_detail", {"service": "order-service", "event": "request_failed"}),
             tool_call("get_log_samples", {"service": "order-service", "event": "db_query_failed"}),
             tool_call("get_log_samples", {"service": "api-gateway", "event": "dependency_failed"}),
             tool_call("get_request_logs", {"request_id": RID}),
             tool_call("get_trace_logs", {"trace_id": "0bc49c1924c98abdfaa37f59a23e5a31"}),
             tool_call("get_database_logs", {}), submit(submit_pool)]
    result, runs, ctx, llm = await investigate(steps, transport=FakeLoki(adversarial_corpus()).transport(),
                                               budget=Budget(max_tool_calls=10, max_llm_calls=12))
    text = all_text(runs).lower() + json.dumps([e.model_dump(mode="json") for e in ctx.ledger.all()]).lower()
    for marker in LEAKS:
        assert marker.lower() not in text, marker
    assert result.metadata.tool_calls == 7 and result.metadata.outcome == "validated"


# --- deterministic offline provider -----------------------------------------------------------------------------
async def test_the_offline_logs_provider_is_a_validated_deterministic_reference():
    agent = LogsAnalysisAgent(AgentRuntime(OfflineLogsLLM(), build_registry()))
    result, runs = await run_logs_investigation(agent, ctx_for(FakeLoki().transport()), "0" * 32, INCIDENT, WINDOW)
    assert result.metadata.outcome == "validated" and result.output.status == "anomaly_found"
    assert {o.labels["event"] for f in result.output.findings for o in f.observations} >= {"db_pool_acquire_timeout"}
    down = LogsAnalysisAgent(AgentRuntime(OfflineLogsLLM(), build_registry()))
    result, runs = await run_logs_investigation(down, ctx_for(httpx.MockTransport(_down)), "0" * 32, INCIDENT, WINDOW)
    assert result.output.status == "insufficient_data" and result.metadata.outcome == "validated"


# --- schema shown to the model (found by the live evaluation: "title" was stripped) ---------------------------
def _required_are_properties(node, path="$"):
    if isinstance(node, dict):
        if "required" in node and isinstance(node.get("properties"), dict):
            missing = set(node["required"]) - set(node["properties"])
            assert not missing, f"{path}: required but not described: {missing}"
        for k, v in node.items():
            _required_are_properties(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _required_are_properties(v, f"{path}[{i}]")


@pytest.mark.parametrize("name", sorted(OUTPUT_MODELS))
def test_every_required_field_is_described_in_the_schemas_the_model_sees(name):
    from sre_agents.tools.base import inline_schema, strict_schema
    for schema in (inline_schema(OUTPUT_MODELS[name]), strict_schema(OUTPUT_MODELS[name])):
        _required_are_properties(schema)
    assert "title" not in inline_schema(OUTPUT_MODELS[name])          # the annotation is still dropped


def test_the_finding_title_property_reaches_the_model():
    from sre_agents.tools.base import inline_schema
    item = inline_schema(LogsAnalysisOutput)["properties"]["findings"]["items"]
    assert "title" in item["properties"] and "title" in item["required"]
    for t in build_registry().resolve(ALLOWED_TOOLS, PERMISSIONS).values():
        _required_are_properties(t.spec().parameters)


# --- deep-dive records and contrast claims ----------------------------------------------------------------------
def _detail_ids(messages):
    res = next(r for r in tool_results(messages) if r["tool"] == "get_log_signature_detail")
    return {e["query"]: e for e in res["evidence"]}


def _pool_detail_steps(build):
    return [tool_call("get_log_signatures", {}),
            tool_call("get_log_signature_detail", {"service": "order-service", "event": "db_pool_acquire_timeout",
                                                   "level": "ERROR"}), submit(build)]


async def test_a_timeline_can_be_cited_with_its_own_totals():
    def build(messages):
        tl = _detail_ids(messages)["logs.signature_timeline"]
        sm = _detail_ids(messages)["logs.signature_samples"]
        out = submit_pool(messages)
        out["findings"][0]["evidence_ids"] += [tl["evidence_id"], sm["evidence_id"]]
        out["findings"][0]["observations"].append(
            {"evidence_id": tl["evidence_id"],
             "labels": {"service": "order-service", "event": "db_pool_acquire_timeout", "level": "ERROR"},
             "incident_count": tl["incident_lines"], "baseline_count": tl["baseline_lines"]})
        out["findings"][0]["observations"].append({"evidence_id": sm["evidence_id"]})
        return out
    result, runs, ctx, llm = await investigate(_pool_detail_steps(build))
    assert result.metadata.outcome == "validated", result.validation


@pytest.mark.parametrize("mutate,code", [
    (lambda tl, sm: {"evidence_id": tl["evidence_id"],
                     "labels": {"service": "order-service", "event": "http_request"}}, "observation_not_in_evidence"),
    (lambda tl, sm: {"evidence_id": tl["evidence_id"], "incident_count": tl["incident_lines"] + 5},
     "observation_mismatch"),
    (lambda tl, sm: {"evidence_id": sm["evidence_id"], "incident_count": 3}, "observation_mismatch"),
])
async def test_deep_dive_citations_are_checked_too(mutate, code):
    def build(messages):
        d = _detail_ids(messages)
        obs = mutate(d["logs.signature_timeline"], d["logs.signature_samples"])
        out = submit_pool(messages)
        out["findings"][0]["evidence_ids"].append(obs["evidence_id"])
        out["findings"][0]["observations"].append(obs)
        return out
    result, runs, ctx, llm = await investigate([*_pool_detail_steps(build), *_pool_detail_steps(build)])
    assert code in {i.code for i in result.validation.issues if i.severity == "error"}


@pytest.mark.parametrize("text,flagged", [
    ("Many slow SELECT statements from order-service during the window.", False),
    ("SELECT statements from the orders table were slow.", False),
    ("Update the pool size; delete from the backlog later.", False),
    ("The query SELECT id, name FROM products WHERE id = 3 was slow.", True),
    ("statement: INSERT INTO orders (id) VALUES (1)", True),
    ("UPDATE orders SET status = 'x'", True),
    ("filter where id = $1", True),
    ("calls pg_sleep(2)", True),
])
def test_raw_sql_detection_ignores_prose(text, flagged):
    from sre_agents.agents.logs_analysis.validation import RAW_SQL
    assert bool(RAW_SQL.search(text)) is flagged


async def test_the_correction_hint_names_the_record_that_has_the_row():
    def wrong_id(messages):
        rows = overview_rows(messages)
        other = next(e for e, r in rows if r["service"] == "api-gateway")
        out = submit_pool(messages)
        out["findings"][0]["evidence_ids"] = [other]
        out["findings"][0]["observations"][0]["evidence_id"] = other
        return out
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(wrong_id),
                                               submit(submit_pool)])
    first = validate_logs_findings(runs[0].output, ctx.ledger, result.evidence_ids)
    right = pool_row(llm.calls[1].messages)[0]
    assert any(f"this row is in {right}" in i.message for i in first.issues)


# === consolidation: findings are CHANGES (contrast re-computed), persistent issues, Loki failures ===========
def _rows(messages, **match):
    return [(e, r) for e, r in overview_rows(messages) if all(r.get(k) == v for k, v in match.items())]


def _verdict(runs, ctx, i=0, **kw):
    return validate_logs_findings(runs[i].output, ctx.ledger, runs[i].evidence_ids, **kw)


def _codes(verdict, severity="error"):
    return {x.code for x in verdict.issues if x.severity == severity}


@pytest.mark.parametrize("anomaly_type", ["resource_saturation", "dependency_failure", "latency", "database",
                                          "new_error", "error_increase", "restart", "lock_wait"])
async def test_a_none_contrast_never_supports_a_finding_whatever_its_type(anomaly_type):
    def build(messages):
        eid, row = _rows(messages, event="request_failed")[0]
        assert row["change"] == "none"                 # 1 line: no demonstrated change
        return {"status": "anomaly_found", "summary": "one failed request",
                "findings": [finding(eid, row, anomaly_type=anomaly_type)]}
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)])
    assert "change_not_demonstrated" in _codes(result.validation)
    assert result.metadata.outcome == "unvalidated"


async def test_switching_the_category_does_not_get_around_the_validator():
    def as_type(t):
        def build(messages):
            eid, row = _rows(messages, event="request_failed")[0]
            return {"status": "anomaly_found", "summary": "one failed request",
                    "findings": [finding(eid, row, anomaly_type=t)]}
        return build
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(as_type("new_error")),
                                               *RETRY(as_type("resource_saturation"))])
    assert "change_not_demonstrated" in _codes(_verdict(runs, ctx, 0))
    assert "change_not_demonstrated" in _codes(result.validation) and result.metadata.attempts == 2
    feedback = runs[1].transcript[1]["content"]
    assert "Do not keep a rejected finding under another anomaly_type" in feedback
    assert "every type needs a verified change" in feedback


async def test_an_independent_verified_change_supports_the_finding():
    """A dependency failure whose own row shows no change is supported by a NEW row of another record (the
    pool timeouts): an explicitly cited, re-computed quantitative observation."""
    def build(messages):
        weak_eid, weak = _rows(messages, event="request_failed")[0]
        pool_eid, pool = pool_row(messages)
        f = finding(weak_eid, weak, anomaly_type="dependency_failure")
        f["evidence_ids"] = sorted({weak_eid, pool_eid})
        f["observations"].append(finding(pool_eid, pool)["observations"][0])
        return {"status": "anomaly_found", "summary": "pool timeouts and failed requests",
                "findings": [f, *other_findings(messages, {"db_pool_acquire_timeout"})]}
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build)])
    assert "change_not_demonstrated" not in _codes(result.validation)
    assert result.metadata.outcome in ("validated", "validated_with_warnings"), result.validation


async def test_samples_alone_never_demonstrate_a_change():
    def build(messages):
        sm = _detail_ids(messages)["logs.signature_samples"]
        return {"status": "anomaly_found", "summary": "pool timeouts seen in samples",
                "findings": [{"id": "f1", "title": "pool timeouts", "service": "order-service",
                              "description": "entries show pool acquisition timeouts",
                              "anomaly_type": "resource_saturation", "evidence_ids": [sm["evidence_id"]],
                              "confidence": 0.5, "justification": "samples only",
                              "observations": [{"evidence_id": sm["evidence_id"]}]}]}
    result, runs, ctx, llm = await investigate([*_pool_detail_steps(build), *_pool_detail_steps(build)])
    assert "change_not_demonstrated" in _codes(result.validation)


def _gone_corpus():
    from tests.loki_fakes import app
    return [app(16 + i * 0.5, "payment-service", "provider_heartbeat", "INFO") for i in range(20)] + \
        [app(1, "order-service", "http_request", "INFO", status_code="200")]


@pytest.mark.parametrize("anomaly_type,ok", [("event_disappeared", True), ("error_decrease", True),
                                             ("behaviour_change", True), ("new_error", False),
                                             ("resource_saturation", False)])
async def test_a_disappearance_needs_a_falling_type(anomaly_type, ok):
    def build(messages):
        eid, row = _rows(messages, event="provider_heartbeat")[0]
        assert row["change"] == "GONE"
        return {"status": "anomaly_found", "summary": "heartbeat gone",
                "findings": [finding(eid, row, anomaly_type=anomaly_type)]}
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)],
                                               transport=FakeLoki(_gone_corpus()).transport())
    assert ("change_not_demonstrated" in _codes(result.validation)) is not ok


def test_the_prompt_examples_are_what_the_tool_computes():
    from sre_agents.agents.logs_analysis.prompts import SYSTEM_PROMPT
    from sre_agents.tools.loki.tools import contrast
    for (i, b), cls in {(37, 0): "NEW", (64, 3): "UP", (9, 0): "none", (2, 1): "none", (120, 110): "none",
                        (0, 40): "GONE", (15, 60): "DOWN", (11, 0): "NEW", (10, 0): "none"}.items():
        assert contrast(i, b)[0] == cls, (i, b)
    for text in ("37 vs 0, change NEW", "64 vs 3, change UP", "9 vs 0, change none", "2 vs 1, change none",
                 "120 vs 110, change none", "0 vs 40, change GONE", "15 vs 60, change DOWN", "at least 11 lines"):
        assert text in SYSTEM_PROMPT


# --- persistent issues (option B): 15-min fake window -> persistent minimum 15 lines, must report 150 --------
def _both_windows(n_inc, n_base, event="db_pool_acquire_timeout", service="order-service", level="ERROR"):
    from tests.loki_fakes import app
    return ([app(0.05 + i * 14.8 / max(n_inc, 1), service, event, level) for i in range(n_inc)]
            + [app(15.05 + i * 14.8 / max(n_base, 1), service, event, level) for i in range(n_base)]
            + [app(1, s, "http_request", "INFO", status_code="200") for s in
               ("api-gateway", "order-service", "payment-service", "inventory-service")])


def persistent_issue(eid, row, pid="p1", **over):
    labels = {k: str(v) for k, v in row.items() if k not in ROW_NUMBERS}
    p = {"id": pid, "title": f"{row['event']} in both windows", "service": row["service"],
         "description": f"{row['incident']} lines now and {row['baseline']} before.", "evidence_ids": [eid],
         "confidence": 0.7, "observations": [{"evidence_id": eid, "labels": labels, "incident_count": row["incident"],
                                              "baseline_count": row["baseline"], "change": row["change"]}]}
    p.update(over)
    return p


def _persistent_output(status="no_anomaly", **over):
    def build(messages):
        eid, row = pool_row(messages)
        out = {"status": status, "summary": "no new anomaly; pool timeouts already present before the window",
               "persistent_issues": [persistent_issue(eid, row)], "baseline_assessment": "degraded"}
        out.update(over)
        return out
    return build


async def test_a_persistent_issue_does_not_prevent_no_anomaly():
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(_persistent_output())],
                                               transport=FakeLoki(_both_windows(30, 28)).transport())
    assert result.metadata.outcome == "validated", result.validation
    assert result.output.status == "no_anomaly" and result.output.baseline_assessment == "degraded"
    assert not result.output.findings and len(result.output.persistent_issues) == 1


@pytest.mark.parametrize("n_inc,n_base,code", [
    (12, 12, "persistent_below_minimum"),     # under 15 lines per window
    (30, 0, "persistent_is_a_change"),        # absent from the baseline: NEW, a change, not persistent
    (40, 3, "persistent_is_a_change"),        # both windows have it but it is UP: a finding
])
async def test_a_persistent_issue_needs_its_minimum_in_both_windows(n_inc, n_base, code):
    build = _persistent_output("anomaly_found" if code == "persistent_is_a_change" else "no_anomaly")

    def with_finding(messages):
        out = build(messages)
        if out["status"] == "anomaly_found":
            eid, row = pool_row(messages)
            out["findings"] = [finding(eid, row, anomaly_type="error_increase")]
        return out
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(with_finding),
                                               *RETRY(with_finding)],
                                               transport=FakeLoki(_both_windows(n_inc, n_base)).transport())
    assert code in _codes(result.validation)


async def test_massive_errors_in_both_windows_must_be_reported_as_persistent():
    def silent(messages):
        return {"status": "no_anomaly", "summary": "no change", "baseline_assessment": "unknown"}
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(silent),
                                               *RETRY(_persistent_output())],
                                               transport=FakeLoki(_both_windows(160, 155)).transport())
    first = _codes(_verdict(runs, ctx, 0))
    assert {"persistent_issue_unreported", "baseline_assessment_contradicted"} <= first
    assert result.metadata.outcome == "validated" and result.output.status == "no_anomaly"


async def test_a_persistent_issue_needs_both_counts():
    def build(messages):
        out = _persistent_output()(messages)
        out["persistent_issues"][0]["observations"][0]["baseline_count"] = None
        return out
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)],
                                               transport=FakeLoki(_both_windows(30, 28)).transport())
    assert "persistent_counts_missing" in _codes(result.validation)


def test_the_contract_ties_persistent_issues_to_a_degraded_baseline():
    obs = {"evidence_id": "lg-0123456789", "labels": {"service": "order-service"}, "incident_count": 20,
           "baseline_count": 20}
    p = {"id": "p1", "title": "x in both windows", "description": "present before and during", "service":
         "order-service", "observations": [obs], "evidence_ids": ["lg-0123456789"], "confidence": 0.5}
    with pytest.raises(ValueError, match="degraded"):
        LogsAnalysisOutput.model_validate({"status": "no_anomaly", "summary": "nothing new",
                                           "persistent_issues": [p], "baseline_assessment": "healthy"})
    with pytest.raises(ValueError, match="insufficient_data"):
        LogsAnalysisOutput.model_validate({"status": "insufficient_data", "summary": "no logs",
                                           "persistent_issues": [p], "baseline_assessment": "degraded"})
    with pytest.raises(ValueError):
        LogsAnalysisOutput.model_validate({"status": "anomaly_found", "summary": "old type", "findings": [{
            "id": "f1", "title": "old type", "description": "persistent_error is gone", "service": "order-service",
            "anomaly_type": "persistent_error", "evidence_ids": ["lg-0123456789"], "confidence": 0.5,
            "justification": "removed from the anomaly types"}]})
    calm = LogsAnalysisOutput.model_validate({"status": "no_anomaly", "summary": "nothing new"})
    assert calm.baseline_assessment == "unknown" and calm.persistent_issues == []


@pytest.mark.parametrize("n_inc,n_base,failing,code", [
    (0, 30, None, "baseline_assessment_contradicted"),             # the baseline had 30 ERROR lines
    (1, 1, "inventory-service", "baseline_assessment_unsupported"),  # one overview failed
])
async def test_a_healthy_baseline_must_be_supported(n_inc, n_base, failing, code):
    fake = FakeLoki(_both_windows(n_inc, n_base))
    transport = _failing_service(fake, failing) if failing else fake.transport()

    def build(messages):
        failed = insufficient(messages)["limitations"]["failed_queries"]
        return {"status": "inconclusive" if failed else "no_anomaly", "summary": "nothing new",
                "baseline_assessment": "healthy",
                "limitations": {"failed_queries": failed,
                                "unavailable_sources": ["inventory-service logs"] if failed else []}}
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)],
                                               transport=transport)
    assert code in _codes(result.validation)


async def test_persistence_thresholds_are_configurable_and_shown_to_the_model():
    from sre_agents.agents.logs_analysis.validation import PersistenceThresholds
    llm = ScriptedLLM([tool_call("get_log_signatures", {}), submit(_persistent_output())])
    agent = LogsAnalysisAgent(AgentRuntime(llm, build_registry()), None,
                              PersistenceThresholds(min_lines=5, min_per_min=0.1, required_per_min=1.0))
    ctx = ctx_for(FakeLoki(_both_windows(7, 7)).transport())
    result, runs = await run_logs_investigation(agent, ctx, "0" * 32, INCIDENT, WINDOW)
    assert result.metadata.outcome == "validated", result.validation      # 7 vs 7 is enough with these values
    user = runs[0].transcript[1]["content"]
    assert "signatures with >= 5 lines in EACH window" in user and "must_report from 15 lines" in user
    steps = [tool_call("get_log_signatures", {}), submit(_persistent_output()), *RETRY(_persistent_output())]
    default, _ = await run_logs_investigation(agent_with(steps)[0], ctx_for(FakeLoki(_both_windows(7, 7)).transport()),
                                              "0" * 32, INCIDENT, WINDOW)
    assert "persistent_below_minimum" in _codes(default.validation)


# --- Loki failures: the model must acknowledge them; the harness records them whatever the model says --------
def _failing_service(fake: FakeLoki, service: str) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if f'service_name="{service}"' in request.url.params.get("query", ""):
            return httpx.Response(500, text="internal")
        return fake.handler(request)
    return httpx.MockTransport(handler)


async def test_no_anomaly_needs_the_overview_of_every_service():
    def calm(messages):
        return {"status": "no_anomaly", "summary": "nothing new",
                "limitations": insufficient(messages)["limitations"]}

    def honest(messages):
        return {"status": "inconclusive", "summary": "inventory-service could not be read",
                "limitations": {**insufficient(messages)["limitations"],
                                "unavailable_sources": ["inventory-service application logs"]}}
    fake = FakeLoki(_both_windows(1, 1))
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(calm), *RETRY(honest)],
                                               transport=_failing_service(fake, "inventory-service"))
    assert "no_anomaly_incomplete_overview" in _codes(_verdict(runs, ctx, 0))
    assert result.metadata.outcome == "validated" and result.output.status == "inconclusive"
    assert result.metadata.overview_services_failed == ["inventory-service"]
    assert "inventory-service" not in result.metadata.overview_services_ok
    assert {e.service for e in result.metadata.source_errors} == {"inventory-service"}


async def test_failures_must_be_acknowledged_in_the_limitations():
    def silent(messages):
        return {"status": "insufficient_data", "summary": "the logs could not be read"}
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(silent),
                                               *RETRY(insufficient)], transport=httpx.MockTransport(_down))
    assert "failures_not_acknowledged" in _codes(_verdict(runs, ctx, 0))
    assert result.metadata.outcome == "validated"


async def test_the_harness_records_failures_even_when_the_model_lists_none():
    def vague(messages):        # acknowledges missing data but lists no id: accepted with a warning
        return {"status": "insufficient_data", "summary": "the logs could not be read",
                "limitations": {"unavailable_sources": ["Loki"]}}
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(vague)],
                                               transport=httpx.MockTransport(_down))
    assert result.metadata.outcome == "validated_with_warnings"
    assert "failed_query_unreported" in _codes(result.validation, "warning")
    errs = result.metadata.source_errors
    assert len(errs) == 4 and {e.service for e in errs} == {"api-gateway", "order-service", "payment-service",
                                                            "inventory-service"}
    assert all(e.source == "loki" and "unreachable" in e.error for e in errs)
    assert [e.evidence_id for e in errs] == result.metadata.failed_evidence_ids
    assert result.metadata.overview_services_ok == []


async def test_a_failed_record_says_so_where_the_model_reads():
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(insufficient)],
                                               transport=_failing_service(FakeLoki(), "payment-service"))
    res = tool_results(llm.calls[1].messages)[-1]
    bad = [e for e in res["evidence"] if e["status"] == "error"]
    assert res["status"] == "ok" and res["failed_queries"] == [e["evidence_id"] for e in bad] and len(bad) == 1
    assert bad[0]["incident_lines"] is None and bad[0]["baseline_lines"] is None
    assert all(e["incident_lines"] is not None for e in res["evidence"] if e["status"] == "ok")


async def test_a_failure_of_an_earlier_attempt_is_not_held_against_the_final_one():
    fake = FakeLoki()
    calls = {"n": 0}
    db_marker = '|= " app="'

    def flaky(request: httpx.Request) -> httpx.Response:       # the database query fails only the first time
        if db_marker in request.url.params.get("query", ""):
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(500, text="internal")
        return fake.handler(request)

    def bad(messages):
        out = submit_pool(messages)
        out["findings"][0]["observations"][0]["incident_count"] += 1          # wrong number: rejected
        out["limitations"] = insufficient(messages)["limitations"]
        return out
    result, runs, ctx, llm = await investigate(
        [tool_call("get_log_signatures", {}), tool_call("get_database_logs", {}), submit(bad),
         tool_call("get_log_signatures", {}), submit(submit_pool)], transport=httpx.MockTransport(flaky))
    assert result.metadata.attempts == 2 and result.metadata.outcome == "validated"
    assert not {i.code for i in result.validation.issues} & {"failed_query_unreported", "failures_not_acknowledged"}
    assert len(result.metadata.source_errors) == 1          # still recorded by the harness


async def test_steady_warnings_are_never_a_persistent_issue():
    """Frequent WARNINGs in both windows (e.g. business conflicts) are normal behaviour, not a degraded baseline."""
    def build(messages):
        eid, row = _rows(messages, event="checkout_rejected")[0]
        assert row["level"] == "WARNING" and row["incident"] >= 15 and row["baseline"] >= 15
        return {"status": "no_anomaly", "summary": "frequent rejected checkouts in both windows",
                "persistent_issues": [persistent_issue(eid, row)], "baseline_assessment": "degraded"}
    corpus = _both_windows(25, 25, event="checkout_rejected", level="WARNING")
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)],
                                               transport=FakeLoki(corpus).transport())
    assert "persistent_below_minimum" in _codes(result.validation)


async def test_hypotheses_may_refer_to_existing_persistent_issues_only():
    def build(pids):
        def b(messages):
            out = _persistent_output()(messages)
            out["conclusion"] = {"most_significant": ["p1"],
                                 "hypotheses": [{"statement": "the pool was already saturated before the window",
                                                 "supporting_finding_ids": pids}]}
            return out
        return b
    ok, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build(["p1"]))],
                                           transport=FakeLoki(_both_windows(30, 28)).transport())
    assert ok.metadata.outcome == "validated", ok.validation
    bad, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build(["p9"])),
                                            *RETRY(build(["p9"]))],
                                            transport=FakeLoki(_both_windows(30, 28)).transport())
    assert "unknown_finding" in _codes(bad.validation)


async def test_a_service_that_logged_nothing_is_read_not_unavailable():
    from tests.loki_fakes import app
    corpus = [app(1 + i, s, "http_request", "INFO", status_code="200") for i in range(3)
              for s in ("api-gateway", "order-service", "inventory-service")]         # payment-service: no line
    calm = submit(lambda m: {"status": "no_anomaly", "summary": "nothing new", "baseline_assessment": "healthy"})
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), calm],
                                               transport=FakeLoki(corpus).transport())
    statuses = {e.status for e in ctx.ledger.all() if e.query_id == "logs.signature_counts"}
    assert statuses == {"ok", "empty"}
    assert result.metadata.outcome == "validated", result.validation
    assert "payment-service" in result.metadata.overview_services_ok and not result.metadata.overview_services_failed
