"""Logs agent, corrective step: deduplication of Loki calls, system-computed persistent candidates, consistency
of the structured output (no network, no LLM: ``ScriptedLLM`` drives the harness)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from sre_agents.agents.logs_analysis import validate_logs_findings
from sre_agents.contracts.logs_findings import LogsAnalysisOutput
from sre_agents.llm.scripted import tool_call
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.persistence import (DEFAULT_THRESHOLDS, PersistenceThresholds, all_candidates,
                                               candidate_id)
from sre_eval.logs_eval import redundant_calls
from tests.loki_fakes import FakeLoki, app
from tests.unit.test_logs_agent import (
    INCIDENT, RETRY, WINDOW, _both_windows, _codes, agent_with, ctx_for, investigate, run_logs_investigation, submit,
)


def _results(messages) -> list[dict]:
    """Tool results of ChatMessage objects (inside the agent) or of transcript dicts (after the run)."""
    out = []
    for m in messages:
        role, content = (m.get("role"), m.get("content")) if isinstance(m, dict) else (m.role, m.content)
        if role == "tool" and content:
            out.append(json.loads(content))
    return out


def _transcript(runs, attempt: int = 0) -> list[dict]:
    return _results(runs[attempt].transcript)


def _candidates_seen(messages) -> list[dict]:
    return [c for r in _results(messages) if r.get("tool") == "get_log_signatures"
            for c in (r.get("persistent_candidates") or {}).get("candidates", [])]


def _select(pick=None, service="order-service", **over):
    """A no_anomaly submission selecting candidates (all of ``service`` by default) - no numbers copied."""
    def build(messages):
        cands = [c for c in _candidates_seen(messages) if (pick or (lambda c: c["service"] == service))(c)]
        issue = {"id": "p1", "title": "errors present in both windows", "service": service,
                 "description": "the same error signature before and during the window",
                 "candidate_ids": [c["candidate_id"] for c in cands],
                 "evidence_ids": sorted({c["evidence_id"] for c in cands}), "confidence": 0.7}
        out = {"status": "no_anomaly", "summary": "no new anomaly; an older error persists",
               "persistent_issues": [issue], "baseline_assessment": "degraded"}
        out.update(over)
        return out
    return build


def _calm(**over):
    def build(messages):
        out = {"status": "no_anomaly", "summary": "nothing new in the logs", "baseline_assessment": "unknown"}
        out.update(over)
        return out
    return build


# --- 1. deduplication ------------------------------------------------------------------------------------
async def test_an_identical_query_in_the_same_attempt_is_answered_by_reference_without_querying_loki():
    fake = FakeLoki(_both_windows(30, 28))
    steps = [tool_call("get_log_signatures", {}), tool_call("get_log_signatures", {"service": "order-service"}),
             submit(_select())]
    result, runs, ctx, llm = await investigate(steps, transport=fake.transport())
    first, second = [r for r in _transcript(runs) if r.get("tool") == "get_log_signatures"]
    assert "evidence" not in second and second["already_returned"][0]["service"] == "order-service"
    assert "already returned" in second["note"] and "persistent_candidates" not in second
    assert second["already_returned"][0]["evidence_id"] in {e["evidence_id"] for e in first["evidence"]}
    counts = [r for r in fake.requests if r.url.path == "/loki/api/v1/query"]
    assert len(counts) == 8                     # 4 services x (incident + baseline): the second call queried nothing
    assert result.metadata.outcome == "validated", result.validation
    assert redundant_calls(runs) == 1           # still measured: the model asked again for what it had


async def test_different_queries_are_executed_normally():
    fake = FakeLoki(_both_windows(30, 28) + [app(2 + i / 10, "api-gateway", "upstream_retry", "WARNING",
                                                  target="order-service") for i in range(4)])
    steps = [tool_call("get_log_signatures", {}),
             tool_call("get_log_signature_detail", {"service": "order-service", "event": "db_pool_acquire_timeout",
                                                    "level": "ERROR"}),
             tool_call("get_log_signature_detail", {"service": "api-gateway", "event": "upstream_retry",
                                                    "level": "WARNING", "target": "order-service"}),
             submit(_select())]
    result, runs, ctx, llm = await investigate(steps, transport=fake.transport())
    details = [r for r in _transcript(runs) if r.get("tool") == "get_log_signature_detail"]
    assert all("evidence" in d and "already_returned" not in d for d in details)
    assert len({e["evidence_id"] for d in details for e in d["evidence"]}) == 4
    assert redundant_calls(runs) == 0


async def test_a_corrective_attempt_gets_the_content_again_from_the_ledger_with_its_provenance():
    fake = FakeLoki(_both_windows(30, 28))
    bad = _select(baseline_assessment="healthy", persistent_issues=[])          # contradicted: one retry
    steps = [tool_call("get_log_signatures", {}), submit(bad), *RETRY(_select())]
    result, runs, ctx, llm = await investigate(steps, transport=fake.transport())
    assert result.metadata.attempts == 2 and result.metadata.outcome == "validated", result.validation
    retry = _transcript(runs, 1)[0]
    assert "evidence" in retry and "already_returned" not in retry          # a new conversation: full content
    assert sorted(retry["reused_without_new_query"]) == sorted(e["evidence_id"] for e in retry["evidence"])
    assert len([r for r in fake.requests if r.url.path == "/loki/api/v1/query"]) == 8   # not re-queried
    assert result.metadata.loki_records_reused == 1
    ev = ctx.ledger.get(retry["evidence"][0]["evidence_id"])
    assert ev.tool == "get_log_signatures" and ev.raw_sha256 and ev.evidence_id in ctx.ledger.raw


async def test_nothing_is_reused_between_two_investigations():
    fake = FakeLoki(_both_windows(30, 28))
    for _ in range(2):
        agent, _ = agent_with([tool_call("get_log_signatures", {}), submit(_select())])
        await run_logs_investigation(agent, ctx_for(fake.transport()), "0" * 32, INCIDENT, WINDOW)
    assert len([r for r in fake.requests if r.url.path == "/loki/api/v1/query"]) == 16


async def test_a_failed_query_is_retried_not_reused():
    fake = FakeLoki(_both_windows(30, 28))
    state = {"fail": True}

    def handler(request):
        if state["fail"] and 'service_name="payment-service"' in request.url.params.get("query", ""):
            return httpx.Response(500, text="internal")
        return fake.handler(request)
    ctx = ctx_for(httpx.MockTransport(handler))
    from sre_agents.tools.loki.tools import LogSignaturesTool, SignaturesArgs
    tool = LogSignaturesTool()
    first = await tool.run(SignaturesArgs(service="payment-service"), ctx)
    assert first.content["failed_queries"] and ctx.ledger.get(first.evidence_ids[0]).status == "error"
    state["fail"] = False
    second = await tool.run(SignaturesArgs(service="payment-service"), ctx)
    assert "evidence" in second.content and "failed_queries" not in second.content
    assert ctx.ledger.get(second.evidence_ids[0]).status in ("ok", "empty")


# --- 2. persistent candidates ----------------------------------------------------------------------------
async def test_the_overview_returns_system_computed_candidates_and_a_selection_validates_without_numbers():
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(_select())],
                                               transport=FakeLoki(_both_windows(30, 28)).transport())
    view = next(r for r in _transcript(runs) if r.get("tool") == "get_log_signatures")["persistent_candidates"]
    assert view["min_lines_each_window"] == 15 and view["must_report_lines_each_window"] == 150
    [c] = view["candidates"]
    assert (c["service"], c["event"], c["incident"], c["baseline"], c["change"]) == (
        "order-service", "db_pool_acquire_timeout", 30, 28, "none")
    assert c["incident_per_min"] == 2.0 and c["must_report"] is False
    assert c["candidate_id"] == candidate_id(c["evidence_id"], {k: c[k] for k in ("service", "event", "level")})
    assert result.metadata.outcome == "validated", result.validation
    p = result.output.persistent_issues[0]
    assert p.candidate_ids == [c["candidate_id"]] and not p.observations and not result.output.findings


@pytest.mark.parametrize("corpus", [
    _both_windows(30, 28, level="WARNING"),                  # steady warnings are normal behaviour
    _both_windows(12, 12),                                   # below the persistent minimum (15 in 15 min)
    _both_windows(40, 0),                                    # NEW: a change, a finding, never persistent
    _both_windows(60, 4),                                    # UP: a change
], ids=["warning", "below_minimum", "new", "up"])
async def test_no_candidate_when_an_error_must_not_be_a_persistent_issue(corpus):
    ctx = ctx_for(FakeLoki(corpus).transport())
    from sre_agents.tools.loki.tools import LogSignaturesTool, SignaturesArgs
    out = await LogSignaturesTool().run(SignaturesArgs(), ctx)
    assert out.content["persistent_candidates"]["candidates"] == []
    assert all_candidates(ctx.ledger.of_source("loki")) == {}


async def test_an_invented_or_misattributed_candidate_is_rejected():
    fake = FakeLoki(_both_windows(30, 28))
    invented = _select(persistent_issues=[{"id": "p1", "title": "pool errors before", "service": "order-service",
                                           "description": "an older error in both windows",
                                           "candidate_ids": ["pc-00000000"], "evidence_ids": [], "confidence": 0.5}])

    def no_evidence(messages):
        out = _select()(messages)
        cited = out["persistent_issues"][0]["evidence_ids"]
        other = [x["evidence_id"] for r in _results(messages) if r.get("tool") == "get_log_signatures"
                 for x in r["evidence"] if x["evidence_id"] not in cited]
        out["persistent_issues"][0]["evidence_ids"] = other[:1]
        return out

    def other_service(messages):
        out = _select()(messages)
        out["persistent_issues"][0]["service"] = "payment-service"
        return out
    for build, code in ((no_evidence, "candidate_evidence_not_cited"), (other_service, "candidate_other_service")):
        result, *_ = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)],
                                       transport=fake.transport())
        assert code in _codes(result.validation)

    def invented_with_ids(messages):
        out = invented(messages)
        out["persistent_issues"][0]["evidence_ids"] = [_candidates_seen(messages)[0]["evidence_id"]]
        return out
    result, *_ = await investigate([tool_call("get_log_signatures", {}), submit(invented_with_ids),
                                    *RETRY(invented_with_ids)], transport=fake.transport())
    assert "unknown_candidate" in _codes(result.validation)


async def test_must_report_candidates_must_be_selected_and_are_never_findings():
    corpus = _both_windows(160, 155) + _both_windows(20, 18, event="background_job_failed")
    fake = FakeLoki(corpus)
    only_small = _select(pick=lambda c: c["event"] == "background_job_failed")
    result, *_ = await investigate([tool_call("get_log_signatures", {}), submit(only_small), *RETRY(only_small)],
                                   transport=fake.transport())
    assert "persistent_issue_unreported" in _codes(result.validation)
    msg = next(i.message for i in result.validation.issues if i.code == "persistent_issue_unreported")
    assert "pc-" in msg and "db_pool_acquire_timeout" in msg
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(_select())],
                                               transport=fake.transport())
    assert result.metadata.outcome == "validated", result.validation
    assert result.output.status == "no_anomaly" and not result.output.findings
    musts = [c for c in _candidates_seen(runs[0].transcript) if c["must_report"]]
    assert [c["event"] for c in musts] == ["db_pool_acquire_timeout"]


async def test_candidates_follow_the_configured_thresholds():
    from sre_agents.tools.base import LokiSource, ObservabilitySources, ToolContext
    from sre_agents.tools.loki.tools import LogSignaturesTool, SignaturesArgs
    base = ctx_for(FakeLoki(_both_windows(12, 12)).transport())
    loose = PersistenceThresholds(min_lines=5, min_per_min=0.1, required_per_min=0.5)
    src = base.sources.loki
    ctx = ToolContext(window=base.window, ledger=EvidenceLedger(),
                      sources=ObservabilitySources(loki=LokiSource(src.client, src.collector, loose)))
    out = await LogSignaturesTool().run(SignaturesArgs(), ctx)
    [c] = out.content["persistent_candidates"]["candidates"]
    assert c["must_report"] is True and DEFAULT_THRESHOLDS.eligible_lines(15) == 15


# --- pass4 (real capture, contaminated baseline) ---------------------------------------------------------
EVAL_DATA = Path(__file__).resolve().parents[2] / "eval-data"


def _pass4():
    from sre_eval.logs_eval import load_windows
    try:
        return next(w for w in load_windows(EVAL_DATA) if w.id == "pass4")
    except (FileNotFoundError, StopIteration):
        pytest.skip("pass4 capture not available (eval-data is not in the repository)")


async def test_pass4_candidates_and_the_reference_selection():
    from sre_agents.llm.offline_logs import OfflineLogsLLM
    from sre_eval.logs_eval import run_logs_trial
    rec, result, runs = await run_logs_trial(_pass4(), OfflineLogsLLM())
    assert result.metadata.outcome == "validated", result.validation
    assert result.output.status == "no_anomaly" and result.output.baseline_assessment == "degraded"
    assert not result.output.findings                                 # persistent problems are not findings
    cands = {c["candidate_id"]: c for r in runs for c in _candidates_seen(r.transcript)}
    musts = {(c["service"], c["event"], c.get("status")) for c in cands.values() if c["must_report"]}
    assert ("api-gateway", "http_request", "503") in musts
    assert ("order-service", "db_pool_acquire_timeout", None) in musts
    selected = {cid for p in result.output.persistent_issues for cid in p.candidate_ids}
    assert {c for c, v in cands.items() if v["must_report"]} <= selected
    assert rec["persistent_recall"] == 1.0 and rec["redundant_calls"] == 0


async def test_pass4_rejects_a_selection_that_forgets_the_gateway_503():
    from sre_agents.llm.scripted import ScriptedLLM
    from sre_eval.logs_eval import run_logs_trial

    def without_gateway(messages):
        cands = [c for c in _candidates_seen(messages) if c["service"] == "order-service"][:6]
        return {"status": "no_anomaly", "summary": "no new anomaly; order-service errors already present",
                "baseline_assessment": "degraded",
                "persistent_issues": [{"id": "p1", "title": "order-service errors in both windows",
                                       "service": "order-service", "description": "pool timeouts before and during",
                                       "candidate_ids": [c["candidate_id"] for c in cands],
                                       "evidence_ids": sorted({c["evidence_id"] for c in cands}),
                                       "confidence": 0.7}]}
    llm = ScriptedLLM([tool_call("get_log_signatures", {}), submit(without_gateway), *RETRY(without_gateway)])
    rec, result, runs = await run_logs_trial(_pass4(), llm)
    assert "persistent_issue_unreported" in _codes(result.validation)
    msg = next(i.message for i in result.validation.issues if i.code == "persistent_issue_unreported")
    assert "api-gateway|http_request|ERROR|status=503" in msg


# --- 3. consistency of the structured output -------------------------------------------------------------
def test_degraded_needs_persistent_issues_and_anomaly_found_needs_findings():
    with pytest.raises(ValidationError, match="degraded"):
        LogsAnalysisOutput.model_validate({"status": "no_anomaly", "summary": "nothing new",
                                           "baseline_assessment": "degraded"})
    with pytest.raises(ValidationError, match="at least one finding"):
        LogsAnalysisOutput.model_validate({"status": "anomaly_found", "summary": "errors before and during"})
    with pytest.raises(ValidationError, match="candidate_ids"):
        LogsAnalysisOutput.model_validate({
            "status": "no_anomaly", "summary": "x" * 10, "baseline_assessment": "degraded",
            "persistent_issues": [{"id": "p1", "title": "older errors", "service": "order-service",
                                   "description": "nothing selected", "evidence_ids": ["lg-0123456789"],
                                   "confidence": 0.5}]})


async def test_no_anomaly_is_rejected_when_the_overview_shows_a_new_error():
    result, *_ = await investigate([tool_call("get_log_signatures", {}), submit(_calm()), *RETRY(_calm())],
                                   transport=FakeLoki(_both_windows(40, 0)).transport())
    assert "no_anomaly_with_new_errors" in _codes(result.validation)


@pytest.mark.parametrize("summary,assessment,bad", [
    ("Nothing new. Baseline is assessed as healthy.", "unknown", True),
    ("Nothing new; healthy baseline.", "unknown", True),
    ("Nothing new; the baseline is not healthy enough to compare.", "unknown", False),
    ("Nothing new; the baseline is unknown.", "unknown", False),
])
async def test_the_summary_cannot_contradict_the_baseline_assessment(summary, assessment, bad):
    build = _calm(summary=summary, baseline_assessment=assessment)
    calm_corpus = [app(1 + i, s, "http_request", "INFO", status_code="200") for i in range(3)
                   for s in ("api-gateway", "order-service", "payment-service", "inventory-service")]
    result, runs, ctx, _ = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)],
                                             transport=FakeLoki(calm_corpus).transport())
    first = validate_logs_findings(runs[0].output, ctx.ledger, runs[0].evidence_ids)
    assert ("summary_contradicts_fields" in _codes(first)) is bad, first
    # since v7.1 the contradicting summary is replaced after the last attempt (flagged), never kept
    assert ("summary_replaced" in _codes(result.validation, "warning")) is bad, result.validation


async def test_the_summary_cannot_deny_listed_persistent_issues():
    build = _select(summary="No new anomaly and no persistent issues.")
    result, runs, ctx, _ = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)],
                                             transport=FakeLoki(_both_windows(30, 28)).transport())
    assert "summary_contradicts_fields" in _codes(validate_logs_findings(runs[0].output, ctx.ledger,
                                                                         runs[0].evidence_ids))
    assert "summary_replaced" in _codes(result.validation, "warning")
    assert "no persistent" not in result.output.summary and "1 persistent issue(s)" in result.output.summary


async def test_every_evidence_id_written_in_the_text_is_verified():
    def build(messages, extra):
        out = _select()(messages)
        out["conclusion"] = {"further_investigation": [extra(messages)]}
        return out
    real = lambda m: f"check {_candidates_seen(m)[0]['evidence_id']}"                     # noqa: E731
    for text, code in ((lambda m: "check lg-befb1cc48 later", "malformed_evidence_id"),
                       (lambda m: "check lg-0123456789 later", "unknown_evidence"), (real, None)):
        b = (lambda t: (lambda m: build(m, t)))(text)
        result, *_ = await investigate([tool_call("get_log_signatures", {}), submit(b), *RETRY(b)],
                                       transport=FakeLoki(_both_windows(30, 28)).transport())
        if code:
            assert code in _codes(result.validation)
        else:
            assert result.metadata.outcome == "validated", result.validation


async def test_an_unknown_id_in_failed_queries_is_an_error():
    build = _select(limitations={"failed_queries": ["lg-0123456789"]})
    result, *_ = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)],
                                   transport=FakeLoki(_both_windows(30, 28)).transport())
    assert "unknown_evidence" in _codes(result.validation)


async def test_the_headline_is_built_from_the_structured_fields_only():
    result, *_ = await investigate([tool_call("get_log_signatures", {}),
                                    submit(_select(summary="Everything is perfectly healthy and calm"))],
                                   transport=FakeLoki(_both_windows(30, 28)).transport())
    h = result.metadata.headline
    assert h.startswith("status=no_anomaly: 0 change finding(s), 1 persistent issue(s)")
    assert "baseline degraded" in h and "4 service(s)" in h and "healthy" not in h
