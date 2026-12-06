"""Regressions of the 2026-11-22 independent evaluation (NOT VALIDATED) and their fixes (prompt v7).

* E01: a NEW WARNING (event_processing_failed 47 vs 0) was left out with status no_anomaly and still validated
  -> severe changes (WARNING and above, NEW / UP) are computed by the system, listed to the model
  (``changes_to_report``) and required by the validator (``no_anomaly_with_new_errors`` /
  ``severe_change_unreported``).
* E01 (other trial): a valid NEW-WARNING finding was lost because ANOTHER finding was unsupported
  -> after the last attempt, unsupported findings are pruned if the rest passes the whole validation.
* Q02 / Q03: Loki answered with empty results and the output named the four services as unavailable sources
  -> ``unavailable_source_without_failure`` / ``unavailable_source_contradicted``.
* summaries saying the baseline is healthy while baseline_assessment is 'unknown' -> wider claim detection.
* investigations stopping at the overview -> deterministic ``suggested_calls`` (timeline, PostgreSQL).

ScriptedLLM only: these tests check the harness and the validator, not an LLM's reasoning.
"""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from sre_agents.agents.logs_analysis import validate_logs_findings
from sre_agents.agents.logs_analysis.validation import prune_unsupported
from sre_agents.contracts.logs_findings import LogsAnalysisOutput
from sre_agents.contracts.report import ValidationIssue, ValidationVerdict
from sre_agents.llm.scripted import tool_call
from tests.loki_fakes import FakeLoki, app
from tests.unit.test_logs_agent import (
    RETRY, _both_windows, _codes, _verdict, change_items, finding, insufficient, investigate, overview_rows, submit,
    tool_results,
)

EVAL_DATA = Path(__file__).resolve().parents[2] / "eval-data"
SERVICES = ("api-gateway", "order-service", "payment-service", "inventory-service")


def _corpus(*signatures: tuple[str, str, str, int, int]) -> list:
    """(service, event, level, incident lines, baseline lines) + calm INFO traffic of every service."""
    out = []
    for service, event, level, n_inc, n_base in signatures:
        out += [app(0.05 + i * 14.8 / max(n_inc, 1), service, event, level) for i in range(n_inc)]
        out += [app(15.05 + i * 14.8 / max(n_base, 1), service, event, level) for i in range(n_base)]
    out += [app(1 + k, s, "http_request", "INFO", status_code="200") for s in SERVICES for k in range(2)]
    out += [app(16 + k, s, "http_request", "INFO", status_code="200") for s in SERVICES for k in range(2)]
    return out


def _calm(messages):
    return {"status": "no_anomaly", "summary": "Nothing new in the logs. Baseline: unknown.",
            "baseline_assessment": "unknown"}


def _report_all(messages):
    """A complete answer: one finding per changes_to_report item, copied as is."""
    fs = []
    for i, item in enumerate(change_items(messages), 1):
        row = {**item["labels"], "incident": item["incident_count"], "baseline": item["baseline_count"],
               "change": item["change"]}
        fs.append(finding(item["evidence_id"], row, f"f{i}",
                          anomaly_type="new_error" if item["change"] == "NEW" else "error_increase"))
    return {"status": "anomaly_found", "summary": f"{len(fs)} finding(s). Baseline: unknown.", "findings": fs,
            "baseline_assessment": "unknown"}


async def _run(corpus, build, retry=None):
    steps = [tool_call("get_log_signatures", {}), submit(build), *RETRY(retry or build)]
    return await investigate(steps, transport=FakeLoki(corpus).transport())


# --- 1. severe changes: computed, shown, required ---------------------------------------------------------
@pytest.mark.parametrize("level,n_inc,n_base,change", [
    ("WARNING", 47, 0, "NEW"),          # the E01 pattern
    ("ERROR", 30, 0, "NEW"),
    ("WARNING", 60, 10, "UP"),
    ("ERROR", 80, 12, "UP"),
])
async def test_a_new_or_rising_warning_or_error_cannot_be_left_out(level, n_inc, n_base, change):
    corpus = _corpus(("inventory-service", "event_processing_failed", level, n_inc, n_base))
    result, runs, ctx, llm = await _run(corpus, _calm, _report_all)
    first = _verdict(runs, ctx, 0)
    assert "no_anomaly_with_new_errors" in _codes(first)
    msg = next(i.message for i in first.issues if i.code == "no_anomaly_with_new_errors")
    assert f"inventory-service event_processing_failed {level} {n_inc}v{n_base} lg-" in msg   # v7.3 format
    assert "never re-judge" in msg
    # the corrective run copies the tool's item: accepted, with the right contrast
    assert result.metadata.outcome == "validated", result.validation
    assert result.output.status == "anomaly_found"
    assert [o.change for o in result.output.findings[0].observations] == [change]


async def test_the_tool_lists_the_severe_changes_with_the_record_of_their_service():
    corpus = _corpus(("inventory-service", "event_processing_failed", "WARNING", 47, 0),
                     ("order-service", "job_failed", "ERROR", 12, 0),
                     ("order-service", "cache_refreshed", "INFO", 40, 0),             # INFO: context only
                     ("payment-service", "card_declined", "WARNING", 3, 0),           # 3 vs 0: no contrast
                     ("api-gateway", "upstream_retry", "WARNING", 0, 30))             # GONE: not required
    result, runs, ctx, llm = await _run(corpus, _report_all)
    body = next(r for r in tool_results(llm.calls[1].messages) if r["tool"] == "get_log_signatures")
    items = body["changes_to_report"]["items"]
    assert [(i["labels"]["service"], i["labels"]["event"], i["change"]) for i in items] == [
        ("order-service", "job_failed", "NEW"), ("inventory-service", "event_processing_failed", "NEW")]
    per_service = {ev["evidence_id"]: ev["signatures"][0]["service"] for ev in body["evidence"]
                   if ev["signatures"]}
    assert all(per_service[i["evidence_id"]] == i["labels"]["service"] for i in items)
    assert result.metadata.outcome == "validated", result.validation      # copying the items is enough
    calls = body["suggested_calls"]
    assert {"tool": "get_log_signature_detail",
            "arguments": {"service": "inventory-service", "event": "event_processing_failed",
                          "level": "WARNING"}} in calls
    assert {"tool": "get_database_logs", "arguments": {}} in calls        # an ERROR line in the window


async def test_no_database_hint_without_an_error_or_a_database_warning():
    corpus = _corpus(("order-service", "cache_refreshed", "INFO", 40, 0))
    result, runs, ctx, llm = await _run(corpus, _calm)
    body = tool_results(llm.calls[1].messages)[0]
    assert body["changes_to_report"]["items"] == [] and body["suggested_calls"] == []
    assert result.metadata.outcome == "validated", result.validation


@pytest.mark.parametrize("status", ["inconclusive", "anomaly_found"])
async def test_a_severe_change_is_required_whatever_the_status(status):
    corpus = _corpus(("inventory-service", "event_processing_failed", "WARNING", 47, 0),
                     ("order-service", "job_failed", "ERROR", 30, 0))

    def only_one(messages):
        out = _report_all(messages)
        out["findings"] = out["findings"][:1]
        out["status"] = status
        return out
    result, runs, ctx, llm = await _run(corpus, only_one)
    assert "severe_change_unreported" in _codes(result.validation)
    assert result.metadata.outcome == "unvalidated"


@pytest.mark.parametrize("sig,ok", [
    (("inventory-service", "event_processing_failed", "WARNING", 0, 45), True),    # GONE warning (E02): optional
    (("inventory-service", "event_processing_failed", "WARNING", 10, 60), True),   # DOWN
    (("order-service", "cache_refreshed", "INFO", 40, 0), True),                    # NEW INFO
    (("order-service", "job_failed", "ERROR", 9, 0), True),                         # weak: 9 vs 0 is not a change
    (("order-service", "job_failed", "ERROR", 40, 38), True),                       # chronic, stable
])
async def test_what_is_not_a_severe_rise_never_blocks_no_anomaly(sig, ok):
    result, runs, ctx, llm = await _run(_corpus(sig), _calm)
    assert (result.metadata.outcome in ("validated", "validated_with_warnings")) is ok, result.validation


async def test_a_chronic_error_is_a_persistent_issue_not_a_finding():
    corpus = _corpus(("order-service", "db_pool_acquire_timeout", "ERROR", 160, 155))

    def persistent(messages):
        body = next(r for r in tool_results(messages) if r["tool"] == "get_log_signatures")
        cands = body["persistent_candidates"]["candidates"]
        return {"status": "no_anomaly", "summary": "No new anomaly; 1 persistent issue. Baseline: degraded.",
                "baseline_assessment": "degraded",
                "persistent_issues": [{"id": "p1", "title": "pool timeouts in both windows",
                                       "description": "present before and during the window",
                                       "service": "order-service", "candidate_ids": [c["candidate_id"] for c in cands],
                                       "evidence_ids": sorted({c["evidence_id"] for c in cands}), "confidence": 0.7}]}
    result, runs, ctx, llm = await _run(corpus, persistent)
    assert result.metadata.outcome == "validated", result.validation
    assert not result.output.findings and result.output.baseline_assessment == "degraded"
    calm_result, *_ = await _run(corpus, _calm)
    assert "persistent_issue_unreported" in _codes(calm_result.validation)       # chronic AND massive: required


# --- 2. pruning keeps the supported findings ----------------------------------------------------------------
async def test_an_unsupported_finding_does_not_sink_a_supported_one():
    corpus = _corpus(("inventory-service", "event_processing_failed", "WARNING", 47, 0),
                     ("order-service", "job_failed", "ERROR", 9, 0))

    def with_weak(messages):
        out = _report_all(messages)
        eid, row = next((e, r) for e, r in overview_rows(messages) if r["event"] == "job_failed")
        out["findings"].append(finding(eid, row, "f2", anomaly_type="new_error"))   # 9 vs 0: no change
        out["conclusion"] = {"most_significant": ["f2", "f1"]}
        return out
    result, runs, ctx, llm = await _run(corpus, with_weak)
    assert result.metadata.attempts == 2
    assert result.metadata.outcome == "validated_with_warnings"
    assert [f.id for f in result.output.findings] == ["f1"]
    assert result.output.conclusion.most_significant == ["f1"]
    pruned = next(i for i in result.validation.issues if i.code == "findings_pruned")
    assert "f2: change_not_demonstrated" in pruned.message


async def test_pruning_never_hides_a_severe_change_nor_a_global_error():
    corpus = _corpus(("inventory-service", "event_processing_failed", "WARNING", 47, 0),
                     ("order-service", "job_failed", "ERROR", 30, 0))

    def wrong_numbers(messages):           # f2 is the only cover of job_failed and its numbers are wrong
        out = _report_all(messages)
        out["findings"][0]["observations"][0]["incident_count"] += 1
        return out
    result, runs, ctx, llm = await _run(corpus, wrong_numbers)
    assert result.metadata.outcome == "unvalidated"
    assert "findings_pruned" not in _codes(result.validation, "warning")
    out = LogsAnalysisOutput.model_validate({"status": "anomaly_found", "summary": "two findings", "findings": [
        {"id": f"f{i}", "title": "a finding", "description": "a description", "service": "order-service",
         "anomaly_type": "new_error", "evidence_ids": ["lg-0123456789"], "confidence": 0.5,
         "justification": "a justification"} for i in (1, 2)]})
    glob = ValidationVerdict(verdict="invalid", issues=[ValidationIssue(severity="error", code="x", message="m"),
                                                        ValidationIssue(severity="error", code="y", message="m",
                                                                        ref="f2")])
    assert prune_unsupported(out, glob) is None
    local = ValidationVerdict(verdict="invalid", issues=[ValidationIssue(severity="error", code="y", message="m",
                                                                         ref="f2:lg-0123456789")])
    pruned, removed, _ = prune_unsupported(out, local)
    assert removed == ["f2"] and [f.id for f in pruned.findings] == ["f1"]
    every = ValidationVerdict(verdict="invalid", issues=[ValidationIssue(severity="error", code="y", message="m",
                                                                         ref=f"f{i}") for i in (1, 2)])
    assert prune_unsupported(out, every) is None                     # nothing would remain: no pruning


async def test_a_summary_that_contradicts_the_fields_is_replaced_not_fatal():
    """11-25 run 1, S13: valid findings lost because the corrected summary still said 'healthy'."""
    corpus = _corpus(("inventory-service", "event_processing_failed", "WARNING", 47, 0))

    def wrong_summary(messages):
        return {**_report_all(messages), "summary": "One new warning. Baseline assessment healthy."}
    result, runs, ctx, llm = await _run(corpus, wrong_summary)
    assert result.metadata.attempts == 2
    assert result.metadata.outcome == "validated_with_warnings", result.validation
    assert "summary_replaced" in _codes(result.validation, "warning")
    s = result.output.summary
    assert s.startswith("[validator replaced a summary that contradicted the structured fields]")
    assert "baseline: unknown" in s and "1 finding(s)" in s and "healthy" not in s
    assert len(result.output.findings) == 1


async def test_a_repeated_call_loop_gets_one_corrective_attempt():
    """11-25 run 1, S14: parallel calls re-issued one by one -> 3 repeated_call violations -> run aborted."""
    corpus = _corpus(("inventory-service", "event_processing_failed", "WARNING", 47, 0))
    loop = [tool_call("get_log_signatures", {}, f"c{i}") for i in range(4)]
    result, runs, ctx, llm = await investigate([*loop, tool_call("get_log_signatures", {}), submit(_report_all)],
                                               transport=FakeLoki(corpus).transport())
    assert runs[0].status == "aborted_policy"
    assert result.metadata.attempts == 2 and result.metadata.outcome == "validated", result.validation
    assert "[repeated_call]" in runs[1].transcript[1]["content"]


async def test_a_forbidden_tool_abort_is_not_retried():
    steps = [tool_call("get_golden_signals", {"service": "order-service"}, f"c{i}") for i in range(4)]
    result, runs, ctx, llm = await investigate(steps, transport=FakeLoki(_corpus()).transport())
    assert runs[0].status == "aborted_policy" and result.metadata.attempts == 1
    assert result.metadata.outcome == "agent_failed"


@pytest.mark.parametrize("same_numbers,code,severity", [
    (True, "observation_counts_on_samples", "warning"),     # 11-25 run 1, S09: duplicated verified numbers
    (False, "observation_mismatch", "error"),               # numbers on a samples record that nothing verifies
])
async def test_counts_on_a_samples_record(same_numbers, code, severity):
    corpus = _corpus(("inventory-service", "event_processing_failed", "WARNING", 47, 0))

    def build(messages):
        out = _report_all(messages)
        samples = next(ev["evidence_id"] for r in tool_results(messages) for ev in r.get("evidence", [])
                       if ev["query"] == "logs.signature_samples")
        f = out["findings"][0]
        dup = dict(f["observations"][0], evidence_id=samples)
        if not same_numbers:
            dup["incident_count"] = 46
        f["observations"].append(dup)
        f["evidence_ids"].append(samples)
        return out
    steps = [tool_call("get_log_signatures", {}),
             tool_call("get_log_signature_detail", {"service": "inventory-service", "event": "event_processing_failed",
                                                    "level": "WARNING"}), submit(build)]
    result, runs, ctx, llm = await investigate(steps, transport=FakeLoki(corpus).transport())
    v = _verdict(runs, ctx, 0)
    assert code in _codes(v, severity)
    if same_numbers:
        assert v.verdict == "valid_with_warnings"


# --- 3. empty is not unavailable ------------------------------------------------------------------------------
def _empty_answer(unavailable: list[str]):
    def build(messages):
        return {"status": "insufficient_data", "summary": "No application log line in either window.",
                "limitations": {"unavailable_sources": unavailable,
                                "missing_data": ["no application log line in either window"]}}
    return build


async def test_empty_results_are_not_unavailable_sources():
    transport = FakeLoki([]).transport()                       # Loki answers every query: nothing logged
    steps = [tool_call("get_log_signatures", {}), submit(_empty_answer(list(SERVICES))),
             *RETRY(_empty_answer([]))]
    result, runs, ctx, llm = await investigate(steps, transport=transport)
    assert "unavailable_source_without_failure" in _codes(_verdict(runs, ctx, 0))
    assert result.metadata.outcome == "validated", result.validation
    assert result.output.limitations.unavailable_sources == []
    assert result.metadata.overview_services_failed == [] and not result.metadata.source_errors


async def test_a_stopped_service_with_loki_up_is_not_an_unavailable_source():
    corpus = [e for e in _corpus(("order-service", "job_failed", "INFO", 20, 20))
              if e.service_name != "payment-service"]          # payment-service logged nothing at all

    def blames(messages):
        return {**_calm(messages), "limitations": {"unavailable_sources": ["payment-service logs"]}}
    result, runs, ctx, llm = await _run(corpus, blames, _calm)
    assert "unavailable_source_without_failure" in _codes(_verdict(runs, ctx, 0))
    assert result.metadata.outcome == "validated" and result.output.status == "no_anomaly"


def _failing(fake: FakeLoki, needle: str) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if needle in request.url.params.get("query", ""):
            return httpx.Response(500, text="internal")
        return fake.handler(request)
    return httpx.MockTransport(handler)


@pytest.mark.parametrize("entry,code", [
    ("api-gateway application logs", "unavailable_source_contradicted"),     # its queries succeeded
    ("PostgreSQL logs", "unavailable_source_contradicted"),                  # never queried
    ("Loki: inventory-service application logs", None),                      # the failed one
    ("Loki (some queries failed)", None),
])
async def test_only_the_failed_sources_may_be_named_unavailable(entry, code):
    fake = FakeLoki(_corpus(("order-service", "job_failed", "INFO", 20, 20)))

    def build(messages):
        lim = insufficient(messages)["limitations"]
        return {"status": "inconclusive", "summary": "inventory-service could not be read. Baseline: unknown.",
                "limitations": {**lim, "unavailable_sources": [entry]}}
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), submit(build), *RETRY(build)],
                                               transport=_failing(fake, 'service_name="inventory-service"'))
    codes = _codes(_verdict(runs, ctx, 0))
    if code is None:
        assert not {"unavailable_source_contradicted", "unavailable_source_without_failure"} & codes
        assert result.metadata.outcome in ("validated", "validated_with_warnings"), result.validation
    else:
        assert code in codes


async def test_postgres_may_be_named_when_its_query_failed():
    fake = FakeLoki(_corpus(("order-service", "job_failed", "INFO", 20, 20)))

    def build(messages):
        lim = insufficient(messages)["limitations"]
        return {**_calm(messages), "limitations": {**lim, "unavailable_sources": ["PostgreSQL logs (Loki error)"]}}
    steps = [tool_call("get_log_signatures", {}), tool_call("get_database_logs", {}), submit(build)]
    result, runs, ctx, llm = await investigate(steps, transport=_failing(fake, 'service_name="postgres"'))
    assert result.metadata.outcome in ("validated", "validated_with_warnings"), result.validation
    assert [e.query_id for e in result.metadata.source_errors] == ["logs.database"]
    assert not {"unavailable_source_contradicted", "unavailable_source_without_failure"} & _codes(result.validation)


async def test_a_failed_overview_can_be_retried_once_and_the_retry_resolves_it():
    fake = FakeLoki(_corpus(("order-service", "job_failed", "INFO", 20, 20)))
    state = {"failed": False}

    def handler(request: httpx.Request) -> httpx.Response:       # the first inventory query fails, then works
        if 'service_name="inventory-service"' in request.url.params.get("query", "") and not state["failed"]:
            state["failed"] = True
            return httpx.Response(500, text="internal")
        return fake.handler(request)

    def retry(messages, tools):
        hint = tool_results(messages)[0]["retry_failed_overviews"]
        assert hint == [{"tool": "get_log_signatures", "arguments": {"service": "inventory-service"}}]
        return tool_call(hint[0]["tool"], hint[0]["arguments"], "c2")
    result, runs, ctx, llm = await investigate([tool_call("get_log_signatures", {}), retry, submit(_calm)],
                                               transport=httpx.MockTransport(handler))
    assert result.metadata.outcome == "validated", result.validation
    assert result.output.status == "no_anomaly" and result.metadata.attempts == 1
    assert result.metadata.overview_services_failed == [] and not result.metadata.failed_evidence_ids
    assert "retry_failed_overviews" not in tool_results(llm.calls[2].messages)[1]   # no hint loop on a per-service call


async def test_insufficient_data_is_refused_when_the_logs_were_read():
    corpus = _corpus(("order-service", "job_failed", "INFO", 20, 20))
    result, runs, ctx, llm = await _run(corpus, _empty_answer([]), _calm)
    assert "insufficient_data_with_data" in _codes(_verdict(runs, ctx, 0))
    assert result.metadata.outcome == "validated"


# --- 4. the summary agrees with the structured fields -------------------------------------------------------
@pytest.mark.parametrize("summary,bad", [
    ("Nothing new. The baseline assessment is healthy.", True),             # E01 run 1 wording
    ("Overall baseline assessment is healthy with no persistent problems.", True),
    ("No new anomaly. baseline_assessment: healthy", True),
    ("Nothing new; the baseline appears to be healthy.", True),
    ("Nothing new. Baseline health is degraded.", True),
    ("Nothing new; healthy baseline.", True),
    ("Nothing new. Baseline: unknown.", False),
    ("Nothing new; the baseline is not healthy enough to compare.", False),
    ("Nothing new; baseline assessment is unknown (no comparable data).", False),
])
async def test_the_summary_cannot_contradict_the_baseline_assessment(summary, bad):
    def build(messages):
        return {**_calm(messages), "summary": summary}
    result, runs, ctx, llm = await _run(_both_windows(1, 1), build)
    assert ("summary_contradicts_fields" in _codes(_verdict(runs, ctx, 0))) is bad


async def test_the_summary_cannot_deny_the_reported_findings():
    corpus = _corpus(("inventory-service", "event_processing_failed", "WARNING", 47, 0))

    def denies(messages):
        return {**_report_all(messages), "summary": "No new anomalies were detected in the logs."}
    result, runs, ctx, llm = await _run(corpus, denies, _report_all)
    assert "summary_contradicts_fields" in _codes(_verdict(runs, ctx, 0))
    assert result.metadata.outcome == "validated"


# --- 5. the real E01 capture (independent campaign of 2026-11-22), replayed offline -----------------------------
def _e01():
    from sre_eval.logs_eval import load_unlabeled
    try:
        return next(w for w in load_unlabeled(EVAL_DATA / "independent-2026-11-22", "indep-2026-11-22")
                    if w.id == "E01")
    except (FileNotFoundError, StopIteration):
        pytest.skip("E01 capture not available (eval-data is not in the repository)")


async def test_e01_no_anomaly_is_now_rejected_and_the_reference_detects_the_warning():
    from sre_agents.llm.offline_logs import OfflineLogsLLM
    from sre_agents.llm.scripted import ScriptedLLM
    from sre_eval.logs_eval import run_logs_trial
    w = _e01()
    llm = ScriptedLLM([tool_call("get_log_signatures", {}), submit(_calm), *RETRY(_calm)])
    rec, result, runs = await run_logs_trial(w, llm)
    assert "no_anomaly_with_new_errors" in _codes(result.validation)
    assert "inventory-service event_processing_failed WARNING 47v0 lg-" in " ".join(
        i.message for i in result.validation.issues)
    rec, result, runs = await run_logs_trial(w, OfflineLogsLLM())
    assert result.metadata.outcome == "validated", result.validation
    sigs = {(o.labels.get("service"), o.labels.get("event"), o.labels.get("level"))
            for f in result.output.findings for o in f.observations}
    assert ("inventory-service", "event_processing_failed", "WARNING") in sigs


def test_validate_logs_findings_is_still_importable_from_the_package():
    assert callable(validate_logs_findings)


# --- 6. database groups: the change class is computed by the system --------------------------------------------
def _pg_corpus(n_inc: int, n_base: int) -> list:
    from tests.loki_fakes import pg
    lines = [pg(0.05 + i * 14.8 / max(n_inc, 1), "app=order-service ERROR:  deadlock detected") for i in range(n_inc)]
    lines += [pg(15.05 + i * 14.8 / max(n_base, 1), "app=order-service ERROR:  deadlock detected")
              for i in range(n_base)]
    return _corpus() + lines


def _db_group(messages) -> tuple[str, dict]:
    db = next(r for r in tool_results(messages) if r["tool"] == "get_database_logs")["evidence"][0]
    g = next(x for x in db["groups"] if x["labels"].get("app") == "order-service" and x["labels"].get("kind") == "error")
    return db["evidence_id"], g


def _db_finding(eid: str, g: dict, change: str | None) -> dict:
    obs = {"evidence_id": eid, "labels": dict(g["labels"]),
           "incident_count": g["incident"], "baseline_count": g["baseline"]}
    if change is not None:
        obs["change"] = change
    return {"id": "f1", "title": "deadlocks in PostgreSQL", "service": "postgres", "anomaly_type": "database",
            "description": "PostgreSQL logs deadlocks of order-service.", "evidence_ids": [eid], "confidence": 0.6,
            "justification": "database group", "observations": [obs]}


@pytest.mark.parametrize("n_inc,n_base,change", [
    (20, 0, "NEW"), (60, 10, "UP"), (0, 20, "GONE"), (10, 60, "DOWN"),
    (4, 0, "none"),                     # 11-25 F01: 4 vs 0 is too few lines, never NEW
    (50, 48, "none"),                   # stable
])
async def test_every_database_group_carries_the_system_computed_change(n_inc, n_base, change):
    from sre_agents.tools.loki.stats import contrast
    seen = {}

    def build(messages):
        seen["eid"], seen["g"] = _db_group(messages)
        return _calm(messages)
    steps = [tool_call("get_log_signatures", {}), tool_call("get_database_logs", {}), submit(build), *RETRY(_calm)]
    await investigate(steps, transport=FakeLoki(_pg_corpus(n_inc, n_base)).transport())
    g = seen["g"]
    assert (g["incident"], g["baseline"]) == (n_inc, n_base)
    assert g["change"] == change == contrast(n_inc, n_base)[0]           # the same function as the overview
    assert {"log2_ratio", "p"} <= set(g)


@pytest.mark.parametrize("n_inc,n_base,claimed,ok", [
    (20, 0, "NEW", True),               # copied as given: accepted
    (20, 0, None, True),                # omitted: the validator computes it
    (4, 0, "NEW", False),               # invented on a 'none' group (the 11-25 F01 / S14 failure): rejected
    (20, 0, "UP", False),               # altered: rejected
    (60, 10, "NEW", False),
])
async def test_the_model_cannot_invent_or_alter_a_database_change(n_inc, n_base, claimed, ok):
    def build(messages):
        eid, g = _db_group(messages)
        return {**_report_all(messages), "status": "anomaly_found", "summary": "1 finding. Baseline: unknown.",
                "findings": [_db_finding(eid, g, claimed)]}
    steps = [tool_call("get_log_signatures", {}), tool_call("get_database_logs", {}), submit(build)]
    result, runs, ctx, llm = await investigate(steps, transport=FakeLoki(_pg_corpus(n_inc, n_base)).transport())
    v = _verdict(runs, ctx, 0)
    codes = _codes(v)
    if ok:
        assert v.verdict != "invalid", v
    else:
        assert "observation_mismatch" in codes, v
        assert v.verdict == "invalid"


async def test_a_database_group_with_change_in_its_labels_is_not_in_evidence():
    """Copying the whole group (change included) as labels designates no row: the class is not a label."""
    def build(messages):
        eid, g = _db_group(messages)
        f = _db_finding(eid, g, None)
        f["observations"][0]["labels"]["change"] = "NEW"
        return {**_report_all(messages), "summary": "1 finding. Baseline: unknown.", "findings": [f]}
    steps = [tool_call("get_log_signatures", {}), tool_call("get_database_logs", {}), submit(build)]
    result, runs, ctx, llm = await investigate(steps, transport=FakeLoki(_pg_corpus(20, 0)).transport())
    assert "observation_not_in_evidence" in _codes(_verdict(runs, ctx, 0))


# --- 7. the deterministic offline provider covers every severe change ------------------------------------------
@pytest.mark.parametrize("n", [9, 12, 20])
async def test_the_offline_provider_reports_every_severe_change(n):
    """2026-11-25 campaign full-2026-11-25b W02 (real db_pool_exhaustion): 9 severe NEW rows, the provider
    stopped at 6 findings (MAX_FINDINGS predated the v7 coverage rule) -> always rejected."""
    from sre_agents.agents.logs_analysis import LogsAnalysisAgent, run_logs_investigation
    from sre_agents.llm.offline_logs import OfflineLogsLLM
    from sre_agents.runtime.runtime import AgentRuntime
    from sre_agents.tools.prometheus.tools import build_registry
    from tests.unit.test_logs_agent import INCIDENT, WINDOW, ctx_for
    services = ("api-gateway", "order-service", "inventory-service", "payment-service")
    sigs = [(services[i % 4], f"failure_{i:02d}", "ERROR" if i % 3 else "WARNING", 20 + i, 0) for i in range(n)]
    agent = LogsAnalysisAgent(AgentRuntime(OfflineLogsLLM(), build_registry()))
    ctx = ctx_for(FakeLoki(_corpus(*sigs)).transport())
    result, runs = await run_logs_investigation(agent, ctx, "0" * 32, INCIDENT, WINDOW)
    assert result.metadata.outcome == "validated", result.validation
    covered = {o.labels["event"] for f in result.output.findings for o in f.observations}
    assert covered == {s[1] for s in sigs}
    assert len(result.output.findings) <= 12 and all(len(f.observations) <= 10 for f in result.output.findings)


# --- 8. many severe changes: complete feedback, grouping allowed, DB labels ready to copy -----------------------
def test_the_unreported_message_names_every_missing_row_within_the_limit():
    from sre_agents.agents.logs_analysis.validation import _unreported_message
    rows = [(f"lg-{i:010x}", {"service": "api-gateway", "event": f"upstream_retry_{i}", "level": "WARNING"},
             300 + i, 0, "NEW") for i in range(9)]
    msg = _unreported_message(rows)
    assert len(msg) <= 500 and msg.startswith("9 changes_to_report item(s)")
    named = sum(f"lg-{i:010x}" in msg for i in range(9))
    assert named >= 4, msg                                    # the v7.3 draft named only 2 of 9
    assert named == 9 or (f"+{9 - named} more" in msg)
    assert "up to 10 observations" in msg


async def test_grouped_observations_cover_several_severe_changes():
    """11-25 full-b W02: 9 severe NEW rows. One finding per problem (several observations) is accepted."""
    sigs = [("order-service", "db_pool_acquire_timeout", "ERROR", 60, 0), ("order-service", "request_failed",
            "ERROR", 50, 0), ("api-gateway", "upstream_retry", "WARNING", 40, 0)]

    def grouped(messages):
        items = change_items(messages)
        obs = [{"evidence_id": it["evidence_id"], "labels": it["labels"], "incident_count": it["incident_count"],
                "baseline_count": it["baseline_count"], "change": it["change"]} for it in items]
        return {"status": "anomaly_found", "summary": "1 finding. Baseline: unknown.",
                "baseline_assessment": "unknown",
                "findings": [{"id": "f1", "title": "pool exhaustion and its effects", "service": "order-service",
                              "anomaly_type": "new_error", "description": "New errors and retries.",
                              "observations": obs, "evidence_ids": sorted({o["evidence_id"] for o in obs}),
                              "confidence": 0.7, "justification": "every row is NEW"}]}
    result, runs, ctx, llm = await _run(_corpus(*sigs), grouped)
    assert result.metadata.outcome in ("validated", "validated_with_warnings"), result.validation
    assert result.metadata.attempts == 1


async def test_database_groups_expose_ready_labels_separate_from_numbers():
    seen = {}

    def build(messages):
        seen["eid"], seen["g"] = _db_group(messages)
        return _calm(messages)
    steps = [tool_call("get_log_signatures", {}), tool_call("get_database_logs", {}), submit(build), *RETRY(_calm)]
    await investigate(steps, transport=FakeLoki(_pg_corpus(20, 0)).transport())
    g = seen["g"]
    assert all(isinstance(v, str) for v in g["labels"].values())
    assert not {"incident", "baseline", "change", "log2_ratio", "p"} & set(g["labels"])


# --- 9. schema errors of final submissions (F05, S08, full-b W02 one_service) ----------------------------------
@pytest.mark.parametrize("where", ["observation", "finding", "persistent"])
def test_a_truncated_evidence_id_is_rejected_with_its_value_named(where):
    from pydantic import ValidationError
    good, bad = "lg-3c0366c1d9", "lg-3c0366c1d"
    f = {"id": "f1", "title": "pool timeouts", "description": "pool timeouts appear", "service": "order-service",
         "anomaly_type": "new_error", "observations": [{"evidence_id": bad if where == "observation" else good}],
         "evidence_ids": [bad if where == "finding" else good], "confidence": 0.5,
         "justification": "the overview row is NEW"}
    out = {"status": "anomaly_found", "summary": "1 finding. baseline: unknown", "findings": [f]}
    if where == "persistent":
        out.update(persistent_issues=[{"id": "p1", "title": "chronic", "description": "chronic errors",
                                       "service": "order-service", "candidate_ids": ["pc-0123abcd"],
                                       "evidence_ids": [bad], "confidence": 0.5}], baseline_assessment="degraded")
    with pytest.raises(ValidationError) as e:
        LogsAnalysisOutput.model_validate(out)
    assert repr(bad) in str(e.value) and "exactly 10 hex digits" in str(e.value)
    for ok in (good, "lg-0123456789"):
        assert LogsAnalysisOutput.model_validate({**out, "findings": [{**f, "observations": [{"evidence_id": ok}],
                                                                      "evidence_ids": [ok]}],
                                                  "persistent_issues": []} | ({"baseline_assessment": "unknown"}))
    for wrong in ("ev-0123456789", "lg-0123456789a", "LG-0123456789", "lg-012345678g", ""):
        with pytest.raises(ValidationError):
            LogsAnalysisOutput.model_validate({**out, "findings": [{**f, "observations": [{"evidence_id": wrong}]}],
                                               "persistent_issues": [], "baseline_assessment": "unknown"})


def test_an_omitted_baseline_with_persistent_issues_follows_the_contract_rule():
    from pydantic import ValidationError
    pi = [{"id": "p1", "title": "chronic", "description": "chronic errors", "service": "order-service",
           "candidate_ids": ["pc-0123abcd"], "evidence_ids": ["lg-0123456789"], "confidence": 0.5}]
    base = {"status": "no_anomaly", "summary": "nothing new; baseline: degraded", "persistent_issues": pi}
    assert LogsAnalysisOutput.model_validate(base).baseline_assessment == "degraded"      # S08: field omitted
    for explicit in ("healthy", "unknown"):                                               # a contradiction stays one
        with pytest.raises(ValidationError):
            LogsAnalysisOutput.model_validate({**base, "baseline_assessment": explicit})
    assert LogsAnalysisOutput.model_validate({"status": "no_anomaly", "summary": "nothing; baseline: unknown"}
                                             ).baseline_assessment == "unknown"


def test_a_top_level_confidence_is_rejected_with_where_it_belongs():
    """11-25 S08 / full-b W02 one_service: 'Extra inputs are not permitted' led the model to drop the per-item ones."""
    from pydantic import ValidationError
    f = {"id": "f1", "title": "pool timeouts", "description": "pool timeouts appear", "service": "order-service",
         "anomaly_type": "new_error", "observations": [{"evidence_id": "lg-0123456789"}],
         "evidence_ids": ["lg-0123456789"], "confidence": 0.5, "justification": "the overview row is NEW"}
    out = {"status": "anomaly_found", "summary": "1 finding. baseline: unknown", "findings": [f]}
    assert LogsAnalysisOutput.model_validate(out)
    with pytest.raises(ValidationError) as e:
        LogsAnalysisOutput.model_validate({**out, "confidence": 0.7})
    assert "INSIDE every finding" in str(e.value)
