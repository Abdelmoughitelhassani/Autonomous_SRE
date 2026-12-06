"""Evaluator side of the Logs agent: the offline Loki, the fault scenarios, the scoring and the isolation of what
the evaluator knows (window ids, categories, expected signatures, scenario) from what the agent receives."""

from __future__ import annotations

import ast
import gzip
import json
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from sre_agents.contracts.common import TimeWindow
from sre_agents.llm.offline_logs import OfflineLogsLLM
from sre_agents.tools.loki.client import LokiError, LokiReadClient, ns
from sre_eval import logs_eval
from sre_eval.logs_cli import main as logs_cli_main
from sre_eval.logs_eval import EXPECTED_SIGNATURES, NEUTRAL_TITLE, LogWindow, covers, run_logs_trial
from sre_eval.loki_offline import NEVER_LOADED, OfflineLoki, load_entries
from tests.loki_fakes import END, RID, START, TID, honest_corpus

ROOT = Path(__file__).parents[2]
WINDOW = TimeWindow(start=START, end=END)


def write_capture(d: Path, *, restricted: bool = True) -> Path:
    """A capture directory in the log-capture format, from the fake corpus (+ a restricted-plane file)."""
    d.mkdir(parents=True, exist_ok=True)
    rows = {"raw_application": [], "raw_infrastructure": []}
    for e in honest_corpus():
        cat = "raw_infrastructure" if e.service_name == "postgres" else "raw_application"
        rows[cat].append({"ts_ns": str(ns(e.ts)), "stream": {"service_name": e.service_name,
                                                             "deployment_environment": "local"},
                          "line": e.line_or_json(), "metadata": {"structuredMetadata": e.md},
                          "segment": "incident" if e.ts >= START else "baseline"})
    if restricted:
        rows[NEVER_LOADED] = [{"ts_ns": str(ns(END - timedelta(minutes=2))), "segment": "incident",
                               "stream": {"service_name": "order-service"},
                               "line": '{"event": "scenario_started", "scenario_id": "db_pool_exhaustion"}',
                               "metadata": {"structuredMetadata": {"event": "scenario_started",
                                                                   "scenario_id": "db_pool_exhaustion"}}}]
    for name, rs in rows.items():
        with gzip.open(d / f"{name}.jsonl.gz", "wt", encoding="utf-8") as fh:
            for r in rs:
                fh.write(json.dumps(r) + "\n")
    return d


def test_the_restricted_plane_and_the_segment_label_are_never_loaded(tmp_path):
    entries = load_entries(write_capture(tmp_path / "w"))
    assert entries and not any("scenario" in e.line or "scenario_id" in e.metadata for e in entries)
    assert not any(hasattr(e, "segment") for e in entries)
    assert "segment" not in json.dumps([e.__dict__ for e in entries])


async def _get(t: OfflineLoki, path: str, **params) -> httpx.Response:
    async with httpx.AsyncClient(transport=t, base_url="http://loki:3100") as c:
        return await c.get(path, params=params)


@pytest.mark.parametrize("path,query,code", [
    ("/loki/api/v1/query_range", '{service_name=~".+"} | line_format "{{.x}}"', 400),
    ("/loki/api/v1/query_range", 'rate({service_name="order-service"}[1m])', 400),
    ("/loki/api/v1/query", '{service_name="order-service"}', 400),
    ("/loki/api/v1/labels", "", 404),
    ("/loki/api/v1/tail", '{service_name="order-service"}', 404),
])
async def test_only_catalogue_shapes_are_understood(tmp_path, path, query, code):
    t = OfflineLoki.from_capture(write_capture(tmp_path / "w"))
    r = await _get(t, path, query=query, start=str(ns(START)), end=str(ns(END)), limit="10", time=str(ns(END)))
    assert r.status_code == code


@pytest.mark.parametrize("fault,message", [
    ("down", "loki unreachable: ConnectError"), ("http500", "loki returned HTTP 500 (non-JSON body)"),
    ("malformed", "loki returned a malformed response"), ("json_error", "loki internal (HTTP 500)"),
])
async def test_fault_scenarios_reach_the_agent_as_client_errors(tmp_path, fault, message):
    client = LokiReadClient("http://loki:3100", transport=OfflineLoki.from_capture(write_capture(tmp_path / "w"),
                                                                                  fault=fault))
    with pytest.raises(LokiError, match=message.replace("(", r"\(").replace(")", r"\)")):
        await client.query_count('sum by (level) (count_over_time({service_name="order-service"}[60s]))', END)
    await client.aclose()


async def test_empty_and_partial_faults(tmp_path):
    cap = write_capture(tmp_path / "w")
    empty = LokiReadClient("http://loki:3100", transport=OfflineLoki.from_capture(cap, fault="empty"))
    assert (await empty.query_lines('{service_name="order-service"}', START, END, limit=10))[0] == []
    partial = LokiReadClient("http://loki:3100", transport=OfflineLoki.from_capture(cap, fault="partial"))
    assert (await partial.query_count('sum by (level) (count_over_time({service_name="order-service"}[900s]))',
                                      END))[0]
    with pytest.raises(LokiError):
        await partial.query_lines('{service_name="order-service"}', START, END, limit=10)


def test_signature_matching_is_exact_except_for_an_omitted_level():
    pool = EXPECTED_SIGNATURES[0]
    assert covers(dict(pool), pool) and covers({"service": "order-service", "event": "db_pool_acquire_timeout"}, pool)
    assert not covers({**pool, "level": "WARNING"}, pool)
    assert not covers({"service": "order-service", "event": "http_request"}, EXPECTED_SIGNATURES[2])  # no status
    assert not covers({**EXPECTED_SIGNATURES[2], "status": "500"}, EXPECTED_SIGNATURES[2])
    assert not covers({**pool, "code": "X"}, pool)


def _window(tmp_path, category: str) -> LogWindow:
    return LogWindow("synthetic", "w1", write_capture(tmp_path / "w1"), WINDOW, category)


async def test_a_trial_gives_the_agent_a_neutral_incident_and_never_evaluator_knowledge(tmp_path):
    w = _window(tmp_path, "injected_clean")
    rec, result, runs = await run_logs_trial(w, OfflineLogsLLM(), ground_truth={"root_cause": "pool_exhaustion"})
    sent = json.dumps([m for r in runs for m in r.transcript if m["role"] in ("system", "user", "tool")])
    assert NEUTRAL_TITLE in sent
    for secret in ("injected_clean", "synthetic", "w1", "db_pool_exhaustion", "pool_exhaustion", "scenario",
                   "expected", "segment", str(w.capture_dir)):
        assert secret not in sent, secret
    assert rec["leak_hits"] == [] and rec["detected"] is True and rec["outcome"] == "validated"
    assert rec["requests_to_offline_loki"] > 0 and rec["crashed"] is None


async def test_the_leak_check_catches_a_marker_sent_to_the_model(tmp_path, monkeypatch):
    monkeypatch.setattr(logs_eval, "NEUTRAL_TITLE", "Review (injected_clean, scenario db_pool_exhaustion)")
    rec, _, _ = await run_logs_trial(_window(tmp_path, "injected_clean"), OfflineLogsLLM())
    assert {"injected_clean", "db_pool_exhaustion"} <= set(rec["leak_hits"])


async def test_controls_and_faults_are_scored(tmp_path):
    rec, _, _ = await run_logs_trial(_window(tmp_path / "c", "control_clean"), OfflineLogsLLM())
    assert "detected" not in rec and rec["control_findings"] >= 1          # this synthetic "control" has errors
    rec, _, _ = await run_logs_trial(_window(tmp_path / "f", "injected_clean"), OfflineLogsLLM(), fault="down")
    assert rec["status"] == "insufficient_data" and rec["missing_data_ok"] and not rec["error_evidence_cited"]
    assert rec["failed_queries"] == 4 and rec["failed_queries_listed"] == 4


def test_the_cli_refuses_a_hosted_llm_without_opt_in_and_never_overwrites(tmp_path, capsys):
    if not (ROOT / "eval-data" / "reports").is_dir():      # the CLI loads its default evaluation first
        pytest.skip("eval-data not available (private, not in the repository nor in the image)")
    out = tmp_path / "o"
    assert logs_cli_main(["--out", str(out), "--llm", "openai", "--model", "m"]) == 2
    assert "allow-hosted-llm" in capsys.readouterr().err
    out.mkdir()
    assert logs_cli_main(["--out", str(out)]) == 2


def test_the_evaluator_modules_never_reach_the_simulator_and_the_agent_never_imports_them():
    for name in ("loki_offline.py", "logs_eval.py", "logs_cli.py"):
        code = (ROOT / "sre_eval" / name).read_text(encoding="utf-8")
        assert "SIM_TOKEN" not in code and "/scenarios" not in code and "fetch_ground_truth" not in code
    for path in (ROOT / "sre_agents").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        mods = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        assert not any(m.startswith("sre_eval") for m in mods), path
    assert RID and TID                                    # the fake corpus is the one the agent tests use


def test_redundant_calls_count_results_that_bring_no_new_evidence():
    from sre_agents.contracts.agent import AgentResult, Usage
    from sre_eval.logs_eval import redundant_calls

    def tool(ids, status="ok", error=None):
        body = {"status": status, "evidence": [{"evidence_id": i} for i in ids]} if status == "ok" else \
            {"status": status, "error": error}
        return {"role": "tool", "content": json.dumps(body)}
    run = AgentResult(agent="logs_analysis", agent_version="0", prompt_version="0", status="completed",
                      stop_reason="submitted", usage=Usage(), provider="x", model="x",
                      transcript=[tool(["lg-a", "lg-b"]), tool(["lg-a"]), tool(["lg-c"]),
                                  tool([], "error", "this exact call was already executed; reuse its evidence")])
    assert redundant_calls([run]) == 2


async def test_an_unlabeled_window_is_never_scored_against_expected_signatures(tmp_path):
    w = LogWindow("recent", "r1", write_capture(tmp_path / "r1"), WINDOW, logs_eval.UNLABELED)
    rec, result, runs = await run_logs_trial(w, OfflineLogsLLM())
    assert rec["category"] == "unlabeled" and rec["status"] is not None
    for k in ("detected", "recall", "strict_precision", "persistent_recall", "control_findings"):
        assert k not in rec, k
    agg = logs_eval.aggregate([rec])
    assert agg["injected_usable"]["n"] == 0 and agg["controls"]["n"] == 0 and agg["trials"] == 0
    assert agg["unlabeled"][0]["window"] == "r1" and agg["unlabeled"][0]["n_findings"] == rec["n_findings"]


def test_load_unlabeled_reads_a_manifest_without_any_label(tmp_path):
    root = tmp_path / "log-captures" / "recent"
    write_capture(root / "r1")
    (root / "manifest.json").write_text(json.dumps({"windows": [{"id": "r1", "incident_window": {
        "start": START.isoformat(), "end": END.isoformat()}}]}), encoding="utf-8")
    [w] = logs_eval.load_unlabeled(tmp_path, "recent")
    assert w.category == "unlabeled" and not w.injected and w.window == WINDOW
