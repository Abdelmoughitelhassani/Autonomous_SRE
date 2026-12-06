"""Evaluation harness: capture / replay, scoring, ground-truth isolation."""

from __future__ import annotations

import ast
import gzip
import json
from pathlib import Path

import httpx
import pytest

from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.scripted import ScriptedLLM, tool_call
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_eval.capture import Capture, CaptureMeta, RecordingTransport, ReplayTransport, request_key
from sre_eval.ground_truth import EXPECTATIONS, leak_markers
from sre_eval.legacy import import_report
from sre_eval.models import Diagnosis
from sre_eval.scoring import classify_technical, leak_check, score
from sre_eval.sweep import capture_window
from sre_eval.trial import TranscriptReplayLLM, run_replay_trial
from tests.fakes import FakePrometheus
from tests.unit.test_metrics_v2 import W, fake

ROOT = Path(__file__).parents[2]
GT = {"scenario_id": "db_pool_exhaustion", "ground_truth": {
    "root_cause": "database_connection_pool_exhaustion", "category": "database", "component": "order-service.db_pool",
    "summary": "the pool is held busy", "evidence": []}}
EXP = EXPECTATIONS["database_connection_pool_exhaustion"]
INCIDENT = IncidentInput(title="checkout failing", window=W)


async def synthetic_capture(prom: FakePrometheus | None = None) -> Capture:
    prom = prom or fake()
    prom.instant = [{"metric": {"__name__": "ALERTS", "alertname": "DbPoolSaturated", "service": "order-service",
                                "alertstate": "firing"}, "value": [W.end.timestamp(), "1"]},
                    {"metric": {"__name__": "ALERTS", "alertname": "ServiceDown", "job": "incident-simulator",
                                "alertstate": "firing"}, "value": [W.end.timestamp(), "1"]}]
    return await capture_window("http://prometheus:9090", W, source="synthetic", transport=prom.transport())


# --- capture / replay ---------------------------------------------------------------------------------
async def test_capture_save_load_and_keys(tmp_path):
    cap = await synthetic_capture()
    assert len(cap.interactions) > 300 and cap.meta.source == "synthetic"
    p = tmp_path / "c.json.gz"
    cap.save(p)
    again = Capture.load(p)
    assert again.fingerprint() == cap.fingerprint()
    assert request_key("GET", "/api/v1/query_range", {"query": "up", "timeout": "10s"}) == \
        request_key("get", "/api/v1/query_range", {"query": "up"})


async def test_recording_transport_strips_transfer_encoding():
    body = json.dumps({"status": "success", "data": {"alerts": []}}).encode()
    inner = httpx.MockTransport(lambda r: httpx.Response(200, content=gzip.compress(body),
                                                         headers={"content-encoding": "gzip"}))
    cap = Capture(meta=CaptureMeta(capture_id="x", source="synthetic", window=W, collector={}))
    client = PrometheusReadClient("http://prometheus:9090", transport=RecordingTransport(inner, cap))
    data, _ = await client.alerts()
    assert data == {"alerts": []} and json.loads(cap.interactions[0].body)["status"] == "success"


async def test_replay_is_offline_identical_and_misses_are_explicit():
    cap = await synthetic_capture()
    live = await run_replay_trial(cap, INCIDENT, window_id="w", scenario_id="db_pool_exhaustion", ground_truth=GT,
                                  exp=EXP, profile="v2")
    assert live.replay["misses"] == 0 and live.outcome == "CORRECT", (live.outcome, live.outcome_detail)
    assert live.evidence.discriminating_in_triage and live.evidence.discriminating_cited
    # a capture without the database templates: the replay answers replay_miss, never invented data
    trimmed = cap.model_copy(update={"interactions": [i for i in cap.interactions
                                                      if "db_pool_acquire" not in i.params.get("query", "")]})
    replay = ReplayTransport(trimmed)
    client = PrometheusReadClient("http://prometheus:9090", transport=replay)
    with pytest.raises(Exception, match="replay_miss"):
        await client.query_range('rate(db_pool_acquire_timeouts_total{service="order-service"}[1m])',
                                 W.start, W.end, 15)
    assert replay.misses


async def test_v1_and_v2_run_on_identical_data():
    cap = await synthetic_capture()
    r1 = await run_replay_trial(cap, INCIDENT, window_id="w", scenario_id="s", ground_truth=GT, exp=EXP, profile="v1")
    r2 = await run_replay_trial(cap, INCIDENT, window_id="w", scenario_id="s", ground_truth=GT, exp=EXP, profile="v2")
    assert r1.capture_id == r2.capture_id
    assert not r1.evidence.discriminating_in_triage and r2.evidence.discriminating_in_triage
    assert r1.config["prompt_version"] != r2.config["prompt_version"]


# --- ground-truth isolation ---------------------------------------------------------------------------
async def test_nothing_from_the_ground_truth_plane_reaches_the_llm():
    cap = await synthetic_capture()
    raw = json.dumps([i.body for i in cap.interactions])
    assert "incident-simulator" in raw                    # the capture is raw: the plane IS in the data...
    rec = await run_replay_trial(cap, INCIDENT, window_id="w", scenario_id="db_pool_exhaustion", ground_truth=GT,
                                 exp=EXP, profile="v2")
    assert rec.leak_hits == []                           # ...and the guard keeps it from the model


def test_leak_check_positive_control():
    markers = leak_markers("db_pool_exhaustion", GT)
    assert {"db_pool_exhaustion", "database_connection_pool_exhaustion", "order-service.db_pool"} <= set(markers)
    transcript = [{"role": "user", "content": "hint: database_connection_pool_exhaustion"}]
    assert leak_check("db_pool_exhaustion", GT, transcript) == ["database_connection_pool_exhaustion"]


def test_agent_code_never_imports_the_evaluator():
    for path in (ROOT / "sre_agents").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                     else [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
            assert not any(n.split(".")[0] == "sre_eval" for n in names), path


def test_orchestrator_image_and_service_exclude_the_evaluator():
    import yaml
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    runtime = dockerfile.split("FROM base AS runtime", 1)[1]
    assert "sre_eval" not in runtime and "eval-data" not in runtime
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    orch = compose["services"]["agent-orchestrator"]
    assert all("eval-data" not in str(v) for v in orch.get("volumes", []))
    evaluator = compose["services"]["agent-evaluator"]
    assert evaluator["profiles"] == ["eval"] and "env_file" not in evaluator     # never gets the LLM key


async def test_evaluator_refuses_hosted_llms():
    cap = await synthetic_capture()

    class Hosted(ScriptedLLM):
        name = "openai_compat"
    with pytest.raises(ValueError, match="never calls a hosted LLM"):
        await run_replay_trial(cap, INCIDENT, window_id="w", scenario_id="s", ground_truth=GT, exp=EXP,
                               profile="v2", llm=Hosted([]))


# --- scoring -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("top,status,expected", [
    ({"kind": "service", "name": "order-service", "subsystem": "db_pool", "category": "database"}, "anomaly_found",
     "CORRECT"),
    ({"kind": "database", "name": "postgres", "subsystem": "db_pool", "category": "database"}, "anomaly_found",
     "PARTIAL"),
    ({"kind": "service", "name": "order-service", "subsystem": "process", "category": "process"}, "anomaly_found",
     "WRONG"),
    (None, "no_anomaly", "NO_ANOMALY_CLAIMED"),
    (None, "inconclusive", "NO_HYPOTHESIS"),
])
def test_scoring(top, status, expected):
    d = Diagnosis(status=status, top={**top, "confidence": 0.8} if top else None)
    assert score(d, "none", EXP)[0] == expected


@pytest.mark.parametrize("status,error,expected", [
    ("completed", None, "none"),
    ("failed", "LLM HTTP 429: provider quota exhausted for 852s: tokens per day", "provider_quota"),
    ("timeout", None, "timeout"),
    ("failed", "LLM transport error: ConnectError", "infrastructure"),
    ("failed", "LLM HTTP 400 (tool_use_failed): x", "provider_error"),
    ("budget_exhausted", None, "budget_exhausted"),
])
def test_technical_failures_are_classified_apart_from_wrong_diagnoses(status, error, expected):
    assert classify_technical(status, error) == expected
    assert score(Diagnosis(), classify_technical(status, error), EXP)[0] == (
        "TECHNICAL_FAILURE" if expected != "none" else "NO_HYPOTHESIS")


# --- transcript replay + legacy import -----------------------------------------------------------------
async def test_transcript_replay_and_legacy_import(tmp_path):
    cap = await synthetic_capture()
    recorded = ScriptedLLM([tool_call("get_database_signals", {"service": "order-service"}),
                            tool_call("submit_findings", {"status": "inconclusive", "summary": "pool saturated?"})])
    first = await run_replay_trial(cap, INCIDENT, window_id="w", scenario_id="s", ground_truth=GT, exp=EXP,
                                   profile="v1", llm=recorded)
    assert first.tools_called[0] == "get_database_signals(order-service)"
    # build a "recorded report" the way the orchestrator stores it, then import it as a legacy trial
    transcript = [{"role": "assistant", "content": None, "tool_calls": [
        {"id": "a", "type": "function", "function": {"name": "get_database_signals",
                                                     "arguments": '{"service":"order-service"}'}}]},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "b", "type": "function", "function": {"name": "submit_findings",
                                                         "arguments": '{"status":"no_anomaly","summary":"all fine"}'}}]}]
    replayed = await run_replay_trial(cap, INCIDENT, window_id="w", scenario_id="s", ground_truth=GT, exp=EXP,
                                      profile="v1", llm=TranscriptReplayLLM(transcript))
    assert replayed.tools_called == ["get_database_signals(order-service)", "submit_findings()"]
    assert replayed.outcome == "NO_ANOMALY_CLAIMED"
    report = {"evidence": [], "validation": {"verdict": "valid"}, "findings": None,
              "agent_runs": [{"status": "failed", "stop_reason": "llm_error", "error": "LLM transport error: ConnectError",
                              "provider": "openai_compat", "model": "m", "agent_version": "0.1.0",
                              "prompt_version": "p", "transcript": [], "output": None,
                              "usage": {"llm_calls": 3, "input_tokens": 10, "output_tokens": 1, "duration_ms": 5}}]}
    p = tmp_path / "r_x.json"
    p.write_text(json.dumps(report), encoding="utf-8")
    recs = import_report(p, window_id="w", scenario_id="s", ground_truth=GT, exp=EXP)
    assert [(r.outcome, r.technical) for r in recs] == [("TECHNICAL_FAILURE", "infrastructure")]
    assert "no transcript recorded" in recs[0].notes[-1]
