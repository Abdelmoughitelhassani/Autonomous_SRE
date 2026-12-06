"""Live functional tests of the Logs Analysis agent with a real LLM (OpenAI-compatible).  Opt-in and billed:

    LLM_LIVE_TESTS=1 LLM_API_KEY=... LLM_MODEL=gpt-4.1-mini LLM_BASE_URL=https://api.openai.com/v1 \\
        pytest -s tests/live/test_logs_agent_live.py

The model really drives the investigation: it picks the Loki tools, reads their results, decides when to
continue or stop and submits a ``LogsAnalysisOutput``.  Loki is the evaluator's offline Loki serving the
October captures (``eval-data/log-captures``), through the real client, catalogue and guard.  The agent gets a
neutral incident; window ids, categories and expected signatures never reach it.

These tests check the model <-> harness contract and the agentic behaviour (tool choice, stopping, contract,
failure handling).  The quality of the diagnosis is measured by ``python -m sre_eval.logs_cli``, not here.
Each test prints its usage (calls, tokens, estimated cost, duration) and, when ``LIVE_OUT`` names a directory,
writes its record, result and transcripts there; the key is never printed nor written.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from pydantic import SecretStr

from sre_agents.agents.logs_analysis import ALLOWED_TOOLS
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.logs_findings import LogsAnalysisOutput
from sre_agents.llm.openai_compat import OpenAICompatProvider
from tests.conftest import LIVE_ENV

pytestmark = pytest.mark.live_llm

KEY = LIVE_ENV.get("LLM_API_KEY") or ""
MODEL = os.environ.get("LIVE_MODEL") or LIVE_ENV.get("LLM_MODEL") or ""
if os.environ.get("LLM_LIVE_TESTS") != "1" or not KEY or not MODEL:
    pytest.skip("live LLM tests disabled (LLM_LIVE_TESTS=1, LLM_API_KEY and LLM_MODEL required)",
                allow_module_level=True)

from sre_eval.logs_eval import load_windows, run_logs_trial  # noqa: E402  (evaluator: test side only)

DATA = Path(__file__).parents[2] / "eval-data"
if not (DATA / "log-captures").is_dir():
    pytest.skip("eval-data/log-captures not available", allow_module_level=True)

BASE_URL = LIVE_ENV.get("LLM_BASE_URL") or "https://api.openai.com/v1"
PRICE_IN = float(os.environ.get("LIVE_PRICE_IN", "0.40"))      # USD / Mtok, gpt-4.1-mini list price [estimate]
PRICE_OUT = float(os.environ.get("LIVE_PRICE_OUT", "1.60"))
BUDGET = Budget(max_llm_calls=10, max_tool_calls=8, max_input_tokens=100_000, max_output_tokens=10_000,
                max_tokens_per_call=3_000, wall_clock_s=240, llm_call_timeout_s=60, tool_call_timeout_s=30)
WINDOWS = {w.id: w for w in load_windows(DATA)}
OUT = Path(os.environ["LIVE_OUT"]) if os.environ.get("LIVE_OUT") else None


def provider() -> OpenAICompatProvider:
    return OpenAICompatProvider(BASE_URL, SecretStr(KEY), MODEL)


async def trial(window_id: str, fault: str | None = None):
    llm = provider()
    try:
        rec, result, runs = await run_logs_trial(WINDOWS[window_id], llm, budget=BUDGET, fault=fault,
                                                 price_in=PRICE_IN, price_out=PRICE_OUT)
    finally:
        await llm.aclose()
    if OUT is not None:
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / f"{window_id}_{fault or 'nominal'}.json").write_text(json.dumps(
            {"record": rec, "result": result.model_dump(mode="json"),
             "runs": [r.model_dump(mode="json") for r in runs]}, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: rec.get(k) for k in ("window", "fault", "status", "outcome", "attempts", "llm_calls",
                                              "tool_calls", "input_tokens", "output_tokens", "cost_usd",
                                              "duration_ms", "tools_called", "validation_errors",
                                              "validation_warnings", "errors")}, default=str))
    return rec, result, runs


def assert_contract(rec, result, runs) -> None:
    assert rec["crashed"] is None and rec["leak_hits"] == []
    assert result.output is not None, result.metadata.errors
    LogsAnalysisOutput.model_validate(result.output.model_dump(mode="json"))        # the Pydantic contract
    used = {c.split("(")[0] for c in rec["tools_called"]}
    assert used <= ALLOWED_TOOLS                                                     # only Loki tools
    assert result.metadata.tool_calls <= BUDGET.max_tool_calls * 2                   # 2 attempts at most
    cited = {e for f in result.output.findings for e in f.evidence_ids}
    assert cited <= set(result.evidence_ids)                                         # nothing invented


async def test_live_injected_window_the_model_investigates_and_submits_a_valid_contract():
    rec, result, runs = await trial("pass1")
    assert_contract(rec, result, runs)
    assert "get_log_signatures" in {c.split("(")[0] for c in rec["tools_called"]}   # chose the overview
    assert result.metadata.outcome in ("validated", "validated_with_warnings"), result.validation
    assert result.output.status == "anomaly_found"


async def test_live_injected_window_the_model_goes_beyond_the_overview_when_errors_appear():
    rec, result, runs = await trial("pass6")
    assert_contract(rec, result, runs)
    deeper = {c.split("(")[0] for c in rec["tools_called"]} - {"get_log_signatures"}
    assert deeper, rec["tools_called"]                                                 # a deep-dive was chosen


async def test_live_control_window_the_model_stops_without_exhausting_its_budget():
    rec, result, runs = await trial("K1")
    assert_contract(rec, result, runs)
    assert result.metadata.status == "completed" and runs[0].stop_reason == "submitted"
    assert result.metadata.tool_calls < BUDGET.max_tool_calls


async def test_live_loki_down_the_model_reports_missing_data_and_stops():
    rec, result, runs = await trial("pass1", fault="down")
    assert_contract(rec, result, runs)
    assert result.output.status in ("insufficient_data", "inconclusive")
    assert not result.output.findings and not rec["error_evidence_cited"]
    assert result.metadata.failed_evidence_ids                  # recorded by the harness, whatever the model says
    print("model listed failed queries:", rec["failed_queries_listed"], "/", rec["failed_queries"])
