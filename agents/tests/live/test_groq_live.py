"""Live tests against the real LLM provider (Groq).  Opt-in and billed/rate-limited:

    docker compose -f agents/compose.yaml --profile live run --rm agent-live-tests

They run the real provider through the real harness with a fake Prometheus (no platform needed), so
every assertion is about the model <-> harness contract.  Skipped unless LLM_LIVE_TESTS=1 and a key is
configured.  The key is read from the environment by Settings and never printed.
"""

from __future__ import annotations

import json
import os
from dataclasses import replace

import pytest
from pydantic import SecretStr

from sre_agents.agents.metrics_analysis import MetricsAgentInput, build_spec
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.findings import MetricsAnalysisOutput
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.base import ChatMessage
from sre_agents.llm.openai_compat import OpenAICompatProvider
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.settings import Settings
from sre_agents.tools.prometheus.tools import build_registry
from tests.conftest import LIVE_ENV
from tests.fakes import FakePrometheus, make_ctx, series, window

pytestmark = pytest.mark.live_llm

KEY = LIVE_ENV.get("LLM_API_KEY") or ""
MODEL = os.environ.get("LIVE_MODEL") or LIVE_ENV.get("LLM_MODEL") or ""
if os.environ.get("LLM_LIVE_TESTS") != "1" or not KEY or not MODEL:
    pytest.skip("live LLM tests disabled (LLM_LIVE_TESTS=1, LLM_API_KEY and LLM_MODEL required)",
                allow_module_level=True)

SETTINGS = Settings(llm_provider="openai_compat", llm_model=MODEL, llm_api_key=SecretStr(KEY),
                    llm_base_url=LIVE_ENV.get("LLM_BASE_URL") or "https://api.groq.com/openai/v1")
W = window()
SYSTEM = ("You are an SRE metrics agent. Investigate with the tools, cite evidence ids exactly as returned and "
          "copy numbers exactly, then call submit_findings.")


def provider(model: str = MODEL, key: SecretStr | None = None) -> OpenAICompatProvider:
    return OpenAICompatProvider(SETTINGS.llm_base_url, key or SETTINGS.llm_api_key, model)


def pool_platform() -> FakePrometheus:
    t0 = W.start.timestamp()

    def fn(promql, start, end):
        incident = start >= t0
        if "db_pool_acquire_timeouts_total" in promql:
            return [series({"service": "order-service"}, [2.0 if incident else 0.0] * 4, start)]
        if "db_pool_utilization" in promql:
            return [series({"service": "order-service"}, [1.0 if incident else 0.2] * 4, start)]
        return [series({"service": "order-service"}, [0.1] * 4, start)]
    return FakePrometheus(series_fn=fn)


async def run_agent(llm, prom, user: str, **budget):
    spec = build_spec(Budget(**{"max_llm_calls": 6, "max_tool_calls": 4, "wall_clock_s": 240, **budget}))
    ctx = make_ctx(prom, W)
    rt = AgentRuntime(llm, build_registry())
    inp = MetricsAgentInput(incident=IncidentInput(title="order-service 5xx"), window=W)
    return await rt.run(spec, inp, system_prompt=SYSTEM, user_messages=[user], ctx=ctx), ctx


# --- Test A: connectivity -------------------------------------------------------------------------
async def test_a_connectivity_and_auth():
    p = provider()
    resp = await p.chat([ChatMessage("user", "Reply with the single word: ok")], [], tool_choice="auto",
                        max_tokens=200, timeout_s=30)
    assert (resp.content or "").strip().lower().startswith("ok")
    assert resp.usage.input_tokens > 0 and resp.model
    assert KEY not in repr(p)
    await p.aclose()


async def test_a_bad_key_fails_once_without_leaking_it():
    bogus = "gsk_" + "0" * 52
    result, _ = await run_agent(provider(key=SecretStr(bogus)), pool_platform(), "Investigate.")
    assert result.status == "failed" and result.usage.llm_calls == 1
    assert "401" in (result.error or "") and bogus not in (result.error or "") and KEY not in (result.error or "")


# --- Test B: tool calling through the harness ------------------------------------------------------
async def test_b_model_selects_a_tool_and_the_harness_round_trips_its_result():
    prom = pool_platform()
    llm = provider()
    result, ctx = await run_agent(llm, prom, "order-service returns 5xx. Check get_database_signals for "
                                             "order-service, then submit findings citing the evidence ids.")
    assert result.status == "completed", (result.status, result.stop_reason, result.error)
    assert "/api/v1/query_range" in prom.paths()            # the tool really ran
    tool_msgs = [m for m in result.transcript if m["role"] == "tool"]
    first = json.loads(tool_msgs[0]["content"])
    assert first["status"] == "ok" and first["tool"] == "get_database_signals"
    out = result.output
    assert isinstance(out, MetricsAnalysisOutput)
    cited = {e for o in out.observations for e in o.evidence_ids}
    assert cited and cited <= set(ctx.ledger.raw)          # it cited ids it received from the harness


async def test_b_invalid_arguments_from_the_model_are_contained():
    """Corrupt the real model's first tool call (as a malicious/buggy model would) and watch the harness."""
    real = provider()

    class Corrupting:
        name, model = real.name, real.model
        done = False

        async def chat(self, messages, tools, **kw):
            resp = await real.chat(messages, tools, **kw)
            if not self.done and resp.tool_calls and resp.tool_calls[0].name != "submit_findings":
                self.done = True
                bad = replace(resp.tool_calls[0], arguments='{"service":"incident-simulator","promql":"up"}')
                resp = replace(resp, tool_calls=(bad, *resp.tool_calls[1:]))
            return resp

        def throttle_delay(self, *a):
            return real.throttle_delay(*a)

        async def aclose(self):
            await real.aclose()

    prom = pool_platform()
    result, _ = await run_agent(Corrupting(), prom, "Check get_database_signals for order-service, then submit.")
    assert "invalid_tool_arguments" in [v.rule for v in result.violations]
    assert result.status in ("completed", "invalid_output", "budget_exhausted")
    assert all("incident-simulator" not in str(r.url) for r in prom.requests)


async def test_b_unknown_model_is_a_clean_api_error():
    result, _ = await run_agent(provider(model="no-such-model-xyz"), pool_platform(), "Investigate.")
    assert result.status == "failed" and result.usage.llm_calls == 1 and "404" in (result.error or "")


# --- Test D: limits are enforced with the real model ----------------------------------------------
async def test_d_llm_timeouts_are_retried_a_bounded_number_of_times():
    result, _ = await run_agent(provider(), pool_platform(), "Investigate.", llm_call_timeout_s=0.01,
                                max_llm_retries=2)
    assert result.status == "failed" and result.usage.llm_calls == 3 and result.usage.llm_retries == 2


async def test_d_call_budget_forces_submission():
    result, _ = await run_agent(provider(), pool_platform(), "Investigate thoroughly, every service.",
                                max_llm_calls=3)
    assert result.usage.llm_calls <= 3
    assert result.status in ("completed", "invalid_output", "budget_exhausted")
    assert result.transcript[-1]["role"] == "tool"


async def test_d_token_budget_stops_after_the_first_call():
    result, _ = await run_agent(provider(), pool_platform(), "Investigate.", max_input_tokens=1_000)
    assert result.status == "budget_exhausted" and result.usage.llm_calls == 1


async def test_d_wall_clock():
    result, _ = await run_agent(provider(), pool_platform(), "Investigate.", wall_clock_s=0.3)
    assert result.status == "timeout"
