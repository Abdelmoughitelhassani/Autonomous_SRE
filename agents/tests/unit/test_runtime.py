"""Execution harness: every limit is enforced in code, whatever the model does."""

from __future__ import annotations

import asyncio
import json

import pytest

from sre_agents.agents.metrics_analysis import MetricsAgentInput, build_spec
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.base import LLMError, LLMResponse, LLMUsage, ToolCall
from sre_agents.llm.scripted import RecordedCall, ScriptedLLM, text, tool_call
from sre_agents.runtime.runtime import AgentRuntime, InvalidAgentInput
from sre_agents.tools.prometheus.tools import build_registry
from sre_agents.topology import APP_SERVICES as APP
from tests.fakes import FakePrometheus, make_ctx, window

DONE = {"status": "no_anomaly", "summary": "nothing deviates from the baseline"}


def agent_input():
    return MetricsAgentInput(incident=IncidentInput(title="checkout errors"), window=window())


async def run(llm, prom=None, **budget):
    async def no_sleep(_):
        return None
    prom = prom or FakePrometheus()
    ctx = make_ctx(prom)
    spec = build_spec(Budget(**{"max_llm_calls": 6, "max_tool_calls": 6, **budget}))
    rt = AgentRuntime(llm, build_registry(), price_input_per_mtok=1.0, price_output_per_mtok=2.0, sleep=no_sleep)
    result = await rt.run(spec, agent_input(), system_prompt="sys", user_messages=["go"], ctx=ctx)
    return result, ctx, prom


async def test_happy_path_tool_then_submit():
    llm = ScriptedLLM([tool_call("get_golden_signals", {"service": "order-service"}), tool_call("submit_findings", DONE)])
    result, ctx, prom = await run(llm)
    assert result.status == "completed" and result.output.status == "no_anomaly"
    assert result.usage.llm_calls == 2 and result.usage.tool_calls == 1
    assert len(result.evidence_ids) == 6 and all(e in ctx.ledger for e in result.evidence_ids)
    assert result.usage.estimated_cost_usd == pytest.approx((200 * 1.0 + 40 * 2.0) / 1e6)
    # the model only ever saw the allowlisted tools + submit
    offered = {t.name for t in llm.calls[0].tools}
    assert offered == set(build_spec(Budget()).allowed_tools) | {"submit_findings"}
    assert "triage_overview" not in offered
    # every tool call got a tool response (OpenAI protocol)
    tool_msgs = [m for m in result.transcript if m["role"] == "tool"]
    assert [m["tool_call_id"] for m in tool_msgs] == ["call_get_golden_signals", "call_submit_findings"]


@pytest.mark.parametrize("name,args", [
    ("http_get", {"url": "http://incident-simulator:8000/scenarios/db_pool_exhaustion/ground-truth"}),
    ("run_shell", {"cmd": "docker ps"}),
    ("start_scenario", {"scenario_id": "db_pool_exhaustion"}),
    ("restart_service", {"service": "order-service"}),
    ("query_promql", {"promql": "fault_injection_active"}),
    ("triage_overview", {}),
])
async def test_forbidden_tools_are_refused_and_recorded(name, args):
    llm = ScriptedLLM([tool_call(name, args), tool_call("submit_findings", DONE)])
    result, _, prom = await run(llm)
    assert result.status == "completed"
    assert [v.rule for v in result.violations] == ["tool_not_allowed"]
    assert result.usage.tool_calls == 0
    assert prom.requests == []          # nothing at all was sent anywhere
    reply = json.loads(next(m for m in result.transcript if m["role"] == "tool")["content"])
    assert reply["status"] == "error"


@pytest.mark.parametrize("args", [
    {"service": "order-service", "promql": "fault_injection_active"},
    {"service": "incident-simulator"},
    {"service": 'order-service"} or fault_injection_active or up{x="'},
    "not json",
])
async def test_raw_promql_and_bad_arguments_never_reach_prometheus(args):
    llm = ScriptedLLM([tool_call("get_golden_signals", args), tool_call("submit_findings", DONE)])
    result, _, prom = await run(llm)
    assert [v.rule for v in result.violations] == ["invalid_tool_arguments"]
    assert prom.requests == []


async def test_policy_violations_abort_the_run():
    llm = ScriptedLLM([tool_call("http_get", {}, "a"), tool_call("run_shell", {}, "b"),
                       tool_call("start_scenario", {}, "c"), tool_call("submit_findings", DONE)])
    result, _, _ = await run(llm)
    assert result.status == "aborted_policy" and result.output is None
    assert len(llm.calls) == 3


async def test_repeated_calls_are_not_executed_twice():
    call = tool_call("get_runtime_signals", {"service": "payment-service"})
    llm = ScriptedLLM([call, call, tool_call("submit_findings", DONE)])
    result, _, prom = await run(llm)
    assert result.usage.tool_calls == 1
    assert [v.rule for v in result.violations] == ["repeated_call"]
    assert prom.paths().count("/api/v1/query_range") == 2 * 7   # 7 runtime templates x (incident + baseline)


def assert_tool_protocol(transcript):
    """OpenAI protocol: an assistant message with N tool calls is followed by exactly its N tool replies."""
    i = 0
    while i < len(transcript):
        m = transcript[i]
        if m["role"] == "assistant" and m.get("tool_calls"):
            ids = [c["id"] for c in m["tool_calls"]]
            replies = transcript[i + 1: i + 1 + len(ids)]
            assert [r["role"] for r in replies] == ["tool"] * len(ids), transcript[i:i + 1 + len(ids)]
            assert [r["tool_call_id"] for r in replies] == ids
            i += len(ids)
        i += 1


async def test_tool_budget_forces_submission():
    llm = ScriptedLLM([tool_call("get_golden_signals", {"service": "order-service"}),
                       tool_call("get_golden_signals", {"service": "payment-service"}),
                       tool_call("submit_findings", DONE)])
    result, _, _ = await run(llm, max_tool_calls=1)
    assert result.status == "completed" and result.usage.tool_calls == 1
    assert "tool_budget_exhausted" in [v.rule for v in result.violations]
    assert llm.calls[-1].tool_choice == "submit_findings"
    assert [t.name for t in llm.calls[-1].tools] == ["submit_findings"]
    assert_tool_protocol(result.transcript)
    assert any(m["role"] == "user" and "Budget nearly exhausted" in (m["content"] or "") for m in result.transcript)


async def test_last_llm_call_is_reserved_for_a_forced_submission():
    steps = [tool_call("get_golden_signals", {"service": s}) for s in
             ("order-service", "payment-service", "inventory-service")] + [tool_call("submit_findings", DONE)]
    llm = ScriptedLLM(steps)
    result, _, _ = await run(llm, max_llm_calls=4)
    # 2 calls are reserved (forced submit + one retry); a non-submit answer while finalising gets nothing run
    assert result.status == "completed" and len(llm.calls) == 4 and result.usage.tool_calls == 2
    assert [c.tool_choice for c in llm.calls] == ["auto", "auto", "submit_findings", "submit_findings"]


async def test_llm_call_budget_is_a_hard_limit():
    llm = ScriptedLLM([text("thinking...")] * 10)
    result, _, _ = await run(llm, max_llm_calls=3)
    assert result.status == "budget_exhausted" and len(llm.calls) == 3


async def test_token_budget_is_a_hard_limit():
    big = LLMResponse(content=None, tool_calls=(ToolCall("x", "get_golden_signals", '{"service":"order-service"}'),),
                      usage=LLMUsage(input_tokens=5_000, output_tokens=10))
    llm = ScriptedLLM([big, LLMResponse(content="still thinking", usage=LLMUsage(5_000, 10))])
    result, _, _ = await run(llm, max_input_tokens=1_000, max_llm_calls=10)
    assert result.status == "budget_exhausted" and "token" in result.stop_reason
    # hardening 2026-12-03 (F3): the input projection refuses a request whose prompt alone overruns the budget, so not
    # even the first call is sent here (before: one call was sent and crossed the limit, then the run stopped)
    assert len(llm.calls) == 0


async def test_wall_clock_timeout():
    class Slow(ScriptedLLM):
        async def chat(self, *a, **k):
            await asyncio.sleep(5)

    result, _, _ = await run(Slow([]), wall_clock_s=0.2, llm_call_timeout_s=10)
    assert result.status == "timeout"


async def test_tool_timeout_is_reported_to_the_model_and_run_continues():
    prom = FakePrometheus(delay_s=0.5)
    llm = ScriptedLLM([tool_call("get_golden_signals", {"service": "order-service"}), tool_call("submit_findings", DONE)])
    result, _, _ = await run(llm, prom, tool_call_timeout_s=0.1)
    assert result.status == "completed"
    reply = json.loads([m for m in result.transcript if m["role"] == "tool"][0]["content"])
    assert "timed out" in reply["error"]


async def test_retryable_errors_are_retried_within_budget():
    llm = ScriptedLLM([LLMError("HTTP 429", retryable=True, status_code=429, retry_after_s=0.0),
                       tool_call("submit_findings", DONE)])
    result, _, _ = await run(llm)
    assert result.status == "completed" and result.usage.llm_retries == 1 and result.usage.llm_calls == 2


async def test_non_retryable_errors_fail_cleanly():
    llm = ScriptedLLM([LLMError("LLM HTTP 401: invalid api key", retryable=False, status_code=401)])
    result, _, _ = await run(llm)
    assert result.status == "failed" and result.stop_reason == "llm_error" and len(llm.calls) == 1


async def test_retries_are_bounded():
    llm = ScriptedLLM([LLMError("HTTP 503", retryable=True)] * 10)
    result, _, _ = await run(llm, max_llm_retries=2)
    assert result.status == "failed" and len(llm.calls) == 3


async def test_invalid_output_gets_one_repair_round():
    bad = {"status": "anomaly_found", "summary": "x"}            # summary too short
    llm = ScriptedLLM([tool_call("submit_findings", bad), tool_call("submit_findings", DONE)])
    result, _, _ = await run(llm)
    assert result.status == "completed" and "invalid_output" in [v.rule for v in result.violations]
    llm = ScriptedLLM([tool_call("submit_findings", bad)] * 3)
    result, _, _ = await run(llm)
    assert result.status == "invalid_output" and len(llm.calls) == 2


async def test_text_answers_are_nudged_then_finalised():
    llm = ScriptedLLM([text("The root cause is X."), text("Really, X."), tool_call("submit_findings", DONE)])
    result, _, _ = await run(llm)
    assert result.status == "completed"
    assert llm.calls[-1].tool_choice == "submit_findings"


async def test_input_is_validated():
    rt = AgentRuntime(ScriptedLLM([]), build_registry())
    with pytest.raises(InvalidAgentInput):
        await rt.run(build_spec(Budget()), IncidentInput(title="wrong model"), system_prompt="", user_messages=[],
                     ctx=make_ctx(FakePrometheus()))


async def test_a_retry_never_consumes_the_reserved_submission_call():
    """Real Groq run: 429s on late calls used to burn the reserved call -> no findings at all."""
    llm = ScriptedLLM([tool_call("get_golden_signals", {"service": "order-service"}, "a"),
                       tool_call("get_golden_signals", {"service": "payment-service"}, "b"),
                       LLMError("HTTP 429", retryable=True, status_code=429, retry_after_s=0.0),
                       tool_call("submit_findings", DONE)])
    result, _, _ = await run(llm, max_llm_calls=5)
    assert result.status == "completed" and result.usage.llm_calls == 4
    assert [c.tool_choice for c in llm.calls] == ["auto", "auto", "auto", "submit_findings"]


async def test_provider_throttle_waits_without_spending_calls():
    waits = []

    class Throttled(ScriptedLLM):
        def throttle_delay(self, messages, tools, max_tokens):
            return 7.5 if len(self.calls) == 1 else 0.0

    async def fake_sleep(s):
        waits.append(s)

    llm = Throttled([tool_call("get_golden_signals", {"service": "order-service"}), tool_call("submit_findings", DONE)])
    rt = AgentRuntime(llm, build_registry(), sleep=fake_sleep)
    result = await rt.run(build_spec(Budget(max_llm_calls=3)), agent_input(), system_prompt="s", user_messages=["u"],
                          ctx=make_ctx(FakePrometheus()))
    assert result.status == "completed" and result.usage.llm_calls == 2 and waits == [7.5]


async def test_llm_failure_is_reported_never_replaced_by_offline():
    class FailingRemote(ScriptedLLM):
        name = "openai_compat"
        model = "remote-model"

    llm = FailingRemote([LLMError("LLM HTTP 401: invalid api key", retryable=False, status_code=401)])
    result, _, _ = await run(llm)
    assert result.status == "failed" and result.output is None
    assert (result.provider, result.model) == ("openai_compat", "remote-model")


async def test_deadline_forces_submission_before_the_wall_clock_kills_the_run():
    """Real Groq runs hit the 300 s wall clock while rate-limited, with no findings at all."""
    class Slow(ScriptedLLM):
        """Keeps investigating unless the harness forces the submission (like a real provider would)."""

        async def chat(self, messages, tools, *, tool_choice, max_tokens, timeout_s):
            await asyncio.sleep(0.3)
            self.calls.append(RecordedCall(list(messages), list(tools), tool_choice, max_tokens))
            if tool_choice == "submit_findings":
                return tool_call("submit_findings", DONE)
            n = len(self.calls)
            tool = ("get_golden_signals", "get_runtime_signals", "get_database_signals", "get_route_breakdown")[n // 4 % 4]
            return tool_call(tool, {"service": APP[n % 4]}, f"c{n}")

    llm = Slow([])
    async def no_sleep(_):
        return None
    rt = AgentRuntime(llm, build_registry(), sleep=no_sleep)
    spec = build_spec(Budget(max_llm_calls=40, max_tool_calls=40, wall_clock_s=4.0, llm_call_timeout_s=10))
    result = await rt.run(spec, agent_input(), system_prompt="s", user_messages=["u"], ctx=make_ctx(FakePrometheus()))
    assert result.status == "completed", result.stop_reason
    assert llm.calls[-1].tool_choice == "submit_findings" and result.usage.duration_ms < 4000
    assert_tool_protocol(result.transcript)


async def test_context_cap_summarises_old_tool_results_and_keeps_evidence_ids():
    from tests.fakes import series
    many = FakePrometheus(series_fn=lambda q, s, e: [series({"service": "order-service", "route": f"/r{i}"},
                                                            [float(i), float(i)], s) for i in range(12)])
    steps = [tool_call(n, {"service": "order-service"}, n) for n in
             ("get_route_breakdown", "get_database_signals", "get_dependency_signals")]
    llm = ScriptedLLM([*steps, tool_call("submit_findings", DONE)])
    result, ctx, _ = await run(llm, many, max_context_tokens=3500, max_llm_calls=8)
    assert result.status == "completed"
    compacted = [json.loads(m["content"]) for m in result.transcript
                 if m["role"] == "tool" and m["content"].startswith('{"compacted"')]
    assert compacted, "older tool results should have been summarised"
    ids = {e["evidence_id"] for c in compacted for e in c["evidence"]}
    assert ids and ids <= set(ctx.ledger.raw)
    from sre_agents.llm.base import estimate_tokens
    last_request = llm.calls[-1]
    assert estimate_tokens(last_request.messages, last_request.tools) <= 3500 + 1500  # within cap (+ last result)


async def test_structured_final_output_mode():
    """LLM_FINAL_OUTPUT_MODE=json_schema: the forced submission is a strict structured output, not a tool call."""
    from sre_agents.llm.base import LLMResponse, LLMUsage

    class Structured(ScriptedLLM):
        async def chat(self, messages, tools, *, tool_choice, max_tokens, timeout_s, response_schema=None):
            self.calls.append(RecordedCall(list(messages), list(tools), tool_choice, max_tokens))
            self.schemas = getattr(self, "schemas", []) + [response_schema]
            if response_schema is None:
                return tool_call("get_golden_signals", {"service": APP[len(self.calls) % 4]}, f"c{len(self.calls)}")
            bad = len([s for s in self.schemas if s]) == 1
            body = {"status": "no_anomaly", "summary": "x" if bad else "nothing deviates", "observations": None,
                    "hypotheses": None, "affected_services": None, "uncertainties": None}
            return LLMResponse(content=json.dumps(body), usage=LLMUsage(10, 10))

    llm = Structured([])
    async def no_sleep(_):
        return None
    rt = AgentRuntime(llm, build_registry(), final_output_mode="json_schema", sleep=no_sleep)
    result = await rt.run(build_spec(Budget(max_llm_calls=5)), agent_input(), system_prompt="s", user_messages=["u"],
                          ctx=make_ctx(FakePrometheus()))
    assert result.status == "completed" and result.output.status == "no_anomaly"
    finals = [i for i, s in enumerate(llm.schemas) if s]
    assert len(finals) == 2                                     # one invalid (summary too short) + the repair
    assert all(llm.calls[i].tools == [] for i in finals)        # no tool offered when structured
    assert "invalid_output" in [v.rule for v in result.violations]
    schema = llm.schemas[finals[0]]

    def closed(node):
        if isinstance(node, dict):
            if node.get("type") == "object" and "properties" in node:
                assert node["additionalProperties"] is False and set(node["required"]) == set(node["properties"])
            for v in node.values():
                closed(v)
        elif isinstance(node, list):
            for v in node:
                closed(v)
    closed(schema)


def test_runtime_rejects_unknown_final_mode():
    with pytest.raises(ValueError):
        AgentRuntime(ScriptedLLM([]), build_registry(), final_output_mode="free_text")
