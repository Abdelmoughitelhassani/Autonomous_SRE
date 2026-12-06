from __future__ import annotations

import json

import httpx
import pytest
from pydantic import SecretStr

from sre_agents.llm.base import ChatMessage, LLMError, ToolCall, ToolSpec
from sre_agents.llm.openai_compat import OpenAICompatProvider

KEY = "gsk_" + "Zz9Yy8Xx" * 6
TOOLS = [ToolSpec("get_golden_signals", "d", {"type": "object", "properties": {}, "additionalProperties": False})]


def provider(handler):
    return OpenAICompatProvider("https://api.groq.com/openai/v1", SecretStr(KEY), "test-model",
                                transport=httpx.MockTransport(handler))


async def test_request_shape_and_response_parsing():
    seen = {}

    def handler(request):
        seen["auth"] = request.headers["authorization"]
        seen["url"] = str(request.url)
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "model": "test-model", "usage": {"prompt_tokens": 321, "completion_tokens": 12},
            "choices": [{"finish_reason": "tool_calls", "message": {"content": None, "tool_calls": [
                {"id": "c1", "type": "function",
                 "function": {"name": "get_golden_signals", "arguments": "{\"service\":\"order-service\"}"}}]}}]})

    p = provider(handler)
    msgs = [ChatMessage("system", "s"), ChatMessage("user", "u"),
            ChatMessage("assistant", None, (ToolCall("c0", "get_golden_signals", "{}"),)),
            ChatMessage("tool", "{}", tool_call_id="c0")]
    resp = await p.chat(msgs, TOOLS, tool_choice="submit_findings", max_tokens=500, timeout_s=5)
    assert seen["url"] == "https://api.groq.com/openai/v1/chat/completions"
    assert seen["auth"] == f"Bearer {KEY}"
    body = seen["body"]
    assert body["model"] == "test-model" and body["temperature"] == 0.0 and body["max_tokens"] == 500
    assert body["tool_choice"] == {"type": "function", "function": {"name": "submit_findings"}}
    assert body["messages"][2]["tool_calls"][0]["function"]["name"] == "get_golden_signals"
    assert body["messages"][3] == {"role": "tool", "content": "{}", "tool_call_id": "c0"}
    assert resp.tool_calls[0].name == "get_golden_signals" and resp.usage.input_tokens == 321
    assert KEY not in repr(p)


@pytest.mark.parametrize("status,retryable", [(429, True), (500, True), (503, True), (400, False), (401, False)])
async def test_http_errors_are_classified_and_never_echo_the_key(status, retryable):
    def handler(request):
        return httpx.Response(status, headers={"retry-after": "2"},
                              json={"error": {"message": f"bad key {KEY} for Authorization: Bearer {KEY}"}})
    with pytest.raises(LLMError) as exc:
        await provider(handler).chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=10, timeout_s=5)
    assert exc.value.retryable is retryable and exc.value.status_code == status
    assert KEY not in str(exc.value)
    if status == 429:
        assert exc.value.retry_after_s == 2.0


async def test_timeouts_and_malformed_responses_are_retryable():
    def timeout(request):
        raise httpx.ReadTimeout("slow", request=request)
    with pytest.raises(LLMError) as exc:
        await provider(timeout).chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=10, timeout_s=1)
    assert exc.value.retryable

    def malformed(request):
        return httpx.Response(200, json={"choices": []})
    with pytest.raises(LLMError, match="malformed"):
        await provider(malformed).chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=10, timeout_s=1)


def test_parse_duration():
    from sre_agents.llm.openai_compat import parse_duration
    assert parse_duration("28.035s") == pytest.approx(28.035)
    assert parse_duration("5m45.6s") == pytest.approx(345.6)
    assert parse_duration("120ms") == pytest.approx(0.12)
    assert parse_duration("1h2m") == pytest.approx(3720)
    assert parse_duration("soon") is None


async def test_rate_limit_headers_drive_the_throttle():
    now = [1000.0]

    def handler(request):
        return httpx.Response(200, headers={"x-ratelimit-remaining-tokens": "2000", "x-ratelimit-reset-tokens": "20s"},
                              json={"choices": [{"message": {"content": "ok"}}], "usage": {}})

    p = OpenAICompatProvider("https://api.groq.com/openai/v1", SecretStr(KEY), "m",
                             transport=httpx.MockTransport(handler), clock=lambda: now[0])
    msgs = [ChatMessage("user", "x" * 6000)]
    assert p.throttle_delay(msgs, [], 100) == 0.0                 # nothing known yet
    await p.chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=10, timeout_s=5)
    assert p.throttle_delay(msgs, [], 100) == pytest.approx(20.5)  # ~2600 tokens > 2000 remaining
    assert p.throttle_delay([ChatMessage("user", "hi")], [], 100) == 0.0
    now[0] += 25
    assert p.throttle_delay(msgs, [], 100) == 0.0                 # window reset


async def test_groq_429_body_wait_413_and_tool_use_failed():
    body_429 = {"error": {"message": "Rate limit reached for model `m` in organization `org_01abcDEF` on tokens per "
                                     "minute (TPM): Limit 8000, Used 6361, Requested 5377. Please try again in 28.035s.",
                          "type": "tokens", "code": "rate_limit_exceeded"}}
    responses = iter([httpx.Response(429, json=body_429),
                      httpx.Response(413, json={"error": {"message": "Request too large", "code": "rate_limit_exceeded"}}),
                      httpx.Response(400, json={"error": {"message": "Failed to call a function",
                                                          "code": "tool_use_failed"}})])
    p = provider(lambda r: next(responses))
    with pytest.raises(LLMError) as e429:
        await p.chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=10, timeout_s=5)
    assert e429.value.retryable and e429.value.retry_after_s == pytest.approx(28.035)
    assert "org_01abcDEF" not in str(e429.value)
    with pytest.raises(LLMError) as e413:
        await p.chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=10, timeout_s=5)
    assert not e413.value.retryable and "token window" in str(e413.value)
    with pytest.raises(LLMError) as e400:
        await p.chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=10, timeout_s=5)
    assert e400.value.retryable and "tool_use_failed" in str(e400.value)


def test_factory_builds_the_configured_provider_and_never_falls_back():
    from sre_agents.llm.factory import build_provider
    from sre_agents.llm.offline import OfflineHeuristicLLM
    from sre_agents.settings import ConfigError, Settings
    p = build_provider(Settings(llm_provider="openai_compat", llm_model="openai/gpt-oss-120b",
                                llm_api_key=SecretStr(KEY), llm_reasoning_effort="low"))
    assert isinstance(p, OpenAICompatProvider) and p.model == "openai/gpt-oss-120b"
    with pytest.raises(ConfigError):              # missing key: refuse to start, no offline fallback
        build_provider(Settings(llm_provider="openai_compat", llm_model="m"))
    assert isinstance(build_provider(Settings(llm_provider="offline")), OfflineHeuristicLLM)


async def test_reasoning_effort_is_sent_only_when_configured():
    seen = []

    def handler(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})
    for effort in ("", "low"):
        p = OpenAICompatProvider("https://x.test/v1", SecretStr(KEY), "m", reasoning_effort=effort,
                                 transport=httpx.MockTransport(handler))
        await p.chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=10, timeout_s=5)
    assert "reasoning_effort" not in seen[0] and seen[1]["reasoning_effort"] == "low"


async def test_requests_that_can_never_fit_the_window_are_not_retried():
    msg = ("Request too large for model `qwen/qwen3.8-27b` in organization `org_x` on output tokens per minute "
           "(OTPM): Limit 1000, Requested 1760. The request's expected output tokens exceed the enforced limit; "
           "reduce max_tokens")
    p = provider(lambda r: httpx.Response(429, json={"error": {"message": msg, "code": "rate_limit_exceeded"}}))
    with pytest.raises(LLMError) as exc:
        await p.chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=2000, timeout_s=5)
    assert exc.value.retryable is False and "per-minute limits" in str(exc.value)


async def test_tool_use_failed_feeds_the_reason_back_and_resamples():
    """Groq validates tool arguments itself and answers 400 tool_use_failed: a blind temp-0 retry repeats it."""
    seen = []
    replies = iter([
        httpx.Response(400, json={"error": {"code": "tool_use_failed", "message": "Tool call validation failed: "
                       "parameters for tool submit_findings did not match schema: /affected_services/2"}}),
        httpx.Response(200, json={"choices": [{"message": {"content": None, "tool_calls": [
            {"id": "s", "function": {"name": "submit_findings", "arguments": "{}"}}]}}]})])

    def handler(request):
        seen.append(json.loads(request.content))
        return next(replies)

    from sre_agents.agents.metrics_analysis import MetricsAgentInput, build_spec
    from sre_agents.contracts.agent import Budget
    from sre_agents.contracts.incident import IncidentInput
    from sre_agents.runtime.runtime import AgentRuntime
    from sre_agents.tools.prometheus.tools import build_registry
    from tests.fakes import FakePrometheus, make_ctx, window

    async def no_sleep(_):
        return None
    p = OpenAICompatProvider("https://x.test/v1", SecretStr(KEY), "m", transport=httpx.MockTransport(handler))
    rt = AgentRuntime(p, build_registry(), sleep=no_sleep)
    await rt.run(build_spec(Budget(max_llm_calls=4)), MetricsAgentInput(incident=IncidentInput(title="t x"),
                 window=window()), system_prompt="s", user_messages=["u"], ctx=make_ctx(FakePrometheus()))
    assert seen[0]["temperature"] == 0.0 and seen[1]["temperature"] == 0.4
    assert "did not match schema: /affected_services/2" in seen[1]["messages"][-1]["content"]


def test_token_estimate_is_calibrated_on_raw_text():
    from sre_agents.llm.base import estimate_tokens
    msgs = [ChatMessage("tool", json.dumps({"k": "v" * 3500}), tool_call_id="x")]   # JSON inside JSON
    assert 950 <= estimate_tokens(msgs, []) <= 1100        # ~3.5 chars/token, no double escaping


async def test_output_parse_failed_is_a_retryable_model_output_error():
    p = provider(lambda r: httpx.Response(400, json={"error": {"code": "output_parse_failed",
                                                               "message": "Parsing failed."}}))
    with pytest.raises(LLMError) as exc:
        await p.chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=10, timeout_s=5)
    assert exc.value.retryable and exc.value.code == "output_parse_failed" and exc.value.hint


async def test_daily_quota_exhaustion_is_not_retried():
    msg = ("Rate limit reached for model `openai/gpt-oss-120b` in organization `org_x` on tokens per day (TPD): "
           "Limit 200000, Used 198789, Requested 3300. Please try again in 15m2.448s.")
    p = provider(lambda r: httpx.Response(429, json={"error": {"message": msg, "code": "rate_limit_exceeded"}}))
    with pytest.raises(LLMError) as exc:
        await p.chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=10, timeout_s=5)
    assert exc.value.retryable is False and exc.value.retry_after_s == pytest.approx(902.448)
    assert "quota exhausted" in str(exc.value) and "org_x" not in str(exc.value)


async def test_response_schema_is_sent_as_strict_structured_output():
    seen = []

    def handler(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})
    p = OpenAICompatProvider("https://x.test/v1", SecretStr(KEY), "m", transport=httpx.MockTransport(handler))
    await p.chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=10, timeout_s=5,
                 response_schema={"type": "object", "properties": {}, "required": [], "additionalProperties": False})
    rf = seen[0]["response_format"]
    assert rf["type"] == "json_schema" and rf["json_schema"]["strict"] is True and "tools" not in seen[0]
