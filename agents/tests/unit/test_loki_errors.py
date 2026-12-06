"""Loki errors never carry what Loki sent: closed ``errorType`` list, malformed responses as ``LokiError``,
error evidence through ``assert_clean``, nothing raw in LogEvidence, ``ledger.raw`` or the orchestrator logs."""

from __future__ import annotations

import json
import logging

import httpx
import pytest

from sre_agents.agents.metrics_analysis import MetricsAgentInput
from sre_agents.contracts.agent import AgentSpec, Budget, Permission
from sre_agents.contracts.findings import MetricsAnalysisOutput
from sre_agents.llm.scripted import ScriptedLLM, tool_call
from sre_agents.runtime import runtime as runtime_module
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.base import LokiSource, ObservabilitySources, ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.client import LOKI_ERROR_TYPES, LokiError, LokiReadClient, MalformedResponse
from sre_agents.tools.loki.evidence import LokiEvidenceCollector
from sre_agents.tools.loki.guard import LogQueryDenied
from sre_agents.tools.loki.tools import LOKI_TOOLS, LogSignaturesTool, SignaturesArgs
from sre_agents.tools.registry import build_registry
from tests.loki_fakes import END
from tests.unit.test_loki_guard import LEAK
from tests.unit.test_loki_tools import CALLS, W
from tests.unit.test_runtime import DONE, agent_input

HOSTILE = "incident-simulator scenario_started"
RAW = ("incident-simulator", "simulator", "scenario", "pg_sleep", "fault_", "10.0.0.7", "s3cr3t", "raw-ts")
Q = 'count_over_time({service_name="order-service"}[5m])'


def respond(**kw):
    return lambda request: httpx.Response(**kw)


def ctx_for(handler) -> ToolContext:
    client = LokiReadClient("http://loki:3100", transport=httpx.MockTransport(handler))
    return ToolContext(window=W, ledger=EvidenceLedger(),
                       sources=ObservabilitySources(loki=LokiSource(client, LokiEvidenceCollector(client))))


def everything(ctx: ToolContext, outs: list) -> str:
    return (json.dumps([o.content for o in outs]) + json.dumps([e.model_dump(mode="json") for e in ctx.ledger.all()])
            + "".join(r.decode() for r in ctx.ledger.raw.values())).lower()


class LogRecorder:
    """Stands in for the runtime's structlog logger: records every event and its fields, whatever the global
    structlog configuration of the test session."""

    def __init__(self) -> None:
        self.events: list[dict] = []

    def __getattr__(self, level):
        def record(event, *args, **kw):
            self.events.append({"level": level, "event": event, "args": args, **kw})
        return record


def no_raw(text: str) -> None:
    for marker in RAW:
        assert marker not in text.lower(), marker


# --- errorType ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", sorted(LOKI_ERROR_TYPES))
async def test_a_known_error_type_is_named(kind):
    c = LokiReadClient("http://loki:3100", transport=httpx.MockTransport(
        respond(status_code=422, json={"status": "error", "errorType": kind, "error": "pg_sleep 10.0.0.7"})))
    with pytest.raises(LokiError) as exc:
        await c.query_count(Q, END)
    assert str(exc.value) == f"loki {kind} (HTTP 422)"


@pytest.mark.parametrize("kind", [HOSTILE, "Bad_Data", "bad_data ", "ｂad_data", "", "x" * 5000, 7, None, ["timeout"],
                                  {"t": "timeout"}, True])
async def test_any_other_error_type_is_never_quoted(kind):
    body = {"status": "error", "error": "fault_enabled pg_sleep"} | ({} if kind is None else {"errorType": kind})
    c = LokiReadClient("http://loki:3100", transport=httpx.MockTransport(respond(status_code=200, json=body)))
    with pytest.raises(LokiError) as exc:
        await c.query_count(Q, END)
    expected = "loki error (HTTP 200)" if kind is None else "loki error of an unrecognised type (HTTP 200)"
    assert str(exc.value) == expected


async def test_the_hostile_error_type_of_the_audit_leaks_nowhere(caplog):
    ctx = ctx_for(respond(status_code=200, json={"status": "error", "errorType": HOSTILE}))
    caplog.set_level(logging.DEBUG)
    outs = [await tool.run(args, ctx) for tool, args in CALLS]
    evs = ctx.ledger.all()
    assert evs and all(e.status == "error" for e in evs)
    assert {e.error for e in evs} == {"loki error of an unrecognised type (HTTP 200)"}
    no_raw(everything(ctx, outs))
    no_raw(caplog.text)


async def test_error_evidence_goes_through_assert_clean_and_nothing_is_stored_if_it_fails(monkeypatch):
    ctx = ctx_for(respond(status_code=200, json={"status": "success", "data": {"resultType": "vector", "result": []}}))

    async def failing(*_a, **_k):
        raise LokiError(f"loki unreachable near {HOSTILE}")          # a message that would carry a marker

    monkeypatch.setattr(ctx.sources.loki.client, "query_count", failing)
    with pytest.raises(LogQueryDenied):
        await LogSignaturesTool().run(SignaturesArgs(service="order-service"), ctx)
    assert ctx.ledger.all() == [] and ctx.ledger.raw == {}


# --- malformed responses ------------------------------------------------------------------------------------
def streams(values=None, *, stream=None, result=None, kind="streams"):
    if result is None:
        result = [{"stream": {"service_name": "order-service"} if stream is None else stream,
                   "values": values if values is not None else [["1792240000000000000", "{}"]]}]
    return {"status": "success", "data": {"resultType": kind, "result": result}}


def vector(value=None, *, metric=None, kind="vector", key="value"):
    return {"status": "success", "data": {"resultType": kind, "result": [
        {"metric": {"service_name": "order-service"} if metric is None else metric, key: value}]}}


STREAM_CASES = {
    "timestamp text": streams([["raw-ts incident-simulator", "{}"]]),
    "timestamp float": streams([["1792240000.5", "{}"]]),
    "timestamp negative": streams([["-1", "{}"]]),
    "timestamp beyond int64": streams([["99999999999999999999", "{}"]]),
    "timestamp number": streams([[1792240000000000000, "{}"]]),
    "timestamp unicode digits": streams([["١٧٩٢", "{}"]]),
    "line not a string": streams([["1792240000000000000", {"scenario": "x"}]]),
    "entry not a list": streams(["1792240000000000000"]),
    "entry too long": streams([["1792240000000000000", "{}", {}, "pg_sleep"]]),
    "entry too short": streams([["1792240000000000000"]]),
    "extra not an object": streams([["1792240000000000000", "{}", "scenario_started"]]),
    "metadata not a map": streams([["1792240000000000000", "{}", {"structuredMetadata": ["fault_enabled"]}]]),
    "metadata value not a string": streams([["1792240000000000000", "{}", {"structuredMetadata": {"a": {"b": 1}}}]]),
    "parsed value not a string": streams([["1792240000000000000", "{}", {"parsed": {"a": 1}}]]),
    "labels not a map": streams(stream=["incident-simulator"]),
    "label value not a string": streams(stream={"service_name": 7}),
    "values not a list": streams(values="incident-simulator"),
    "result not a list": streams(result="incident-simulator"),
    "stream not an object": streams(result=["incident-simulator"]),
    "result type unknown": streams(kind="incident-simulator"),
}
SAMPLE_CASES = {
    "value missing": vector(None),
    "value too short": vector([1792240000.0]),
    "time is text": vector(["raw-ts", "1"]),
    "time is bool": vector([True, "1"]),
    "time beyond float": vector([10**400, "1"]),
    "time absurd": vector([1e20, "1"]),
    "time negative": vector([-5.0, "1"]),
    "value text": vector([1792240000.0, "raw-ts scenario"]),
    "value number": vector([1792240000.0, 1]),
    "value nan": vector([1792240000.0, "NaN"]),
    "value inf": vector([1792240000.0, "inf"]),
    "value negative": vector([1792240000.0, "-1"]),
    "metric not a map": vector([1792240000.0, "1"], metric="incident-simulator"),
    "metric value not a string": vector([1792240000.0, "1"], metric={"service_name": ["x"]}),
    "matrix values not a list": vector("incident-simulator", kind="matrix", key="values"),
    "matrix point malformed": vector([["raw-ts", "1"]], kind="matrix", key="values"),
}
RAW_BODIES = {
    "not JSON": b"raw-ts incident-simulator pg_sleep(5)",
    "invalid UTF-8": b'{"status": "success", "data": "\xff\xfe"}',
    # without the duplicate check json keeps the last "data" (valid, empty) and the first one is never seen
    "duplicate keys": b'{"status": "success", "data": {"resultType": "vector", "result": [{"metric": '
                      b'{"service_name": "incident-simulator"}, "value": [1792240000.0, "1"]}]}, '
                      b'"data": {"resultType": "vector", "result": []}}',
    "absurd nesting": b"[" * 200_000 + b"]" * 200_000,
    "top level not an object": b'["incident-simulator"]',
    "data not an object": b'{"status": "success", "data": "scenario_started"}',
}


async def _assert_malformed(call) -> None:
    with pytest.raises(LokiError) as exc:
        await call
    assert isinstance(exc.value, MalformedResponse), exc.value
    assert str(exc.value) == "loki returned a malformed response"
    assert exc.value.__cause__ is None and exc.value.__context__ is None       # nothing chained that quotes Loki


@pytest.mark.parametrize("name", list(STREAM_CASES))
async def test_malformed_streams_are_a_generic_loki_error(name):
    c = LokiReadClient("http://loki:3100", transport=httpx.MockTransport(respond(status_code=200,
                                                                                 json=STREAM_CASES[name])))
    await _assert_malformed(c.query_lines('{service_name="order-service"}', W.start, W.end, limit=10))


@pytest.mark.parametrize("name", list(SAMPLE_CASES))
async def test_malformed_samples_are_a_generic_loki_error(name):
    c = LokiReadClient("http://loki:3100", transport=httpx.MockTransport(respond(status_code=200,
                                                                                 json=SAMPLE_CASES[name])))
    await _assert_malformed(c.query_count(Q, END))
    matrix = {**SAMPLE_CASES[name]}
    if matrix["data"]["resultType"] == "vector":                       # same point inside a matrix
        point = matrix["data"]["result"][0]["value"]
        matrix = {"status": "success", "data": {"resultType": "matrix", "result": [
            {"metric": matrix["data"]["result"][0]["metric"], "values": [point]}]}}
        c = LokiReadClient("http://loki:3100", transport=httpx.MockTransport(respond(status_code=200, json=matrix)))
        await _assert_malformed(c.query_count_range(Q, W.start, W.end, 60))


@pytest.mark.parametrize("name", list(RAW_BODIES))
async def test_malformed_bodies_are_a_generic_loki_error(name):
    c = LokiReadClient("http://loki:3100", transport=httpx.MockTransport(respond(status_code=200,
                                                                                 content=RAW_BODIES[name])))
    await _assert_malformed(c.query_count(Q, END))


def test_a_well_formed_response_still_parses():
    from sre_agents.tools.loki.client import normalise_samples, normalise_streams
    lines = normalise_streams(streams([["1792240000000000000", "{}", {"structuredMetadata": {"event": "x"}}],
                                       ["1792240000000000001", "{}"]])["data"])
    assert [(e.ts_ns, e.metadata) for e in lines] == [(1792240000000000000, {"event": "x"}), (1792240000000000001, {})]
    assert normalise_samples(vector([1792240000.5, "3"])["data"])[0].values == ((1792240000.5, 3.0),)
    assert normalise_samples({"resultType": "vector", "result": None}) == []


# --- through the runtime: no internal error, nothing raw in the orchestrator logs ---------------------------
async def _noop(_):
    return None


def probe_spec(tool: str) -> AgentSpec:
    # A test-only spec granting one Loki tool: it is not an agent (no prompt, no workflow), it only drives the
    # runtime's tool-call path - the one that logs ``tool_crashed`` for unexpected exceptions.
    return AgentSpec(name="loki_tool_probe", version="test", prompt_version="test", input_model=MetricsAgentInput,
                     output_model=MetricsAnalysisOutput, permissions=frozenset({Permission.LOGS_READ}),
                     allowed_tools=frozenset({tool}), budget=Budget(max_llm_calls=4, max_tool_calls=4))


BAD_ANSWERS = {
    "hostile errorType": respond(status_code=200, json={"status": "error", "errorType": HOSTILE}),
    "malformed timestamp": respond(status_code=200, json=STREAM_CASES["timestamp text"]),
    "malformed sample": respond(status_code=200, json=SAMPLE_CASES["value text"]),
    "plain-text error": respond(status_code=400, text="parse error near incident-simulator pg_sleep(5) 10.0.0.7"),
    "not JSON on 200": respond(status_code=200, content=RAW_BODIES["not JSON"]),
}


@pytest.mark.parametrize("answer", list(BAD_ANSWERS))
@pytest.mark.parametrize("tool", sorted(t.name for t in LOKI_TOOLS))
async def test_no_loki_answer_crashes_a_tool_or_reaches_the_logs(tool, answer, caplog, monkeypatch):
    args = {"get_log_signature_detail": {"service": "order-service", "event": "http_request"},
            "get_log_samples": {"service": "order-service", "event": "http_request"},
            "get_request_logs": {"request_id": "ac19ef23-fe65-4302-96d9-8e03026f3ce6"},
            "get_trace_logs": {"trace_id": "0bc49c1924c98abdfaa37f59a23e5a31"}}.get(tool, {})
    ctx = ctx_for(BAD_ANSWERS[answer])
    llm = ScriptedLLM([tool_call(tool, args), tool_call("submit_findings", DONE)])
    rt = AgentRuntime(llm, build_registry(), price_input_per_mtok=1.0, price_output_per_mtok=2.0, sleep=_noop)
    caplog.set_level(logging.DEBUG)
    logs = LogRecorder()
    monkeypatch.setattr(runtime_module, "log", logs)
    result = await rt.run(probe_spec(tool), agent_input(), system_prompt="s", user_messages=["go"], ctx=ctx)
    assert result.violations == [] and result.usage.tool_calls == 1
    events = [entry["event"] for entry in logs.events]
    assert "tool_crashed" not in events and "tool_call" in events
    reply = json.loads(next(m for m in result.transcript if m["role"] == "tool")["content"])
    assert reply["status"] == "ok" and all(ev["status"] == "error" for ev in reply["evidence"])
    no_raw(json.dumps(logs.events, default=str) + caplog.text + json.dumps(reply) + everything(ctx, []))
    no_raw(json.dumps(result.model_dump(mode="json"), default=str))
