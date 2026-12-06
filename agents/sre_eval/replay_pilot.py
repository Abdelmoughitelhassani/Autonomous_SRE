"""Offline replay of the Metrics v3.1 r2 pilot (2026-12-04, 11 investigations, 72 real LLM calls) through a profile
of the harness - v3.1 (baseline: must reproduce the pilot) or v3.2 (candidate) - with NO provider and NO network.

What is replayed, unchanged:
* the model's answers: every recorded assistant message (content and tool calls, in order, the repair's included),
  with the provider-reported token usage of the same request (the pilot's billing ledger, in order);
* the tools' answers: every data-tool call the pilot EXECUTED returns its recorded result and puts its recorded
  evidence records (values, ids) in the ledger; a query the pilot's guard refused raises the same refusal (its
  kind is read from the refusal message, which names the guard rule that raised it); a call the pilot never
  executed has no recorded result and fails as such (counted);
* DET-2: the levels and basis computed for the 11 windows during the free preflight (no Prometheus here).

What runs for real: the LangGraph workflow, ``AgentRuntime`` (budgets, journal, commitments, repair, finalisation),
the output enforcement, the validator, the fallback report - i.e. the HARNESS.

When the recorded answers run out (the pilot stopped there, the candidate harness would ask the model again),
the replay LLM refuses the request like a spending guard that has no budget left (``budget_exhausted``, no call):
the replay cannot know what the model would have answered.  A replay therefore measures how the harness treats the
SAME outputs; it does not show that a model would answer better under the v3.2 prompt (which it never saw).

The ground truth is never read here (scoring is a separate evaluator step).
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter

from sre_agents.agents.metrics_analysis import MetricsAnalysisAgent
from sre_agents.agents.metrics_analysis.det2 import Det2Result
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.evidence import AnyEvidence
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.base import ChatMessage, LLMError, LLMResponse, LLMUsage, ToolCall
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.base import Tool, ToolContext, ToolError, ToolOutput, ToolRegistry
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.prometheus.guard import QueryDenied
from sre_agents.tools.registry import build_registry
from sre_agents.workflow.graph import run_investigation

_EV = re.compile(r"ev-[0-9a-f]{10}")
DENIED_PREFIX = "query denied by policy: "
_EVIDENCE = TypeAdapter(AnyEvidence)


def denial_kind(message: str) -> str:
    """The kind of a recorded refusal, from the message of the guard rule that raised it (guard.py / evidence.py)."""
    if message.startswith("query could not be parsed"):
        return "syntax"
    if "is not in the catalogue allowlist" in message or (
            "is not in the exploration allowlist" in message and not message.startswith(
                ("metric 'fault_injection", "metric 'incident_", "metric 'traffic_", "metric 'sre_"))):
        return "unknown_metric"
    if message.startswith(("empty query", "query longer than", "time modifiers", "range '", "subquery step")):
        return "limit"
    return "security"


_ESTIMATES = re.compile(r'(one more turn costs ~|about |"est_tokens_per_turn":|"turns_left_estimate":)\d+')


def _normalise(text: str | None) -> str | None:
    return _ESTIMATES.sub(lambda m: m.group(1) + "N", text) if text else text


class RecordedDet2(Det2Result):
    """DET-2 as computed during the preflight (the basis strings are the recorded ones)."""

    def __init__(self, level: str, basis: list[str], error: str | None = None) -> None:
        super().__init__(level=level, error=error)  # type: ignore[arg-type]
        self._basis = list(basis)

    def basis(self, limit: int = 8) -> list[str]:
        return self._basis[:limit]


class Recording:
    """One pilot record, read-only: answers, usage, tool results, evidence."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.raw_sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        self.rec = json.loads(path.read_text(encoding="utf-8"))
        agent = self.rec["agents"]["metrics_dynamic"]
        self.agent = agent
        self.runs = agent["runs"]
        self.budget = Budget.model_validate(self.rec["agent_budgets"]["metrics_dynamic"])
        # assistant answers in order (a repair continues the first run's conversation)
        self.answers: list[dict[str, Any]] = []
        known = 0
        for run in self.runs:
            new = run["transcript"][known:]
            self.answers += [m for m in new if m["role"] == "assistant"]
            known = len(run["transcript"])
        billing = [b for b in self.rec["billing"] if b["status"] == "settled"]
        if len(billing) != len(self.answers):
            raise ValueError(f"{path.name}: {len(self.answers)} answers but {len(billing)} settled requests")
        self.usage = [(b["input_tokens"], b["output_tokens"]) for b in billing]
        self.model = billing[0]["response_model"] if billing else "replay"
        self.evidence = {e["evidence_id"]: e for e in self.rec["evidence"]}
        self.scan_ids = [e["evidence_id"] for e in self.rec["evidence"] if e["tool"] == "triage_overview_v2"]
        # tool results by call id, then by (tool, raw arguments) for lookup at replay time
        results: dict[str, str] = {}
        for run in self.runs:
            for m in run["transcript"]:
                if m["role"] == "tool" and m.get("tool_call_id"):
                    results.setdefault(m["tool_call_id"], m.get("content") or "")
        self.tool_results: list[tuple[str, str, dict[str, Any]]] = []
        for a in self.answers:
            for tc in a.get("tool_calls") or []:
                content = results.get(tc["id"])
                if content is None:
                    continue
                try:
                    body = json.loads(content)
                except ValueError:
                    continue
                self.tool_results.append((tc["function"]["name"], tc["function"]["arguments"], body))

    def incident(self) -> IncidentInput:
        return IncidentInput.model_validate(self.rec["incident_input"])


class ReplayLLM:
    """Returns the recorded answers in order; no network.  Past the end: refused like an exhausted budget."""

    name = "replay"

    def __init__(self, recording: Recording) -> None:
        self._r = recording
        self.model = recording.model
        self.calls = 0
        self.fingerprints: list[str] = []     # what the harness sent (non-system messages), per call
        self.refused_past_end = 0

    async def chat(self, messages: list[ChatMessage], tools, *, tool_choice, max_tokens: int, timeout_s: float,
                   response_schema: dict[str, Any] | None = None) -> LLMResponse:
        if self.calls >= len(self._r.answers):
            self.refused_past_end += 1
            raise LLMError("replay: no recorded model answer left (end of the recording, treated as an exhausted "
                           "budget: no call is made)", retryable=False, code="budget_exhausted")
        # what the harness sent, the system prompt excluded and the prompt-size-dependent estimates normalised
        # (per-turn cost and turns-left estimates count the system prompt, which differs between profiles)
        body = [(m.role, _normalise(m.content), [(c.name, c.arguments) for c in m.tool_calls], m.tool_call_id)
                for m in messages if m.role != "system"]
        self.fingerprints.append(hashlib.sha256(json.dumps(body, default=str).encode()).hexdigest()[:16])
        a = self._r.answers[self.calls]
        tin, tout = self._r.usage[self.calls]
        self.calls += 1
        calls = tuple(ToolCall(id=tc["id"], name=tc["function"]["name"], arguments=tc["function"]["arguments"])
                      for tc in a.get("tool_calls") or [])
        return LLMResponse(content=a.get("content"), tool_calls=calls, usage=LLMUsage(tin, tout), model=self.model,
                           finish_reason="tool_calls" if calls else "stop", request_id=f"replay-{self.calls}")

    async def aclose(self) -> None:
        return None


class ToolStore:
    """Recorded tool results, looked up by tool and canonical arguments (the runtime's own call key)."""

    def __init__(self, recording: Recording, tools: dict[str, Tool]) -> None:
        self._r = recording
        self.results: dict[str, dict[str, Any]] = {}
        for name, arguments, body in recording.tool_results:
            tool = tools.get(name)
            if tool is None:
                continue
            try:
                key = f"{name}:{tool.args_model.model_validate_json(arguments or '{}').model_dump_json()}"
            except Exception:                   # invalid arguments never reached a tool
                continue
            status = body.get("status")
            error = str(body.get("error") or "")
            if status == "ok":
                self.results.setdefault(key, body)
            elif error.startswith(DENIED_PREFIX):
                self.results.setdefault(key, body)
        self.missing: list[str] = []
        self.served = 0

    def evidence_ids(self, name: str, body: dict[str, Any]) -> list[str]:
        if name == "scan_anomalies":
            return list(self._r.scan_ids)
        content = {k: v for k, v in body.items() if k not in ("budget_left", "status")}
        return list(dict.fromkeys(_EV.findall(json.dumps(content))))

    def answer(self, name: str, key: str, ctx: ToolContext) -> ToolOutput:
        body = self.results.get(key)
        if body is None:
            self.missing.append(key[:200])
            raise ToolError("replay: the pilot never executed this call (no recorded result)")
        if body.get("status") != "ok":
            msg = str(body["error"])[len(DENIED_PREFIX):]
            raise QueryDenied(msg, kind=denial_kind(msg))
        self.served += 1
        ids = self.evidence_ids(name, body)
        for eid in ids:
            rec = self._r.evidence.get(eid)
            if rec is not None:
                ctx.ledger.add(_EVIDENCE.validate_python({k: v for k, v in rec.items() if k != "provenance"}))
        content = {k: v for k, v in body.items() if k not in ("budget_left", "status")}
        return ToolOutput(content=content, evidence_ids=ids)


def replay_registry(store_ref: dict[str, ToolStore]) -> ToolRegistry:
    """The real registry's tools (names, schemas, descriptions, permissions), answering from the recording."""
    reg = ToolRegistry()
    for name in build_registry().names():
        real = build_registry()._tools[name]       # noqa: SLF001 - read-only reuse of the declarations
        cls = type(real)

        async def run(self, args, ctx, _name=name):
            return store_ref["store"].answer(_name, f"{_name}:{args.model_dump_json()}", ctx)
        reg.register(type(f"Replay{cls.__name__}", (cls,), {"run": run})())
    return reg


async def replay(recording: Recording, profile: str, det2: dict[str, Any] | None,
                 spec_overrides: dict[str, Any] | None = None, label: str | None = None) -> dict[str, Any]:
    """``spec_overrides`` (Phase 0 measurement only, default None = unchanged): AgentSpec fields replaced on the
    profile's spec, e.g. ``{"output_normalizer": normalize_json}`` to measure P6 alone on the v3.2 harness."""
    store_ref: dict[str, ToolStore] = {}
    reg = replay_registry(store_ref)
    llm = ReplayLLM(recording)
    inc = recording.incident()
    window = inc.effective_window()
    ledger = EvidenceLedger()
    ctx = ToolContext(window=window, ledger=ledger)
    agent = MetricsAnalysisAgent(AgentRuntime(llm, reg), recording.budget, profile=profile)
    if spec_overrides:
        agent.spec = agent.spec.model_copy(update=spec_overrides)
    store_ref["store"] = ToolStore(recording, reg.resolve(agent.spec.allowed_tools, agent.spec.permissions))
    if det2 is not None:
        agent._det2 = RecordedDet2(det2["level"], det2.get("basis") or [], det2.get("error"))
    state = await run_investigation(agent, ctx, recording.rec["investigation_id"], inc, window)
    runs = state.get("agent_runs", [])
    store = store_ref["store"]
    return {
        "investigation_id": recording.rec["investigation_id"], "campaign_id": f"replay-{label or profile}",
        "window_id": recording.rec["window_id"], "mode": recording.rec["mode"],
        "repetition": recording.rec["repetition"], "scenario_id": recording.rec["scenario_id"],
        "source_record_sha256": recording.raw_sha256, "profile": label or profile,
        "agents": {"metrics_dynamic": {
            "agent": agent.spec.name, "agent_version": agent.spec.version, "profile": agent.profile.name,
            "outcome": state.get("outcome"), "status": runs[-1].status if runs else None,
            "error": runs[-1].error if runs else None,
            "findings": state["findings"].model_dump(mode="json") if state.get("findings") else None,
            "validation": state["validation"].model_dump(mode="json") if state.get("validation") else None,
            "claims": None, "runs": [r.model_dump(mode="json") for r in runs]}},
        "evidence": [e.model_dump(mode="json") for e in ledger.with_provenance()],
        "replay": {"answers_recorded": len(recording.answers), "answers_used": llm.calls,
                   "refused_past_end": llm.refused_past_end, "fingerprints": llm.fingerprints,
                   "tool_results_served": store.served, "tool_calls_without_recording": store.missing,
                   "input_tokens": sum(r.usage.input_tokens for r in runs),
                   "output_tokens": sum(r.usage.output_tokens for r in runs)},
    }
