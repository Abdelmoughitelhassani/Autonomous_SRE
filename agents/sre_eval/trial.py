"""Run an investigation on a capture (offline replay) and turn it into a TrialRecord.

The agent side gets exactly what it gets in production: an ``IncidentInput`` and tools backed by a
Prometheus client.  Only the transport differs (``ReplayTransport``).  The scenario, the ground truth
and the expectation stay here.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from typing import Any

from sre_agents.agents.metrics_analysis import MetricsAnalysisAgent
from sre_agents.agents.metrics_analysis.anomalies import deviation, subject
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.base import ChatMessage, LLMError, LLMProvider, LLMResponse, LLMUsage, ToolCall
from sre_agents.llm.offline import OfflineHeuristicLLM
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.base import ToolContext
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import EvidenceLedger, PrometheusEvidenceCollector
from sre_agents.tools.prometheus.tools import build_registry
from sre_agents.workflow.graph import run_investigation
from sre_agents.workflow.validation import validate_findings

from .capture import Capture, ReplayTransport
from .ground_truth import Expectation
from .models import TrialRecord
from .scoring import classify_technical, diagnosis_of, evidence_use, leak_check, score

_SCOPE = re.compile(r'(?:service|job|container_name)="([a-z][a-z0-9-]+)"')
TRIAGE_TOOLS = ("triage_overview", "triage_overview_v2")


class TranscriptReplayLLM:
    """Replays the assistant turns of a recorded run, in order (no model is called).

    Used to check replay fidelity: the recorded tool decisions are re-executed against the capture.
    """

    name = "transcript_replay"

    def __init__(self, transcript: list[dict[str, Any]], model: str = "recorded") -> None:
        self.model = model
        self._turns = [m for m in transcript if m.get("role") == "assistant"]

    async def chat(self, messages: list[ChatMessage], tools: list, *, tool_choice: Any, max_tokens: int,
                   timeout_s: float, response_schema: dict | None = None) -> LLMResponse:
        if not self._turns:
            raise LLMError("recorded transcript exhausted", retryable=False)
        m = self._turns.pop(0)
        calls = tuple(ToolCall(id=c.get("id") or f"r{i}", name=c["function"]["name"],
                               arguments=c["function"]["arguments"]) for i, c in enumerate(m.get("tool_calls") or []))
        return LLMResponse(content=m.get("content"), tool_calls=calls, usage=LLMUsage(0, 0), model=self.model)

    async def aclose(self) -> None:
        return None


def ledger_views(ledger: EvidenceLedger, exp: Expectation) -> tuple[dict[str, str], dict[str, set[str]], set[str]]:
    queries = {e.evidence_id: e.query_id for e in ledger.all()}
    scopes: dict[str, set[str]] = {}
    deviating: set[str] = set()
    for e in ledger.all():
        promql_scope = set(_SCOPE.findall(e.promql))
        sc = set(promql_scope)
        for s in e.series:
            sub = subject(s)
            if sub:
                sc.add(sub)
            d = deviation(e.query_id, s)
            in_scope = exp.scope is None or sub == exp.scope or (sub is None and exp.scope in promql_scope)
            if d and d[0] != "flat" and in_scope:
                deviating.add(e.evidence_id)
        scopes[e.evidence_id] = sc
    return queries, scopes, deviating


async def run_replay_trial(capture: Capture, incident: IncidentInput, *, window_id: str, scenario_id: str,
                           ground_truth: dict, exp: Expectation, profile: str, llm: LLMProvider | None = None,
                           budget: Budget | None = None, final_output_mode: str = "tool",
                           note: str = "", ledger: EvidenceLedger | None = None) -> TrialRecord:
    """``ledger``: pass one to inspect the evidence afterwards (replay fidelity)."""
    if getattr(llm, "name", "offline") == "openai_compat":
        raise ValueError("the evaluator never calls a hosted LLM")
    llm = llm or OfflineHeuristicLLM()
    cs = capture.meta.collector
    replay = ReplayTransport(capture)
    client = PrometheusReadClient("http://prometheus:9090", transport=replay)
    collector = PrometheusEvidenceCollector(client, **cs)
    ledger = ledger if ledger is not None else EvidenceLedger()
    window = incident.effective_window()
    ctx = ToolContext.for_prometheus(window, ledger, client, collector)
    agent = MetricsAnalysisAgent(AgentRuntime(llm, build_registry(), final_output_mode=final_output_mode),
                                 budget or Budget(), profile=profile)
    started = time.perf_counter()
    state = await run_investigation(agent, ctx, uuid.uuid4().hex, incident, window)
    latency = int((time.perf_counter() - started) * 1000)
    await client.aclose()

    runs = state.get("agent_runs", [])
    last = runs[-1] if runs else None
    findings = state.get("findings")
    transcript = [m for r in runs for m in r.transcript]
    queries, scopes, deviating = ledger_views(ledger, exp)
    triage_ids = {e.evidence_id for e in ledger.all() if e.tool in TRIAGE_TOOLS}
    cited = {eid for o in (findings.observations if findings else []) for eid in o.evidence_ids}
    technical = classify_technical(last.status if last else None, last.error if last else None, len(replay.misses))
    diag = diagnosis_of(findings)
    outcome, detail = score(diag, technical, exp)
    # the records of the attempt that produced the findings, as the workflow's own validation uses them
    attempt_ids = ledger.ids_for(agent.spec.name, state["attempt"]) if state.get("attempt") else None
    validation = {p: _verdict(findings, ledger, p, attempt_ids) for p in ("v1", "v2")}
    return TrialRecord(
        trial_id=uuid.uuid4().hex[:12], kind="replay", window_id=window_id, scenario_id=scenario_id,
        capture_id=capture.meta.capture_id,
        config={"profile": profile, "llm": llm.name, "model": llm.model, "agent_version": agent.spec.version,
                "prompt_version": agent.spec.prompt_version, "final_output_mode": final_output_mode,
                "budget": agent.spec.budget.model_dump(), "note": note},
        agent_status=last.status if last else None, stop_reason=last.stop_reason if last else None,
        technical=technical, technical_detail=(last.error if last else None),
        tools_called=[f"{c['function']['name']}({json.loads(c['function']['arguments'] or '{}').get('service', '')})"
                      for m in transcript if m.get("role") == "assistant" for c in (m.get("tool_calls") or [])],
        evidence=evidence_use(queries, scopes, deviating, transcript, cited, triage_ids, exp),
        diagnosis=diag, outcome=outcome, outcome_detail=detail, validation=validation,
        llm_calls=sum(r.usage.llm_calls for r in runs), input_tokens=sum(r.usage.input_tokens for r in runs),
        output_tokens=sum(r.usage.output_tokens for r in runs), latency_ms=latency,
        replay={"hits": replay.hits, "misses": len(replay.misses)},
        leak_hits=leak_check(scenario_id, ground_truth, transcript), notes=[f"workflow outcome: {state.get('outcome')}"])


def _verdict(findings, ledger: EvidenceLedger, profile: str, attempt_ids: list[str] | None = None) -> dict[str, Any]:
    v = validate_findings(findings, ledger, profile=profile, attempt_ids=attempt_ids)
    return {"verdict": v.verdict, "errors": sorted({i.code for i in v.issues if i.severity == "error"}),
            "warnings": sorted({i.code for i in v.issues if i.severity == "warning"})}
