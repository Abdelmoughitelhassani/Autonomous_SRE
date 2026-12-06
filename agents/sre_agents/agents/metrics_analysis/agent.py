"""Metrics Analysis Agent.

* v1 / v2: deterministic triage by the harness, then a bounded LLM drill-down (kept for comparison);
* v3 (dynamic): no harness triage - the model discovers metrics, writes its own PromQL over periods it chooses,
  keeps a structured investigation journal and must run the checks it commits to (``AgentSpec.require_verification``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from pydantic import Field

from ...contracts.agent import AgentResult, AgentSpec, Budget, Permission
from ...contracts.common import Strict, TimeWindow
from ...contracts.evidence import Evidence
from ...contracts.findings import MetricsAnalysisOutput
from ...contracts.findings_v31 import MetricsAnalysisOutputV31
from ...contracts.incident import IncidentInput
from ...contracts.investigation import JOURNAL_TOOL
from ...runtime.runtime import TOKEN_SOFT_LIMIT, AgentRuntime
from ...tools.base import Tool, ToolContext
from ...tools.prometheus.explore import EXPLORE_TOOLS, FAMILIES
from ...tools.prometheus.p0 import P0_TOOLS
from ...tools.prometheus.tools import LLM_TOOLS, NoArgs, TriageTool, TriageV2Tool, compact
from ..logs_analysis.runner import repair_budget  # one repair convention: 50 % of the run budget
from . import anomalies as anomalies_v2
from . import det2
from .prompts import (
    FINALIZE_INSTRUCTION_V31,
    JOURNAL_TOOL_DESCRIPTION_V32_NOTE,
    PROMPT_VERSION,
    PROMPT_VERSION_V2,
    PROMPT_VERSION_V3,
    PROMPT_VERSION_V31,
    PROMPT_VERSION_P0,
    PROMPT_VERSION_V32,
    SYSTEM_PROMPT,
    SYSTEM_PROMPT_P0,
    SYSTEM_PROMPT_V2,
    SYSTEM_PROMPT_V3,
    SYSTEM_PROMPT_V31,
    SYSTEM_PROMPT_V32,
    TOOL_DESCRIPTIONS_P0,
    TOOL_DESCRIPTIONS_V31,
    render_user_message,
    render_user_message_v2,
    render_user_message_v3,
    render_user_message_v31,
)
from .v31 import SCAN_TOOL, check_relevance, enforce_output
from .p0 import denial_help_p0, normalize_metrics
from .v32 import build_fallback, denial_help, fallback_eligible_runs

AGENT_NAME = "metrics_analysis"
AGENT_VERSION = "0.1.0"
ALLOWED_TOOLS = frozenset(t.name for t in LLM_TOOLS)
DYNAMIC_ALLOWED_TOOLS = ALLOWED_TOOLS | frozenset(t.name for t in EXPLORE_TOOLS)
V31_ALLOWED_TOOLS = DYNAMIC_ALLOWED_TOOLS | {SCAN_TOOL}
# Phase 0 (v3.2-p0): the robust scan REPLACES scan_anomalies; the executable catalogue and the client/server pairs
# are added.  Every other tool is the v3.2 set.
P0_ALLOWED_TOOLS = (V31_ALLOWED_TOOLS - {SCAN_TOOL}) | frozenset(t.name for t in P0_TOOLS)
V32_LIKE = ("v3.1", "v3.2", "v3.2-p0")   # profiles that share the v3.1 journal / harness options
# Metrics v3 has no harness triage: it needs more turns and tool calls to look around on its own.
DYNAMIC_BUDGET = Budget(max_llm_calls=14, max_tool_calls=24, max_input_tokens=160_000, max_output_tokens=16_000,
                        max_tokens_per_call=2_500, wall_clock_s=300, llm_call_timeout_s=60, tool_call_timeout_s=15)


class MetricsAgentInput(Strict):
    incident: IncidentInput
    window: TimeWindow
    feedback: list[str] = Field(default_factory=list, max_length=20)


def build_spec(budget: Budget, profile: str = "v1") -> AgentSpec:
    p = PROFILES[profile]
    extra: dict[str, Any] = {}
    if p.name in V32_LIKE:
        extra = {"journal_mode": "v31", "context_policy": "working_memory", "show_token_budget": True,
                 "finalize_instruction": FINALIZE_INSTRUCTION_V31, "tool_descriptions": TOOL_DESCRIPTIONS_V31,
                 "compact_schemas": True,
                 "check_families": frozenset(FAMILIES), "check_relevance": check_relevance,
                 "output_enforcer": enforce_output}
    if p.name in ("v3.2", "v3.2-p0"):
        # v3.2 hardening (pilot r2 post-mortem): every option below defaults to the v3.1 behaviour elsewhere
        extra.update(repeat_policy="reuse", max_reused_calls=6, recoverable_denials=True, max_rejected_queries=4,
                     denial_help=denial_help, structured_output_errors=True, max_format_repairs=2,
                     partial_journal=True, repair_enforces_commitments=False, strict_policy_stop=True,
                     journal_description_extra=JOURNAL_TOOL_DESCRIPTION_V32_NOTE)
    if p.name == "v3.2-p0":
        # Phase 0: P4 tools (allowed_tools) + P6 announced normalisation; refusals of run_catalog_query list valid ids
        extra.update(output_normalizer=normalize_metrics, denial_help=denial_help_p0, tool_descriptions=TOOL_DESCRIPTIONS_P0)
    return AgentSpec(name=AGENT_NAME, version=p.agent_version, prompt_version=p.prompt_version,
                     input_model=MetricsAgentInput, output_model=p.output_model,
                     permissions=frozenset({Permission.METRICS_READ}), allowed_tools=p.allowed_tools, budget=budget,
                     journal_tool=JOURNAL_TOOL if p.dynamic else None, require_verification=p.dynamic, **extra)


def _significant(ev: Evidence) -> list[dict[str, Any]]:
    """Deterministic deviation rules on triage series (no LLM): what deserves a closer look."""
    out = []
    for s in ev.series:
        service = s.labels.get("service") or s.labels.get("job")
        base, mean, mx, mn = s.baseline_mean, s.incident_mean, s.incident_max, s.incident_min
        change = s.change_ratio
        reason = None
        if ev.query_id == "triage.error_ratio" and mx is not None and mx >= 0.02 and (
                base is None or (mean or 0) > 1.5 * base + 0.005):
            reason = "5xx ratio above baseline"
        elif ev.query_id == "triage.latency_p95" and mean is not None and mean >= 0.2 and (
                change is None or change >= 0.5):
            reason = "p95 latency above baseline"
        elif ev.query_id == "triage.request_rate" and change is not None and abs(change) >= 0.5 and max(
                base or 0, mean or 0) >= 0.2:
            reason = "request rate changed"
        elif ev.query_id in ("triage.scrape_up", "triage.ready") and mn is not None and mn < 1:
            reason = "not always up/ready"
        if reason:
            score = abs(change) if change is not None else 1.0
            out.append({"service": service, "query": ev.query_id, "evidence_id": ev.evidence_id, "reason": reason,
                        "baseline_mean": base, "incident_mean": mean, "incident_max": mx, "incident_min": mn,
                        "change_ratio": change, "_score": min(score, 1e3) + (5 if "up/ready" in reason else 0)})
    return out


def rank_anomalies(evidence: list[Evidence]) -> list[dict[str, Any]]:
    items = [a for ev in evidence for a in _significant(ev)]
    items.sort(key=lambda a: (-a["_score"], a["service"] or "", a["query"]))
    return [{k: v for k, v in a.items() if not k.startswith("_")} for a in items[:15]]


def _triage_v1(evidence: list[Evidence]) -> dict[str, Any]:
    return {"evidence": [compact(e) for e in evidence], "anomalies": rank_anomalies(evidence)}


TRIAGE_V2_MAX_ANOMALIES = 12


def _r4(v: Any) -> Any:
    return float(f"{v:.4g}") if isinstance(v, float) else v


def _triage_v2(evidence: list[Evidence]) -> dict[str, Any]:
    """Anomalies only, strong first, each with its evidence id and exact statistics.

    Deliberately small: the first request must stay under the provider's per-request cap (measured on the
    Groq captures: v1 ~3.9k tokens; a v2 that also detailed every deviating query reached ~6k).
    """
    found = anomalies_v2.anomalies(evidence, limit=50)
    deviating = {a["evidence_id"] for a in found}
    shown = [{k: _r4(v) for k, v in a.items()} for a in found[:TRIAGE_V2_MAX_ANOMALIES]]
    return {"anomalies": shown, "more_anomalies": max(len(found) - len(shown), 0),
            "flat": sorted({e.query_id for e in evidence if e.evidence_id not in deviating and e.status == "ok"}),
            "no_data": sorted({e.query_id for e in evidence if e.status != "ok"})}


@dataclass(frozen=True)
class MetricsProfile:
    """Everything that differs between Metrics v1 and v2, so both can run on identical data."""

    name: str
    agent_version: str
    prompt_version: str
    system_prompt: str
    triage_tool: type[Tool] | None
    build_triage: Callable[[list[Evidence]], dict[str, Any]] | None
    render: Callable[..., str]
    validator: str
    allowed_tools: frozenset[str] = ALLOWED_TOOLS
    dynamic: bool = False
    output_model: type = MetricsAnalysisOutput
    repair: bool = False       # v3.1: a rejected report is repaired in the same run context, not redone
    fallback: bool = False     # v3.2: no valid report but valid evidence -> harness INCONCLUSIVE report


PROFILES: dict[str, MetricsProfile] = {
    "v1": MetricsProfile("v1", "0.1.0", PROMPT_VERSION, SYSTEM_PROMPT, TriageTool, _triage_v1,
                         render_user_message, "v1"),
    "v2": MetricsProfile("v2", "0.2.0", PROMPT_VERSION_V2, SYSTEM_PROMPT_V2, TriageV2Tool, _triage_v2,
                         render_user_message_v2, "v2"),
    "v3": MetricsProfile("v3", "0.3.0", PROMPT_VERSION_V3, SYSTEM_PROMPT_V3, None, None, render_user_message_v3,
                         "v3", allowed_tools=DYNAMIC_ALLOWED_TOOLS, dynamic=True),
    "v3.1": MetricsProfile("v3.1", "0.3.1", PROMPT_VERSION_V31, SYSTEM_PROMPT_V31, None, None,
                           render_user_message_v31, "v3.1", allowed_tools=V31_ALLOWED_TOOLS, dynamic=True,
                           output_model=MetricsAnalysisOutputV31, repair=True),
    "v3.2": MetricsProfile("v3.2", "0.3.2", PROMPT_VERSION_V32, SYSTEM_PROMPT_V32, None, None,
                           render_user_message_v31, "v3.1", allowed_tools=V31_ALLOWED_TOOLS, dynamic=True,
                           output_model=MetricsAnalysisOutputV31, repair=True, fallback=True),
    "v3.2-p0": MetricsProfile("v3.2-p0", "0.3.2+p0", PROMPT_VERSION_P0, SYSTEM_PROMPT_P0, None, None,
                              render_user_message_v31, "v3.1", allowed_tools=P0_ALLOWED_TOOLS, dynamic=True,
                              output_model=MetricsAnalysisOutputV31, repair=True, fallback=True),
}


class MetricsAnalysisAgent:
    def __init__(self, runtime: AgentRuntime, budget: Budget, profile: str = "v1") -> None:
        if profile not in PROFILES:
            raise ValueError(f"unknown metrics profile {profile!r}")
        self.runtime = runtime
        self.profile = PROFILES[profile]
        self.spec = build_spec(budget, profile)
        self._det2: det2.Det2Result | None = None

    async def investigate(self, agent_input: MetricsAgentInput, ctx: ToolContext) -> AgentResult:
        p = self.profile
        if p.name in V32_LIKE:   # v3.1: nothing queried before the model decides; budget stated in tokens
            incident = agent_input.incident.model_dump(mode="json", exclude_none=True)
            w = agent_input.window
            b = self.spec.budget
            user = p.render(incident, {"start": w.start.isoformat(), "end": w.end.isoformat()},
                            {"start": w.baseline().start.isoformat(), "end": w.baseline().end.isoformat()},
                            {"max_input_tokens": b.max_input_tokens, "soft_input_tokens": int(TOKEN_SOFT_LIMIT * b.max_input_tokens),
                             "max_llm_calls": b.max_llm_calls, "max_tool_calls": b.max_tool_calls},
                            agent_input.feedback)
            result = await self.runtime.run(self.spec, agent_input, system_prompt=p.system_prompt,
                                            user_messages=[user], ctx=ctx)
            return await self._detect(result, ctx)
        if p.dynamic:                    # v3: nothing is queried before the model decides
            incident = agent_input.incident.model_dump(mode="json", exclude_none=True)
            w = agent_input.window
            user = p.render(incident, {"start": w.start.isoformat(), "end": w.end.isoformat()},
                            self.spec.budget.max_tool_calls, agent_input.feedback,
                            baseline={"start": w.baseline().start.isoformat(), "end": w.baseline().end.isoformat()},
                            max_llm_calls=self.spec.budget.max_llm_calls)
            return await self.runtime.run(self.spec, agent_input, system_prompt=p.system_prompt, user_messages=[user],
                                          ctx=ctx)
        triage_out = await p.triage_tool().run(NoArgs(), ctx)
        triage_ev = [e for e in (ctx.ledger.get(i) for i in triage_out.evidence_ids) if e is not None]
        triage = p.build_triage(triage_ev)
        incident = agent_input.incident.model_dump(mode="json", exclude_none=True)
        window = {"start": agent_input.window.start.isoformat(), "end": agent_input.window.end.isoformat()}
        user = p.render(incident, window, triage, self.spec.budget.max_tool_calls, agent_input.feedback)
        return await self.runtime.run(self.spec, agent_input, system_prompt=p.system_prompt, user_messages=[user],
                                      ctx=ctx)

    async def repair(self, previous: AgentResult, feedback: list[str], ctx: ToolContext) -> AgentResult:
        """v3.1: fix a rejected report inside the same run context (evidence, journal and checks kept)."""
        if not self.profile.repair:
            raise ValueError(f"profile {self.profile.name} has no repair mode")
        return await self._detect(await self.runtime.resume(self.spec, previous, feedback, ctx=ctx,
                                                            budget=repair_budget(self.spec.budget)), ctx)

    async def fallback(self, runs: list[AgentResult], evidence_ids: list[str], ctx: ToolContext
                       ) -> MetricsAnalysisOutputV31 | None:
        """v3.2: the harness's INCONCLUSIVE report when no valid report exists but valid evidence does (no LLM
        call).  None when the profile has no fallback, the last run stopped for safety, or nothing is usable."""
        if not self.profile.fallback or not fallback_eligible_runs(runs):
            return None
        last = runs[-1]
        if self._det2 is None:
            prom = ctx.sources.prometheus
            self._det2 = (await det2.assess(prom.client, ctx.window) if prom is not None
                          else det2.Det2Result(level="unknown", error="no Prometheus source"))
        return build_fallback(evidence_ids, ctx.ledger, last.journal, self._det2, status=last.status,
                              reason=last.stop_reason)

    async def _detect(self, result: AgentResult, ctx: ToolContext) -> AgentResult:
        """v3.1: DET-2, the harness's deterministic detection, once per window (the agent never sees it)."""
        if result.output is None:
            return result
        if self._det2 is None:
            prom = ctx.sources.prometheus
            self._det2 = (await det2.assess(prom.client, ctx.window) if prom is not None
                          else det2.Det2Result(level="unknown", error="no Prometheus source"))
        session = getattr(result, "_session", None)
        out = result.model_copy(update={"output": det2.apply_det2(result.output, self._det2)})
        out._session = session
        return out
