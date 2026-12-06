"""The investigation workflow (LangGraph).

    START -> intake -> investigate_metrics -> validate_report --(valid | retries left = 0)--> finalize -> END
(v3.2: ``finalize`` writes the harness's INCONCLUSIVE fallback report when no valid report exists but the agent
obtained usable evidence and did not stop for safety - see ``agents.metrics_analysis.v32``.)
                              ^                    |
                              +---(invalid, 1 retry with the validator's feedback)

The graph only decides *what runs next*.  It never calls the LLM itself (the
agent does, through the runtime) and holds no budget logic.  Termination is
guaranteed: at most ``MAX_ATTEMPTS`` agent runs and a hard recursion limit.

Each attempt runs inside ``ledger.producing(agent, attempt)``: the validator then only accepts evidence that
THIS attempt obtained (``ledger.ids_for``), so a record of a rejected attempt never satisfies a retry.
"""

from __future__ import annotations

import operator
from typing import Annotated, Literal, TypedDict

from langgraph.graph import END, START, StateGraph

from ..agents.metrics_analysis import MetricsAgentInput, MetricsAnalysisAgent
from ..contracts.agent import AgentResult
from ..contracts.common import TimeWindow
from ..contracts.findings import MetricsAnalysisOutput
from ..contracts.incident import IncidentInput
from ..contracts.report import Outcome, ValidationVerdict
from ..logs import get_logger
from ..telemetry import VALIDATIONS
from ..tools.base import ToolContext
from .journal_checks import with_journal_issues
from .validation import validate_findings
from .validation_v31 import validate_v31

log = get_logger(__name__)

MAX_ATTEMPTS = 2
RECURSION_LIMIT = 12


class InvestigationState(TypedDict, total=False):
    investigation_id: str
    incident: IncidentInput
    window: TimeWindow
    attempt: int
    agent_runs: Annotated[list[AgentResult], operator.add]
    findings: MetricsAnalysisOutput | None
    validation: ValidationVerdict | None
    outcome: Outcome
    error: str | None


def build_graph(agent: MetricsAnalysisAgent, ctx: ToolContext):
    async def intake(state: InvestigationState) -> dict:
        log.info("investigation_intake", investigation_id=state["investigation_id"],
                 window_start=state["window"].start.isoformat(), window_end=state["window"].end.isoformat(),
                 alerts=len(state["incident"].alerts))
        return {"attempt": 0, "agent_runs": [], "findings": None, "validation": None, "error": None}

    async def investigate_metrics(state: InvestigationState) -> dict:
        feedback = []
        if state.get("validation") is not None:
            feedback = [f"[{i.code}] {i.message}" for i in state["validation"].issues if i.severity == "error"]
        attempt = state.get("attempt", 0) + 1
        with ctx.ledger.producing(agent.spec.name, attempt):
            if feedback and agent.profile.repair and state["agent_runs"]:
                # v3.1: repair the rejected report in the same run context (its evidence, journal and checks are
                # kept) instead of redoing the whole investigation; the report is validated again afterwards.
                result = await agent.repair(state["agent_runs"][-1], feedback[:20], ctx)
            else:
                result = await agent.investigate(
                    MetricsAgentInput(incident=state["incident"], window=state["window"], feedback=feedback[:20]),
                    ctx)
        return {"agent_runs": [result], "findings": result.output, "attempt": attempt}

    async def validate_report(state: InvestigationState) -> dict:
        if agent.profile.validator == "v3.1":
            # A repair continues its attempt: the evidence of every attempt of THIS run context is in scope.
            ids = [e for n in range(1, state.get("attempt", 1) + 1) for e in ctx.ledger.ids_for(agent.spec.name, n)]
            verdict = validate_v31(state.get("findings"), ctx.ledger, state["agent_runs"][-1].journal,
                                   attempt_ids=list(dict.fromkeys(ids)))
            VALIDATIONS.labels(verdict.verdict).inc()
            log.info("report_validated", investigation_id=state["investigation_id"], verdict=verdict.verdict,
                     errors=sum(i.severity == "error" for i in verdict.issues), attempt=state.get("attempt"))
            return {"validation": verdict}
        verdict = validate_findings(state.get("findings"), ctx.ledger,
                                    profile="v2" if agent.profile.validator == "v3" else agent.profile.validator,
                                    attempt_ids=ctx.ledger.ids_for(agent.spec.name, state.get("attempt", 1)))
        if agent.profile.validator == "v3" and state.get("findings") is not None:
            # Metrics v3: the v2 evidence rules + the journal rules (commitments, tracked refutation checks)
            verdict = with_journal_issues(verdict, state["agent_runs"][-1].journal, state["findings"])
        VALIDATIONS.labels(verdict.verdict).inc()
        log.info("report_validated", investigation_id=state["investigation_id"], verdict=verdict.verdict,
                 errors=sum(i.severity == "error" for i in verdict.issues), attempt=state.get("attempt"))
        return {"validation": verdict}

    def after_validation(state: InvestigationState) -> Literal["investigate_metrics", "finalize"]:
        last = state["agent_runs"][-1]
        if (state["validation"].verdict == "invalid" and last.status == "completed"
                and state.get("attempt", 0) < MAX_ATTEMPTS):
            return "investigate_metrics"
        return "finalize"

    async def finalize(state: InvestigationState) -> dict:
        verdict = state.get("validation")
        if state.get("findings") is None and agent.profile.fallback:
            # v3.2: valid evidence but no valid report -> the harness's INCONCLUSIVE report (no LLM call), itself
            # validated like any report; a security stop or a run without usable evidence stays agent_failed.
            ids = [e for n in range(1, state.get("attempt", 1) + 1) for e in ctx.ledger.ids_for(agent.spec.name, n)]
            ids = list(dict.fromkeys(ids))
            fb = await agent.fallback(state["agent_runs"], ids, ctx)
            if fb is not None:
                fv = validate_v31(fb, ctx.ledger, state["agent_runs"][-1].journal, attempt_ids=ids)
                log.info("fallback_report", investigation_id=state["investigation_id"], verdict=fv.verdict,
                         observations=len(fb.observations))
                if fv.verdict != "invalid":
                    return {"outcome": "inconclusive_fallback", "findings": fb, "validation": fv}
        if state.get("findings") is None:
            outcome: Outcome = "agent_failed"
        elif verdict is not None and verdict.verdict == "valid":
            outcome = "validated"
        elif verdict is not None and verdict.verdict == "valid_with_warnings":
            outcome = "validated_with_warnings"
        else:
            outcome = "unvalidated"
        return {"outcome": outcome}

    g = StateGraph(InvestigationState)
    g.add_node("intake", intake)
    g.add_node("investigate_metrics", investigate_metrics)
    g.add_node("validate_report", validate_report)
    g.add_node("finalize", finalize)
    g.add_edge(START, "intake")
    g.add_edge("intake", "investigate_metrics")
    g.add_edge("investigate_metrics", "validate_report")
    g.add_conditional_edges("validate_report", after_validation, ["investigate_metrics", "finalize"])
    g.add_edge("finalize", END)
    return g.compile()


async def run_investigation(agent: MetricsAnalysisAgent, ctx: ToolContext, investigation_id: str,
                            incident: IncidentInput, window: TimeWindow) -> InvestigationState:
    graph = build_graph(agent, ctx)
    return await graph.ainvoke({"investigation_id": investigation_id, "incident": incident, "window": window},
                               config={"recursion_limit": RECURSION_LIMIT})
