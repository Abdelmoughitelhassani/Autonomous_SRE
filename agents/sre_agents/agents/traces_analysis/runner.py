"""One Traces Analysis investigation: run -> validate -> (one corrected run) -> structured result + claims.

Independent of the Metrics LangGraph workflow (like the Logs runner): it needs only a Tempo ``ToolContext``.
Bounded: at most ``max_attempts`` agent runs, the corrective one under a smaller budget, seeing its rejected
submission and the validator's errors.  Every number of the metadata comes from the harness (usage, transcript,
ledger), never from the model.
"""

from __future__ import annotations

import json
import time
from collections import defaultdict

from ...contracts.agent import AgentResult
from ...contracts.common import TimeWindow
from ...contracts.evidence import TraceEvidence
from ...contracts.incident import IncidentInput
from ...contracts.report import Outcome, SourceError, ValidationIssue, ValidationVerdict
from ...contracts.traces_findings import TracesAnalysisOutput
from ...contracts.traces_result import ToolCallStat, TracesInvestigationMetadata, TracesInvestigationResult
from ...logs import get_logger
from ...tools.base import ToolContext
from ...workflow.journal_checks import with_journal_issues
from ..logs_analysis.runner import LOOP_FEEDBACK, _looped, repair_budget
from .agent import TracesAgentInput, TracesAnalysisAgent
from .claims import claims_from_traces
from .validation import prune_unsupported, validate_traces_findings

log = get_logger(__name__)
MAX_ATTEMPTS = 2


def source_errors(ctx: ToolContext, ids: list[str]) -> list[SourceError]:
    out = []
    for i in ids:
        ev = ctx.ledger.get(i, source="tempo")
        if isinstance(ev, TraceEvidence) and ev.status == "error":
            out.append(SourceError(evidence_id=ev.evidence_id, source="tempo", query_id=ev.query_id,
                                   error=(ev.error or "query failed")[:300]))
    return out[:50]


def tool_stats(runs: list[AgentResult], ctx: ToolContext, produced: list[str]) -> list[ToolCallStat]:
    """Calls and errors per tool from the transcripts; Tempo time per tool from the ledger records."""
    calls: dict[str, int] = defaultdict(int)
    errors: dict[str, int] = defaultdict(int)
    for r in runs:
        names: dict[str, str] = {}
        for m in r.transcript:
            for tc in m.get("tool_calls") or []:
                names[tc.get("id", "")] = (tc.get("function") or {}).get("name", "?")
            if m.get("role") == "tool":
                name = names.get(m.get("tool_call_id", ""), "?")
                calls[name] += 1
                try:
                    body = json.loads(m.get("content") or "{}")
                except ValueError:
                    body = {}
                if isinstance(body, dict) and (body.get("status") in ("error", "denied") or body.get("failed_queries")):
                    errors[name] += 1
    ms: dict[str, int] = defaultdict(int)
    for i in produced:
        ev = ctx.ledger.get(i, source="tempo")
        if isinstance(ev, TraceEvidence):
            ms[ev.tool] += ev.duration_ms
    return [ToolCallStat(tool=t, calls=calls[t], errors=errors[t], total_ms=ms.get(t, 0)) for t in sorted(calls)]


def _reused(runs: list[AgentResult]) -> int:
    return sum(1 for r in runs for m in r.transcript if m.get("role") == "tool"
               and ('"reused_without_new_query"' in (m.get("content") or "")
                    or '"already_returned"' in (m.get("content") or "")))


def headline(out: TracesAnalysisOutput | None, failed: list[str]) -> str:
    if out is None:
        return "No validated traces output (the agent failed)."
    return (f"status={out.status}: {len(out.findings)} change finding(s), {len(out.persistent_issues)} persistent "
            f"issue(s); {len(failed)} failed Tempo query(ies).")[:400]


def _outcome(result: AgentResult | None, verdict: ValidationVerdict | None) -> Outcome:
    if result is None or result.output is None:
        return "agent_failed"
    if verdict is not None and verdict.verdict == "valid":
        return "validated"
    if verdict is not None and verdict.verdict == "valid_with_warnings":
        return "validated_with_warnings"
    return "unvalidated"


def _pruned(output: TracesAnalysisOutput, verdict: ValidationVerdict, ctx: ToolContext, produced: list[str],
            window: TimeWindow) -> tuple[TracesAnalysisOutput, ValidationVerdict]:
    pruned = prune_unsupported(output, verdict)
    if pruned is None:
        return output, verdict
    candidate, removed = pruned
    again = validate_traces_findings(candidate, ctx.ledger, produced, window=window)
    if again.verdict == "invalid":
        return output, verdict
    note = ValidationIssue(severity="warning", code="findings_pruned",
                           message=f"removed unsupported item(s) {', '.join(removed)} after the last attempt")
    return candidate, ValidationVerdict(verdict="valid_with_warnings", issues=[note, *again.issues])


async def run_traces_investigation(agent: TracesAnalysisAgent, ctx: ToolContext, investigation_id: str,
                                   incident: IncidentInput, window: TimeWindow, *, leads: list[str] | None = None,
                                   max_attempts: int = MAX_ATTEMPTS
                                   ) -> tuple[TracesInvestigationResult, list[AgentResult]]:
    started = time.perf_counter()
    runs: list[AgentResult] = []
    produced: list[str] = []
    verdict: ValidationVerdict | None = None
    feedback: list[str] = []
    previous = None
    for attempt in range(1, max(1, max_attempts) + 1):
        budget = None if attempt == 1 else repair_budget(agent.spec.budget)
        if ctx.sources.tempo is not None:
            ctx.sources.tempo.delivered.clear()       # a new attempt is a new conversation
        with ctx.ledger.producing(agent.spec.name, attempt):
            result = await agent.investigate(TracesAgentInput(incident=incident, window=window, leads=leads or [],
                                                              feedback=feedback[:20], previous_output=previous),
                                             ctx, budget=budget)
        runs.append(result)
        produced.extend(e for e in result.evidence_ids if e.startswith("tr-"))
        produced = list(dict.fromkeys(produced))
        verdict = (validate_traces_findings(result.output, ctx.ledger, produced, window=window)
                   if isinstance(result.output, TracesAnalysisOutput) else None)
        if verdict is not None:
            verdict = with_journal_issues(verdict, result.journal, result.output)
        log.info("traces_report_validated", investigation_id=investigation_id, attempt=attempt, status=result.status,
                 verdict=verdict.verdict if verdict else None)
        if _looped(result):
            feedback, previous = [LOOP_FEEDBACK], None
            continue
        if result.status != "completed" or verdict is None or verdict.verdict != "invalid":
            break
        feedback = [f"[{i.code}] {i.message}" for i in verdict.issues if i.severity == "error"]
        previous = result.output

    last = runs[-1]
    failed = [e for e in produced if (ev := ctx.ledger.get(e)) is not None and ev.status == "error"]
    errors = [f"attempt {i}: {r.status} ({r.stop_reason})" + (f": {r.error[:200]}" if r.error else "")
              for i, r in enumerate(runs, 1) if r.status != "completed"]
    errors += [f"{v.rule}: {v.detail[:160]}" for r in runs for v in r.violations][: max(0, 20 - len(errors))]
    output = last.output if isinstance(last.output, TracesAnalysisOutput) else None
    if output is not None and verdict is not None and verdict.verdict == "invalid":
        output, verdict = _pruned(output, verdict, ctx, produced, window)
    if output is None:
        verdict = None
    meta = TracesInvestigationMetadata(
        agent_name=agent.spec.name, agent_version=agent.spec.version, prompt_version=agent.spec.prompt_version,
        investigation_id=investigation_id, window=window, baseline_window=window.baseline(), status=last.status,
        outcome=_outcome(last, verdict), attempts=len(runs), llm_calls=sum(r.usage.llm_calls for r in runs),
        tool_calls=sum(r.usage.tool_calls for r in runs), input_tokens=sum(r.usage.input_tokens for r in runs),
        output_tokens=sum(r.usage.output_tokens for r in runs),
        estimated_cost_usd=round(sum(r.usage.estimated_cost_usd for r in runs), 6),
        duration_ms=int((time.perf_counter() - started) * 1000), provider=last.provider, model=last.model,
        errors=errors[:20], failed_evidence_ids=failed, source_errors=source_errors(ctx, produced),
        tool_stats=tool_stats(runs, ctx, produced),
        journal_steps=sum(1 for r in runs for e in r.journal if e.get("type") == "step"),
        tempo_records_reused=_reused(runs), headline=headline(output, failed))
    claims = claims_from_traces(output, ctx.ledger, verdict, attempt=len(runs))
    return TracesInvestigationResult(metadata=meta, output=output, validation=verdict, claims=claims,
                                     evidence_ids=produced), runs
