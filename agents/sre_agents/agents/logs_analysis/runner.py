"""One Logs Analysis investigation: run -> validate -> (one corrected run) -> structured result.

Independent of the Metrics workflow (LangGraph): it needs only a Loki ``ToolContext``.  Termination is
bounded: at most ``max_attempts`` agent runs, each under its own budget; the corrective run gets a smaller
one (``REPAIR_BUDGET_SHARE``) and sees its rejected submission plus the validator's errors.
"""

from __future__ import annotations

import re
import time

from ...contracts.agent import AgentResult, Budget
from ...contracts.common import TimeWindow
from ...contracts.incident import IncidentInput
from ...contracts.logs_findings import LogsAnalysisOutput
from ...contracts.logs_result import LogsInvestigationMetadata, LogsInvestigationResult
from ...contracts.evidence import LogEvidence
from ...contracts.report import Outcome, SourceError, ValidationIssue, ValidationVerdict
from ...logs import get_logger
from ...tools.base import ToolContext
from .agent import LogsAgentInput, LogsAnalysisAgent
from ...workflow.journal_checks import with_journal_issues
from .validation import overview_coverage, prune_unsupported, record_signature, validate_logs_findings

log = get_logger(__name__)
MAX_ATTEMPTS = 2
REPAIR_BUDGET_SHARE = 0.5


LOOP_FEEDBACK = ("[repeated_call] Your previous attempt was stopped because it called again tools whose results it "
                 "already had. Every result of a batch of parallel calls is returned: never call the same tool with "
                 "the same arguments twice. Make each call once, use its result, then call submit_findings.")


def _looped(result: AgentResult) -> bool:
    """The run was aborted by the policy limit and every violation was a repeated call (no forbidden tool or
    query): a model loop, not an attempt to step outside the contract."""
    return (result.status == "aborted_policy" and bool(result.violations)
            and all(v.rule == "repeated_call" for v in result.violations))


def repair_budget(b: Budget) -> Budget:
    return b.model_copy(update={
        "max_llm_calls": max(3, int(b.max_llm_calls * REPAIR_BUDGET_SHARE)),
        "max_tool_calls": max(2, int(b.max_tool_calls * REPAIR_BUDGET_SHARE)),
        "max_input_tokens": max(1_000, int(b.max_input_tokens * REPAIR_BUDGET_SHARE)),
        "max_output_tokens": max(500, int(b.max_output_tokens * REPAIR_BUDGET_SHARE)),
        "wall_clock_s": max(30.0, b.wall_clock_s * REPAIR_BUDGET_SHARE)})


def source_errors(ctx: ToolContext, ids: list[str]) -> list[SourceError]:
    """The failed Loki queries among ``ids``, from the ledger: deterministic, whatever the model wrote."""
    out = []
    for i in ids:
        ev = ctx.ledger.get(i)
        if isinstance(ev, LogEvidence) and ev.status == "error":
            sig = record_signature(ev) or {}
            service = sig.get("service") or _service_of(ev.logql)
            out.append(SourceError(evidence_id=ev.evidence_id, source="loki", query_id=ev.query_id,
                                   service=service, error=(ev.error or "query failed")[:300]))
    return out[:50]


def _service_of(logql: str) -> str | None:
    m = re.search(r'service_name="([a-z-]+)"', logql)
    return m.group(1) if m else None


def headline(out: LogsAnalysisOutput | None, ok_services: list[str], failed_services: list[str],
             failed: list[str]) -> str:
    """A deterministic sentence from the structured fields only (never from the model's text)."""
    if out is None:
        return "No validated logs output (the agent failed)."
    cover = f"overview read for {len(ok_services)} service(s)" + (
        f", failed for {', '.join(failed_services)}" if failed_services else "")
    return (f"status={out.status}: {len(out.findings)} change finding(s), {len(out.persistent_issues)} persistent "
            f"issue(s) present in both windows, baseline {out.baseline_assessment}; {cover}; "
            f"{len(failed)} failed query(ies).")[:400]


def _reused(runs: list[AgentResult]) -> int:
    """Tool answers whose records came from the ledger without a new Loki query (traceability counter)."""
    n = 0
    for r in runs:
        for m in r.transcript:
            if m.get("role") == "tool" and '"reused_without_new_query"' in (m.get("content") or ""):
                n += 1
    return n


def _pruned(output: LogsAnalysisOutput, verdict: ValidationVerdict, ctx: ToolContext, produced: list[str],
            agent: LogsAnalysisAgent, final_ids: list[str]) -> tuple[LogsAnalysisOutput, ValidationVerdict]:
    """After the last attempt: drop the findings whose errors are local to them, if what remains passes the
    whole validation again (a supported finding is not lost because another one was not).  Otherwise the
    output stays as submitted, invalid."""
    pruned = prune_unsupported(output, verdict)
    if pruned is None:
        return output, verdict
    candidate, removed, reasons = pruned
    again = validate_logs_findings(candidate, ctx.ledger, produced, thresholds=agent.thresholds,
                                   final_attempt_ids=final_ids)
    if again.verdict == "invalid":
        return output, verdict
    notes = []
    findings = [r for r in removed if r != "summary"]
    if findings:
        notes.append(ValidationIssue(severity="warning", code="findings_pruned",
                                     message=f"removed unsupported finding(s) {', '.join(findings)} after the last "
                                             f"attempt ({'; '.join(reasons)})"[:500]))
    if "summary" in removed:
        notes.append(ValidationIssue(severity="warning", code="summary_replaced",
                                     message="the summary contradicted the structured fields: replaced by one "
                                             "written from them", ref="summary"))
    return candidate, ValidationVerdict(verdict="valid_with_warnings", issues=[*notes, *again.issues])


def _outcome(result: AgentResult | None, verdict: ValidationVerdict | None) -> Outcome:
    if result is None or result.output is None:
        return "agent_failed"
    if verdict is not None and verdict.verdict == "valid":
        return "validated"
    if verdict is not None and verdict.verdict == "valid_with_warnings":
        return "validated_with_warnings"
    return "unvalidated"


async def run_logs_investigation(agent: LogsAnalysisAgent, ctx: ToolContext, investigation_id: str,
                                 incident: IncidentInput, window: TimeWindow, *,
                                 max_attempts: int = MAX_ATTEMPTS) -> tuple[LogsInvestigationResult, list[AgentResult]]:
    started = time.perf_counter()
    runs: list[AgentResult] = []
    produced: list[str] = []
    verdict: ValidationVerdict | None = None
    feedback: list[str] = []
    previous = None
    for attempt in range(1, max(1, max_attempts) + 1):
        budget = None if attempt == 1 else repair_budget(agent.spec.budget)
        if ctx.sources.loki is not None:
            ctx.sources.loki.delivered.clear()      # a new attempt is a new conversation: nothing delivered yet
        with ctx.ledger.producing(agent.spec.name, attempt):      # provenance of every record of this attempt
            result = await agent.investigate(LogsAgentInput(incident=incident, window=window,
                                                            feedback=feedback[:20], previous_output=previous),
                                             ctx, budget=budget)
        runs.append(result)
        produced.extend(e for e in result.evidence_ids if e.startswith("lg-"))
        verdict = (validate_logs_findings(result.output, ctx.ledger, produced, thresholds=agent.thresholds,
                                          final_attempt_ids=result.evidence_ids,
                                          window=window if getattr(agent, "dynamic", False) else None)
                   if result.output is not None else None)
        if verdict is not None and getattr(agent, "dynamic", False):
            verdict = with_journal_issues(verdict, result.journal, result.output)
        log.info("logs_report_validated", investigation_id=investigation_id, attempt=attempt, status=result.status,
                 verdict=verdict.verdict if verdict else None)
        if _looped(result):              # stopped for repeating calls: the evidence is there, ask again once
            feedback, previous = [LOOP_FEEDBACK], None
            continue
        if result.status != "completed" or verdict is None or verdict.verdict != "invalid":
            break
        feedback = [f"[{i.code}] {i.message}" for i in verdict.issues if i.severity == "error"]
        previous = result.output

    last = runs[-1]
    produced_ids = list(dict.fromkeys(produced))
    failed = [e for e in produced_ids if (ev := ctx.ledger.get(e)) is not None and ev.status == "error"]
    errors = [f"attempt {i}: {r.status} ({r.stop_reason})" + (f": {r.error[:200]}" if r.error else "")
              for i, r in enumerate(runs, 1) if r.status != "completed"]
    errors += [f"{v.rule}: {v.detail[:160]}" for r in runs for v in r.violations][: 20 - len(errors)]
    ok_services, failed_services = overview_coverage(ctx.ledger, produced_ids)
    output = last.output
    if output is not None and verdict is not None and verdict.verdict == "invalid":
        output, verdict = _pruned(output, verdict, ctx, produced, agent, last.evidence_ids)
    if output is None:
        verdict = None
    meta = LogsInvestigationMetadata(
        agent_name=agent.spec.name, agent_version=agent.spec.version, prompt_version=agent.spec.prompt_version,
        investigation_id=investigation_id, window=window, baseline_window=window.baseline(), status=last.status,
        outcome=_outcome(last, verdict), attempts=len(runs), llm_calls=sum(r.usage.llm_calls for r in runs),
        tool_calls=sum(r.usage.tool_calls for r in runs), input_tokens=sum(r.usage.input_tokens for r in runs),
        output_tokens=sum(r.usage.output_tokens for r in runs),
        estimated_cost_usd=round(sum(r.usage.estimated_cost_usd for r in runs), 6),
        duration_ms=int((time.perf_counter() - started) * 1000), provider=last.provider, model=last.model,
        errors=errors[:20], failed_evidence_ids=failed, source_errors=source_errors(ctx, produced_ids),
        overview_services_ok=ok_services, overview_services_failed=failed_services,
        headline=headline(output, ok_services, failed_services, failed),
        loki_records_reused=_reused(runs))
    return LogsInvestigationResult(metadata=meta, output=output, validation=verdict, evidence_ids=produced_ids), runs
