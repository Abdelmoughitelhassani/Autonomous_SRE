"""Common contracts for the multi-agent investigation (Phase 1: PREPARATION ONLY).

Status, stated plainly: nothing in this module makes agents collaborate yet.  The Metrics agent runs in the
LangGraph workflow, the Logs agent after it (``service._run_logs``), the Traces agent through its own runner; no RCA
agent and no Independent Verifier exist.  This module fixes the INTERFACES the next mission wires together:

* ``SpecialistReport`` - the one envelope every specialist (metrics, logs, traces) hands to an orchestrator: its
  validated output's claims, evidence ids, outcome, limitations and harness-measured cost.  Adapters exist for the
  Logs and Traces results (``from_logs_result``, ``from_traces_result``); Metrics needs one in the workflow (its
  claims already exist as ``AgentFindings.claims``);
* ``Lead`` - an UNVERIFIED pointer one agent gives another (a component, a period, a trace id, an operation) with
  the evidence it came from.  A lead is never evidence: the receiving agent must check it with its own tools
  (the Traces agent already accepts leads as text: ``TracesAgentInput.leads``);
* ``RCAInput`` / ``RCAOutput`` - contract of the future RCA agent: ranked causal hypotheses that may only cite
  claims of the specialist reports, with supporting AND contradicting claims and the checks still needed;
* ``VerificationRequest`` / ``VerificationResult`` - contract of the future Independent Verifier: it re-checks
  claims / hypotheses with its OWN queries and returns confirmed / refuted / unverifiable per item;
* ``check_rca_references`` - deterministic rule an orchestrator applies to an RCA output (no invented claim ids).

Every type here is data; no model writes harness fields (costs, outcomes, evidence ids are copied from results).
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import Field, model_validator

from ..topology import ComponentName
from .claims import ClaimSet
from .common import Strict, TimeWindow
from .report import Outcome, SourceError

IMPLEMENTED_ROLES = frozenset({"metrics", "logs", "traces"})          # agents that exist and produce claims
PLANNED_ROLES = frozenset({"rca", "verifier"})                        # contracts only (next missions)


class AgentRole(StrEnum):
    METRICS = "metrics"
    LOGS = "logs"
    TRACES = "traces"
    RCA = "rca"
    VERIFIER = "verifier"


class RunCost(Strict):
    """Harness-measured cost of one specialist run (all attempts)."""

    attempts: int = Field(ge=0)
    llm_calls: int = Field(ge=0)
    tool_calls: int = Field(ge=0)
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    estimated_cost_usd: float = Field(ge=0.0)
    duration_ms: int = Field(ge=0)
    provider: str
    model: str


class SpecialistReport(Strict):
    """What one specialist agent hands to the orchestrator / RCA / verifier."""

    role: Literal["metrics", "logs", "traces"]
    agent: str
    agent_version: str
    prompt_version: str
    investigation_id: str
    window: TimeWindow
    outcome: Outcome
    status: str = Field(description="The specialist output's own status (anomaly_found, no_anomaly, ...).")
    claims: ClaimSet | None = None
    evidence_ids: list[str] = Field(default_factory=list)
    source_errors: list[SourceError] = Field(default_factory=list, max_length=50)
    limitations: list[str] = Field(default_factory=list, max_length=30)
    cost: RunCost


class Lead(Strict):
    """An unverified pointer from one agent to another.  Never evidence: the receiver checks it."""

    from_role: AgentRole
    kind: Literal["component", "period", "trace_id", "operation", "dependency"]
    component: ComponentName | None = None
    value: str = Field(min_length=1, max_length=120, pattern=r"^[A-Za-z0-9_.:/{} +-]+$")
    period: TimeWindow | None = None
    from_claim_ids: list[str] = Field(default_factory=list, max_length=6)
    evidence_ids: list[str] = Field(default_factory=list, max_length=6)

    def as_text(self) -> str:
        where = f" on {self.component}" if self.component else ""
        when = f" ({self.period.start.isoformat()} -> {self.period.end.isoformat()})" if self.period else ""
        return f"[{self.from_role.value}] {self.kind}{where}: {self.value}{when}"[:300]


# --- future RCA agent (contract only) ---------------------------------------------------------------------------
class RCAInput(Strict):
    investigation_id: str
    window: TimeWindow
    reports: list[SpecialistReport] = Field(min_length=1, max_length=3)


class CausalHypothesis(Strict):
    id: str = Field(pattern=r"^r[0-9]{1,2}$")
    statement: str = Field(min_length=10, max_length=400)
    component: ComponentName
    mechanism: str = Field(min_length=3, max_length=120)
    supporting_claim_ids: list[str] = Field(min_length=1, max_length=12)
    contradicting_claim_ids: list[str] = Field(default_factory=list, max_length=12)
    sources: list[Literal["metrics", "logs", "traces"]] = Field(min_length=1, max_length=3)
    confidence: float = Field(ge=0.0, le=1.0)
    checks_needed: list[str] = Field(default_factory=list, max_length=6)


class RCAOutput(Strict):
    status: Literal["hypotheses_ranked", "inconclusive", "insufficient_data"]
    hypotheses: list[CausalHypothesis] = Field(default_factory=list, max_length=5)
    summary: str = Field(min_length=5, max_length=1200)

    @model_validator(mode="after")
    def _ranked(self) -> RCAOutput:
        if self.status == "hypotheses_ranked" and not self.hypotheses:
            raise ValueError("hypotheses_ranked needs at least one hypothesis")
        return self


def check_rca_references(output: RCAOutput, reports: list[SpecialistReport]) -> list[str]:
    """Problems of an RCA output against the reports it was given (empty = fine): unknown claim ids, a source
    claimed without a claim of that source, a claim cited both for and against."""
    owner = {c.claim_id: r.role for r in reports if r.claims for c in r.claims.claims}
    problems = []
    for h in output.hypotheses:
        cited = [*h.supporting_claim_ids, *h.contradicting_claim_ids]
        unknown = sorted({c for c in cited if c not in owner})
        if unknown:
            problems.append(f"{h.id}: unknown claim ids {unknown}")
        both = set(h.supporting_claim_ids) & set(h.contradicting_claim_ids)
        if both:
            problems.append(f"{h.id}: claims cited as supporting and contradicting {sorted(both)}")
        roles = {owner[c] for c in h.supporting_claim_ids if c in owner}
        if set(h.sources) - roles:
            problems.append(f"{h.id}: sources {sorted(set(h.sources) - roles)} without a supporting claim")
    return problems


# --- future Independent Verifier (contract only) ---------------------------------------------------------------
class VerificationRequest(Strict):
    investigation_id: str
    window: TimeWindow
    claim_ids: list[str] = Field(default_factory=list, max_length=30)
    hypothesis_ids: list[str] = Field(default_factory=list, max_length=5)
    roles_allowed: list[Literal["metrics", "logs", "traces"]] = Field(min_length=1, max_length=3,
                                                                     description="Sources it may query itself.")


class VerificationItem(Strict):
    ref: str = Field(description="A claim id (cl-...) or a hypothesis id (r..).")
    verdict: Literal["confirmed", "refuted", "unverifiable"]
    own_evidence_ids: list[str] = Field(default_factory=list, max_length=12,
                                        description="Evidence the VERIFIER obtained itself (not the specialist's).")
    reason: str = Field(min_length=3, max_length=400)

    @model_validator(mode="after")
    def _evidence(self) -> VerificationItem:
        if self.verdict != "unverifiable" and not self.own_evidence_ids:
            raise ValueError("a confirmed / refuted verdict needs the verifier's own evidence")
        return self


class VerificationResult(Strict):
    items: list[VerificationItem] = Field(default_factory=list, max_length=40)


# --- adapters from what exists today -------------------------------------------------------------------------
def _cost(m) -> RunCost:
    return RunCost(attempts=m.attempts, llm_calls=m.llm_calls, tool_calls=m.tool_calls, input_tokens=m.input_tokens,
                   output_tokens=m.output_tokens, estimated_cost_usd=m.estimated_cost_usd, duration_ms=m.duration_ms,
                   provider=m.provider, model=m.model)


def _limits(lim) -> list[str]:
    out: list[str] = []
    for k in ("unavailable_sources", "missing_data", "time_limits", "unverified"):
        out += [f"{k}: {x}"[:200] for x in getattr(lim, k, [])]
    return out[:30]


def from_traces_result(result) -> SpecialistReport:
    """``TracesInvestigationResult`` -> ``SpecialistReport``."""
    m, out = result.metadata, result.output
    return SpecialistReport(role="traces", agent=m.agent_name, agent_version=m.agent_version,
                            prompt_version=m.prompt_version, investigation_id=m.investigation_id, window=m.window,
                            outcome=m.outcome, status=out.status if out else "agent_failed", claims=result.claims,
                            evidence_ids=result.evidence_ids, source_errors=m.source_errors,
                            limitations=_limits(out.limitations) if out else [], cost=_cost(m))


def from_logs_result(result, claims: ClaimSet | None = None) -> SpecialistReport:
    """``LogsInvestigationResult`` (+ its claims, built by ``claims_from_logs``) -> ``SpecialistReport``."""
    m, out = result.metadata, result.output
    return SpecialistReport(role="logs", agent=m.agent_name, agent_version=m.agent_version,
                            prompt_version=m.prompt_version, investigation_id=m.investigation_id, window=m.window,
                            outcome=m.outcome, status=out.status if out else "agent_failed", claims=claims,
                            evidence_ids=result.evidence_ids, source_errors=m.source_errors,
                            limitations=_limits(out.limitations) if out else [], cost=_cost(m))


def leads_from_report(report: SpecialistReport, *, max_leads: int = 6) -> list[Lead]:
    """Deterministic leads from a report's validated claims (component + signal), for another specialist.  Only
    claims that passed their validator; a lead carries the claim and evidence ids it came from."""
    out: list[Lead] = []
    if report.claims is None:
        return out
    for c in report.claims.claims:
        if c.validation_status not in ("passed", "passed_with_warnings") or c.component is None:
            continue
        out.append(Lead(from_role=AgentRole(report.role), kind="component", component=c.component,
                        value=f"{c.signal or 'change'} {c.direction or ''}".strip(), period=c.period,
                        from_claim_ids=[c.claim_id], evidence_ids=c.evidence_ids[:6]))
        if len(out) >= max_leads:
            break
    return out
