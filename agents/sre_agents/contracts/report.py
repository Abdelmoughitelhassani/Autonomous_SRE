"""The investigation report.

``findings`` / ``validation`` are the Metrics agent's validated output, as in every report written so far.
``agent_findings`` holds one entry per agent of the investigation (the Metrics agent included), each with
its output contract and its own validation verdict: the place where the results of several agents live.
``evidence`` is the single ledger of the investigation, every source together (discriminated by ``source``).
Each ``agent_findings`` entry may carry ``claims`` (``contracts/claims.py``): the harness-built, source-agnostic
form of that agent's output.  Entries and reports written before claims existed load unchanged.
Nothing here describes a scenario, a fault or a ground truth: those stay on the evaluator side.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, SerializeAsAny, model_serializer, model_validator

from .agent import AgentResult, Usage, Violation, typed_output
from .claims import ClaimSet
from .common import Strict, TimeWindow
from .evidence import AnyEvidence
from .findings import MetricsAnalysisOutput
from .incident import IncidentInput

InvestigationStatus = Literal["queued", "running", "completed", "failed"]
# "inconclusive_fallback" (Metrics v3.2): no valid report from the agent; the harness wrote an INCONCLUSIVE report
# from the evidence the agent obtained (no cause asserted, never a correct diagnosis).
Outcome = Literal["validated", "validated_with_warnings", "unvalidated", "agent_failed", "inconclusive_fallback"]


class ValidationIssue(Strict):
    severity: Literal["error", "warning"]
    code: str
    message: str = Field(max_length=500)
    ref: str | None = None


class ValidationVerdict(Strict):
    verdict: Literal["valid", "valid_with_warnings", "invalid"]
    issues: list[ValidationIssue] = Field(default_factory=list)


class SourceError(Strict):
    """A query of a data source that FAILED, recorded by the harness from the ledger (never by a model).

    It is a limitation of the investigation, never evidence of an anomaly."""

    evidence_id: str
    source: str
    query_id: str
    service: str | None = None
    error: str = Field(max_length=300)


class AgentFindings(Strict):
    """The final, validated output of one agent of the investigation.

    ``source_errors`` (optional, harness-produced) lists the failed source queries of that agent.  It is left out
    of the serialised form when empty, so entries without it (e.g. the Metrics agent's) are unchanged.
    ``claims`` (optional, harness-produced) is the agent's output as shared claims; left out when absent."""

    agent: str
    output_model: str | None = None
    findings: SerializeAsAny[BaseModel] | None = None
    validation: ValidationVerdict | None = None
    source_errors: list[SourceError] = Field(default_factory=list, max_length=50)
    claims: ClaimSet | None = None

    @model_serializer(mode="wrap")
    def _omit_empty_source_errors(self, handler: Any) -> dict[str, Any]:
        data = handler(self)
        if not data.get("source_errors"):
            data.pop("source_errors", None)
        if data.get("claims") is None:
            data.pop("claims", None)
        return data

    @model_validator(mode="after")
    def _claims_are_this_agents(self) -> AgentFindings:
        if self.claims is not None and self.claims.source_agent != self.agent:
            raise ValueError(f"claims of {self.claims.source_agent} in the entry of {self.agent}")
        return self

    @model_validator(mode="before")
    @classmethod
    def _typed(cls, data: Any) -> Any:
        return typed_output(data, "findings")


class InvestigationReport(Strict):
    investigation_id: str
    status: InvestigationStatus
    outcome: Outcome | None = None
    incident: IncidentInput
    window: TimeWindow
    baseline_window: TimeWindow
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    findings: MetricsAnalysisOutput | None = None       # Metrics agent (kept for existing consumers)
    validation: ValidationVerdict | None = None         # ... and its verdict
    agent_findings: list[AgentFindings] = Field(default_factory=list)
    evidence: list[AnyEvidence] = Field(default_factory=list)
    agent_runs: list[AgentResult] = Field(default_factory=list)
    usage: Usage = Field(default_factory=Usage)
    violations: list[Violation] = Field(default_factory=list)
    error: str | None = None


class InvestigationSummary(Strict):
    investigation_id: str
    status: InvestigationStatus
    outcome: Outcome | None
    title: str
    created_at: datetime
    finished_at: datetime | None
