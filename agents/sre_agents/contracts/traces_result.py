"""The structured result of one Traces Analysis investigation: the validated output plus harness metadata
(filled by the harness, never by the model).  Same shape as ``logs_result``."""

from __future__ import annotations

from pydantic import Field

from .agent import AgentStatus
from .claims import ClaimSet
from .common import Strict, TimeWindow
from .report import Outcome, SourceError, ValidationVerdict
from .traces_findings import TracesAnalysisOutput


class ToolCallStat(Strict):
    tool: str
    calls: int = Field(ge=0)
    errors: int = Field(ge=0)
    total_ms: int = Field(ge=0)


class TracesInvestigationMetadata(Strict):
    agent_name: str
    agent_version: str
    prompt_version: str
    investigation_id: str
    window: TimeWindow
    baseline_window: TimeWindow
    status: AgentStatus
    outcome: Outcome
    attempts: int = Field(ge=0)
    llm_calls: int = Field(ge=0)
    tool_calls: int = Field(ge=0)
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    estimated_cost_usd: float = Field(ge=0.0)
    duration_ms: int = Field(ge=0)
    provider: str
    model: str
    errors: list[str] = Field(default_factory=list, max_length=20)
    failed_evidence_ids: list[str] = Field(default_factory=list)
    source_errors: list[SourceError] = Field(default_factory=list, max_length=50)
    tool_stats: list[ToolCallStat] = Field(default_factory=list, description="Per tool: calls, errors, time.")
    journal_steps: int = Field(default=0, ge=0)
    tempo_records_reused: int = Field(default=0, ge=0)
    headline: str = Field(default="", max_length=400)


class TracesInvestigationResult(Strict):
    metadata: TracesInvestigationMetadata
    output: TracesAnalysisOutput | None = None
    validation: ValidationVerdict | None = None
    claims: ClaimSet | None = None
    evidence_ids: list[str] = Field(default_factory=list, description="Every TraceEvidence id this run produced.")
