"""The structured result of one Logs Analysis investigation: the validated output plus harness metadata.

Kept apart from ``logs_findings`` (the LLM-facing contract, registered in ``OUTPUT_MODELS``) because it refers
to the report-level types (``Outcome``, ``ValidationVerdict``).
"""

from __future__ import annotations

from pydantic import Field

from .agent import AgentStatus
from .common import Strict, TimeWindow
from .logs_findings import LogsAnalysisOutput
from .report import Outcome, SourceError, ValidationVerdict


class LogsInvestigationMetadata(Strict):
    """Filled by the harness, never by the model."""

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
    failed_evidence_ids: list[str] = Field(default_factory=list, description="Loki queries that returned an error.")
    source_errors: list[SourceError] = Field(default_factory=list, max_length=50,
                                             description="Every failed Loki query (id, query, service, error).")
    overview_services_ok: list[str] = Field(default_factory=list, description="Services whose overview succeeded.")
    overview_services_failed: list[str] = Field(default_factory=list,
                                                description="Services whose overview failed (incomplete coverage).")
    headline: str = Field(default="", max_length=400,
                          description="Built by the harness from the STRUCTURED fields of the output (status, "
                                      "counts, baseline, coverage): authoritative over the model's free summary.")
    loki_records_reused: int = Field(default=0, ge=0,
                                     description="Tool answers served from this investigation's ledger "
                                                 "(identical query, not sent to Loki again).")


class LogsInvestigationResult(Strict):
    """The stable, structured result of one Logs Analysis investigation (what an orchestrator consumes)."""

    metadata: LogsInvestigationMetadata
    output: LogsAnalysisOutput | None = None
    validation: ValidationVerdict | None = None
    evidence_ids: list[str] = Field(default_factory=list, description="Every LogEvidence id this run produced.")
