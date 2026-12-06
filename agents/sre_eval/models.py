"""Evaluator records.  These hold ground-truth-derived fields and are never shown to an agent."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from sre_agents.contracts.common import utcnow

Outcome = Literal["CORRECT", "PARTIAL", "WRONG", "NO_ANOMALY_CLAIMED", "NO_HYPOTHESIS", "TECHNICAL_FAILURE"]
TechCategory = Literal["provider_error", "provider_quota", "timeout", "budget_exhausted", "invalid_output",
                       "aborted_policy", "infrastructure", "replay_miss", "none"]


class EvidenceUse(BaseModel):
    available: list[str] = Field(default_factory=list, description="query ids in the evidence ledger")
    consulted: list[str] = Field(default_factory=list, description="query ids shown to the LLM")
    cited: list[str] = Field(default_factory=list, description="query ids cited by the final findings")
    discriminating_available: bool = False
    discriminating_consulted: bool = False
    discriminating_cited: bool = False
    discriminating_in_triage: bool = Field(default=False,
                                           description="a discriminating deviation was in the triage (before the LLM)")


class Diagnosis(BaseModel):
    status: str | None = None
    top: dict[str, Any] | None = None
    hypotheses: list[dict[str, Any]] = Field(default_factory=list)


class TrialRecord(BaseModel):
    trial_id: str
    kind: Literal["replay", "legacy_recorded"]
    created_at: datetime = Field(default_factory=utcnow)
    window_id: str
    scenario_id: str
    capture_id: str | None = None
    config: dict[str, Any] = Field(default_factory=dict, description="profile, llm, model, budget, versions")
    agent_status: str | None = None
    stop_reason: str | None = None
    technical: TechCategory = "none"
    technical_detail: str | None = None
    tools_called: list[str] = Field(default_factory=list)
    evidence: EvidenceUse = Field(default_factory=EvidenceUse)
    diagnosis: Diagnosis = Field(default_factory=Diagnosis)
    outcome: Outcome = "TECHNICAL_FAILURE"
    outcome_detail: str = ""
    validation: dict[str, Any] = Field(default_factory=dict, description="profile -> verdict / issue codes")
    llm_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    replay: dict[str, int] = Field(default_factory=dict)
    leak_hits: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
