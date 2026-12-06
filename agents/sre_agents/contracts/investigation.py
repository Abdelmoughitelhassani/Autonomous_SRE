"""Structured, auditable investigation state of a dynamic agent (``record_investigation_step``).

The agent does NOT reveal private reasoning.  It records, when it decides, a compact structured step:
its current hypotheses (with a status), the checks it commits to run, the checks it resolved (with the evidence
that resolved them, or why they cannot be run), what is missing, the contradictions it saw, its next action and a
one-line justification.  The runtime (``AgentRuntime``) validates every step against what really happened:

* evidence ids must have been returned to the agent in this run (no self-attributed evidence);
* a check resolved as ``done`` must cite evidence obtained AFTER the check was planned (no retro-fitting an old
  result onto a new promise);
* a check resolved as ``not_possible`` needs a reason;
* with ``AgentSpec.require_verification``, a submission is refused while committed checks are still open and
  the budget allows running them (the agent runs them or declares why it cannot).

Nothing here prescribes WHICH checks to run: the model decides; the harness only keeps it to its word.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator

from .common import Strict

HYP_ID = r"^h[0-9]{1,2}$"
CHECK_ID = r"^c[0-9]{1,2}$"
HypothesisStatus = Literal["open", "supported", "weakened", "refuted", "well_supported"]
CheckKind = Literal["confirm", "refute", "discriminate", "temporal_order", "independent_signal", "scope", "other"]


class HypothesisState(Strict):
    id: str = Field(pattern=HYP_ID, description="Stable id across steps, e.g. 'h1'.")
    statement: str = Field(min_length=5, max_length=300)
    status: HypothesisStatus
    evidence_ids: list[str] = Field(default_factory=list, max_length=8,
                                    description="Evidence returned in this run that bears on it.")


class PlannedCheck(Strict):
    id: str = Field(pattern=CHECK_ID, description="e.g. 'c1'. Committing to a check means running it.")
    hypothesis_ids: list[str] = Field(min_length=1, max_length=4)
    kind: CheckKind
    goal: str = Field(min_length=5, max_length=240, description="What result would confirm or refute what.")


class CheckResolution(Strict):
    id: str = Field(pattern=CHECK_ID)
    outcome: Literal["done", "not_possible"]
    evidence_ids: list[str] = Field(default_factory=list, max_length=8,
                                    description="done: evidence obtained by running the check.")
    result: str = Field(min_length=3, max_length=240, description="What it showed, or why it cannot be run.")
    effect: Literal["supports", "weakens", "refutes", "neutral", "not_applicable"]

    @model_validator(mode="after")
    def _evidence(self) -> CheckResolution:
        if self.outcome == "done" and not self.evidence_ids:
            raise ValueError("a check resolved as 'done' must cite the evidence that resolved it")
        return self


class InvestigationStep(Strict):
    """One decision point.  ``hypotheses`` is the FULL current state (not a delta)."""

    hypotheses: list[HypothesisState] = Field(default_factory=list, max_length=6)
    planned_checks: list[PlannedCheck] = Field(default_factory=list, max_length=6)
    resolved_checks: list[CheckResolution] = Field(default_factory=list, max_length=6)
    missing_information: list[str] = Field(default_factory=list, max_length=5)
    contradictions: list[str] = Field(default_factory=list, max_length=5)
    next_action: str = Field(min_length=3, max_length=240)
    decision: Literal["continue", "conclude"]
    rationale: str = Field(min_length=3, max_length=300, description="Concise justification of the decision.")

    @model_validator(mode="after")
    def _ids(self) -> InvestigationStep:
        for kind, ids in (("hypothesis", [h.id for h in self.hypotheses]),
                          ("planned check", [c.id for c in self.planned_checks]),
                          ("resolved check", [c.id for c in self.resolved_checks])):
            if len(ids) != len(set(ids)):
                raise ValueError(f"duplicate {kind} ids")
        for t in (*self.missing_information, *self.contradictions):
            if len(t) > 200:
                raise ValueError("missing_information / contradictions items are at most 200 characters")
        return self


JOURNAL_TOOL = "record_investigation_step"
JOURNAL_TOOL_DESCRIPTION = (
    "Record your investigation state at a decision point (no data is queried; it costs no tool budget): current "
    "hypotheses with status, the checks you commit to run (planned_checks), checks you resolved (with the "
    "evidence that resolved them, or why they cannot be run), missing information, contradictions, your next "
    "action and a one-line rationale. Call it together with the data tools of the same turn. Committed checks "
    "must be run or resolved as not_possible before submit_findings is accepted.")
