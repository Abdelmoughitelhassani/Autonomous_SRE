"""Metrics v3.1 investigation journal: a DELTA per step, the full state kept by the harness.

v3's ``record_investigation_step`` restated the whole state at every step (hypotheses, checks, missing information,
next action...), and every restatement stayed in the context resent on every call (post-mortem R3, 10 % of the
input tokens).  In v3.1 a step only carries what changed; the harness merges it into its state and shows the
current state once per request (the working-memory block), so nothing is lost and nothing is repeated.

Commitment rules (enforced by ``AgentRuntime`` with ``AgentSpec.journal_mode == "v31"``):

* a step is processed BEFORE the data tools of the same turn: the checks it plans are recorded before any tool of
  that turn runs, so the evidence those tools return is "after the plan" (post-mortem H1);
* a check resolved as ``done`` must cite evidence obtained after it was planned AND relevant to it: at least one
  cited fresh record must measure one of the check's declared ``targets`` (signal families) - and, when the check
  names a ``service``, a series of that service (or an un-scoped series);
* a new hypothesis needs a statement; a hypothesis id is stable for the whole run (repairs included).
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import Field, model_validator

from .common import Strict
from .investigation import CHECK_ID, HYP_ID, CheckKind, CheckResolution, HypothesisStatus

FAMILY = r"^[a-z_]{2,24}$"


class HypothesisUpdate(Strict):
    id: str = Field(pattern=HYP_ID)
    statement: str | None = Field(default=None, min_length=5, max_length=240, description="Required when new.")
    status: HypothesisStatus
    evidence_ids: list[str] = Field(default_factory=list, max_length=8, description="Evidence to add to it.")


class PlannedCheckV31(Strict):
    id: str = Field(pattern=CHECK_ID)
    hypothesis_ids: list[str] = Field(min_length=1, max_length=4)
    kind: CheckKind
    goal: str = Field(min_length=5, max_length=160)
    targets: list[str] = Field(min_length=1, max_length=4, description=(
        "Signal families the check will observe (list_metrics families, e.g. db_pool, cpu, http_client)."))
    service: str | None = Field(default=None, max_length=40, description="Component the check is about, if one.")
    priority: int = Field(default=2, ge=1, le=3, description="1 = run first.")

    @model_validator(mode="after")
    def _targets(self) -> PlannedCheckV31:
        bad = [t for t in self.targets if not re.match(FAMILY, t)]
        if bad:
            raise ValueError(f"targets must be signal family names: {bad}")
        return self


class InvestigationStepV31(Strict):
    """Only what changed since the last step."""

    hypotheses: list[HypothesisUpdate] = Field(default_factory=list, max_length=6)
    planned_checks: list[PlannedCheckV31] = Field(default_factory=list, max_length=4)
    resolved_checks: list[CheckResolution] = Field(default_factory=list, max_length=6)
    contradictions: list[str] = Field(default_factory=list, max_length=3)
    decision: Literal["continue", "conclude"]
    note: str = Field(min_length=3, max_length=200, description="Next action and why, in one line.")

    @model_validator(mode="after")
    def _ids(self) -> InvestigationStepV31:
        for kind, ids in (("hypothesis", [h.id for h in self.hypotheses]),
                          ("planned check", [c.id for c in self.planned_checks]),
                          ("resolved check", [c.id for c in self.resolved_checks])):
            if len(ids) != len(set(ids)):
                raise ValueError(f"duplicate {kind} ids")
        if any(len(t) > 160 for t in self.contradictions):
            raise ValueError("contradictions items are at most 160 characters")
        return self


JOURNAL_TOOL_DESCRIPTION_V31 = (
    "Record what CHANGED in your investigation (new/updated hypotheses, checks you commit to with the signal "
    "families they will observe, checks resolved with the evidence that resolved them or why impossible). Call it "
    "in the SAME turn as the data tools that run the planned checks - never alone. The current state is shown to "
    "you in the STATE block. Committed checks must be done or not_possible before submit_findings.")
