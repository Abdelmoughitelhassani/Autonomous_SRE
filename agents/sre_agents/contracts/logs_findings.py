"""Output contract of the Logs Analysis Agent.

The LLM fills ``LogsAnalysisOutput`` (findings, persistent issues, baseline assessment, limitations,
conclusion).  Investigation metadata (tool calls,
duration, errors...) is known by the harness only and lives in ``logs_result.LogsInvestigationResult``, which the runner
builds around the validated output: the model can neither invent nor alter it.

What a finding may claim is bounded: a log-level anomaly of one component, quantified by numbers COPIED from
``LogEvidence`` of the ledger (``LogObservation``), with a confidence and a justification.  There is no root-cause
field: possible explanations are ``LogHypothesis`` entries, explicitly hypotheses; joining them with metrics or
traces is a later component's job.

Two kinds of observed problems are kept apart:

* ``findings`` are CHANGES between the baseline and the incident window (contrast NEW, UP, GONE or DOWN, as
  computed by the tools and re-computed by the validator).  Every anomaly type announces a change.
* ``persistent_issues`` are problems already present in BOTH windows (an error signature frequent before and
  during the window): they are not changes, so they are not findings, but they are reported with their own
  numbers and evidence.  ``baseline_assessment`` says whether the baseline is a healthy reference.

``status`` describes changes only.  ``no_anomaly`` means: the overview of every service succeeded and NO NEW
anomaly (no supported change) was found.  It does NOT mean the system is healthy: persistent issues, if any,
are listed alongside, and ``baseline_assessment`` is then "degraded".
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from ..topology import ComponentName
from .common import Strict

# Every type announces a CHANGE; the contrast each one needs is ``validation.CHANGE_REQUIRED``.
LogAnomalyType = Literal[
    "new_error",            # an error signature absent from the baseline
    "error_increase",       # an existing error signature much more frequent
    "error_decrease",       # an error signature much less frequent / gone
    "event_disappeared",    # a normal event (traffic, heartbeat...) gone or much rarer
    "restart",              # service start-up / shutdown events
    "latency",              # slow requests or slow statements visible in the logs
    "dependency_failure",   # failed calls to another service or to a backing store
    "database",             # PostgreSQL-side events (errors, slow statements, connection problems)
    "lock_wait",            # PostgreSQL lock waits
    "resource_saturation",  # pool / queue / capacity exhaustion visible in the logs
    "behaviour_change",     # any other significant change between baseline and incident
]
Contrast = Literal["NEW", "UP", "GONE", "DOWN", "none"]
BaselineAssessment = Literal["healthy", "degraded", "unknown"]
_LG = r"^lg-[0-9a-f]{10}$"
_PC = r"^pc-[0-9a-f]{8}$"


def _check_lg(ids: list[str]) -> None:
    """Same rule as the former ``pattern``, but the message names the wrong ids (11-25: the model truncated
    'lg-3c0366c1d9' to 'lg-3c0366c1d' and, told only 'should match pattern', repeated it - F05, full-b W02)."""
    bad = [e for e in ids if not re.fullmatch(_LG, e)]
    if bad:
        raise ValueError(f"not complete evidence ids: {', '.join(repr(b) for b in bad[:6])} - an id is 'lg-' + "
                         f"exactly 10 hex digits: copy each one character for character from the tool result")


class LogObservation(Strict):
    """Numbers copied from ONE ledger record.

    ``labels`` identifies the row: the exact labels of a signature row (``get_log_signatures``) or of a group
    row (``get_database_logs``) as shown by the tool; empty = the record's totals (``incident_lines`` /
    ``baseline_lines``).  The validator checks every number against the record.
    """

    evidence_id: str = Field(description="'lg-' + exactly 10 hex digits, copied from a tool result.")
    labels: dict[str, str] = Field(default_factory=dict, max_length=8)
    incident_count: int | None = Field(default=None, ge=0)
    baseline_count: int | None = Field(default=None, ge=0)
    change: Contrast | None = Field(default=None, description="The contrast class shown by the tool, if any.")

    @field_validator("evidence_id")
    @classmethod
    def _lg(cls, v: str) -> str:
        _check_lg([v])
        return v


class Period(Strict):
    start: datetime
    end: datetime

    @model_validator(mode="after")
    def _order(self) -> Period:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("period timestamps must be timezone-aware")
        if self.end <= self.start:
            raise ValueError("period end must be after its start")
        return self


class LogFinding(Strict):
    id: str = Field(pattern=r"^f[0-9]{1,2}$", description="e.g. 'f1'")
    title: str = Field(min_length=5, max_length=160)
    description: str = Field(min_length=10, max_length=1200)
    service: ComponentName
    period: Period | None = Field(default=None, description="When the anomaly is visible (within baseline+incident).")
    anomaly_type: LogAnomalyType
    observations: list[LogObservation] = Field(default_factory=list, max_length=10)
    evidence_ids: list[str] = Field(min_length=1, max_length=12)
    confidence: float = Field(ge=0.0, le=1.0)
    justification: str = Field(min_length=10, max_length=800)

    @model_validator(mode="after")
    def _ids(self) -> LogFinding:
        _check_lg(self.evidence_ids)
        return self


class PersistentIssue(Strict):
    """A problem present in BOTH windows (not a change).

    Preferably it SELECTS candidates computed by the system (``candidate_ids``, from the overview's
    ``persistent_candidates``: counts, rates and contrast are the system's, never copied).  ``observations`` remain
    possible for a row the model cites itself (with incident_count AND baseline_count).  At least one of the two.
    """

    id: str = Field(pattern=r"^p[0-9]{1,2}$", description="e.g. 'p1'")
    title: str = Field(min_length=5, max_length=160)
    description: str = Field(min_length=10, max_length=800)
    service: ComponentName
    candidate_ids: list[str] = Field(default_factory=list, max_length=6,
                                     description="persistent_candidates ids (pc-...) of the overview.")
    observations: list[LogObservation] = Field(default_factory=list, max_length=6,
                                               description="Rows with incident_count AND baseline_count.")
    evidence_ids: list[str] = Field(min_length=1, max_length=8,
                                    description="Must include the evidence_id of every selected candidate.")
    confidence: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _ids(self) -> PersistentIssue:
        _check_lg(self.evidence_ids)
        if any(not re.fullmatch(_PC, c) for c in self.candidate_ids):
            raise ValueError("candidate_ids must be pc-... ids of persistent_candidates")
        if not self.candidate_ids and not self.observations:
            raise ValueError("a persistent issue selects candidate_ids (or gives observations)")
        return self


class LogHypothesis(Strict):
    statement: str = Field(min_length=10, max_length=400, description="A possible explanation, NOT a conclusion.")
    supporting_finding_ids: list[str] = Field(default_factory=list, max_length=6,
                                              description="Ids of findings (f..) or persistent issues (p..).")
    to_verify: list[str] = Field(default_factory=list, max_length=4,
                                 description="Checks (logs, metrics, traces) that would confirm or refute it.")


class LogLimitations(Strict):
    unavailable_sources: list[str] = Field(default_factory=list, max_length=6)
    missing_data: list[str] = Field(default_factory=list, max_length=8)
    failed_queries: list[str] = Field(default_factory=list, max_length=20,
                                      description="Evidence ids of the queries that failed (status 'error').")
    time_limits: list[str] = Field(default_factory=list, max_length=4)
    unverified: list[str] = Field(default_factory=list, max_length=8)


class LogConclusion(Strict):
    most_significant: list[str] = Field(default_factory=list, max_length=6,
                                        description="Finding or persistent issue ids, strongest first.")
    further_investigation: list[str] = Field(default_factory=list, max_length=6)
    hypotheses: list[LogHypothesis] = Field(default_factory=list, max_length=3)
    insufficient_information: list[str] = Field(default_factory=list, max_length=6)


class LogsAnalysisOutput(Strict):
    status: Literal["anomaly_found", "no_anomaly", "inconclusive", "insufficient_data"]
    summary: str = Field(min_length=5, max_length=1200)
    findings: list[LogFinding] = Field(default_factory=list, max_length=12,
                                       description="CHANGES only (NEW/UP/GONE/DOWN).")
    persistent_issues: list[PersistentIssue] = Field(default_factory=list, max_length=6,
                                                     description="Problems present in both windows (not changes).")
    baseline_assessment: BaselineAssessment = Field(
        default="unknown", description="healthy: the baseline shows no persistent problem; degraded: it does "
                                       "(exactly when persistent_issues is not empty); unknown: not established.")
    limitations: LogLimitations = Field(default_factory=LogLimitations)
    conclusion: LogConclusion = Field(default_factory=LogConclusion)

    @model_validator(mode="before")
    @classmethod
    def _omitted_baseline(cls, data: Any) -> Any:
        """baseline_assessment OMITTED with persistent issues: the contract rule decides it ("degraded" exactly
        when persistent_issues is not empty).  An explicit contradicting value is still rejected below.
        (11-25 S08: forced final submission without the field -> rejected twice -> no output.)"""
        if isinstance(data, dict) and "confidence" in data:
            # 11-25 S08 and full-b W02 one_service: a top-level confidence, then "Extra inputs are not permitted"
            # made the model delete the per-item ones.  Rejected as before, with the place it belongs.
            raise ValueError("there is no top-level 'confidence': put a 'confidence' (0-1) INSIDE every finding and "
                             "every persistent issue, and remove the top-level one")
        if isinstance(data, dict) and "baseline_assessment" not in data and data.get("persistent_issues"):
            return {**data, "baseline_assessment": "degraded"}
        return data

    @model_validator(mode="after")
    def _consistent(self) -> LogsAnalysisOutput:
        ids = [f.id for f in self.findings]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate finding ids")
        if self.status == "anomaly_found" and not self.findings:
            raise ValueError("status 'anomaly_found' needs at least one finding (a change); problems present in "
                             "both windows alone are persistent_issues with status 'no_anomaly'")
        if self.status in ("no_anomaly", "insufficient_data") and self.findings:
            raise ValueError(f"status '{self.status}' cannot carry findings")
        pids = [p.id for p in self.persistent_issues]
        if len(pids) != len(set(pids)):
            raise ValueError("duplicate persistent issue ids")
        if self.status == "insufficient_data" and (self.persistent_issues or self.baseline_assessment != "unknown"):
            raise ValueError("status 'insufficient_data' cannot assess the baseline nor carry persistent issues")
        if self.persistent_issues and self.baseline_assessment != "degraded":
            raise ValueError("persistent_issues mean the baseline is 'degraded'")
        if self.baseline_assessment == "degraded" and not self.persistent_issues:
            raise ValueError("baseline_assessment 'degraded' needs the persistent_issues that show it")
        return self
