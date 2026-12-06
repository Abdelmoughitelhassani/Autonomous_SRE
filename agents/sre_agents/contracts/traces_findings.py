"""Output contract of the Traces Analysis Agent.

The model fills ``TracesAnalysisOutput`` (findings, persistent issues, limitations, conclusion).  Run metadata
(tool calls, latencies, errors) is known by the harness only and is added by the runner around the validated
output.

What a finding may claim is bounded: a CHANGE seen in the traces of one component (more failing spans, slower
spans, failing or slower calls to a dependency, calls that appeared or vanished...), quantified by numbers COPIED
from ``TraceEvidence`` records of the ledger (``TraceObservation``, keys named exactly as the tools show them).
The validator re-reads every number from the cited record.  There is no root-cause field: possible explanations
are ``TraceHypothesis`` entries, explicitly hypotheses with the checks that would confirm or refute them; joining
traces with metrics and logs is the future RCA agent's job.

``status`` describes changes only: ``no_anomaly`` means the agent looked (successful overview) and found NO
supported change; problems present in both periods are ``persistent_issues``, not findings.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from ..topology import ComponentName
from .common import Strict
from .logs_findings import Period

TraceAnomalyType = Literal[
    "error_increase",        # more failing spans (or a failure absent from the reference)
    "latency_increase",      # spans (an operation, a route, a service) slower than in the reference
    "traffic_change",        # far more / fewer spans of an operation (calls appeared, vanished, dropped)
    "dependency_failure",    # calls from one component to another failing (client side)
    "dependency_latency",    # calls from one component to another slower (client side)
    "structure_change",      # a span / call / service absent or new in the trace structure
    "behaviour_change",      # any other significant change between the reference and the focus period
]
Contrast = Literal["NEW", "UP", "GONE", "DOWN", "none"]
_TR = r"^tr-[0-9a-f]{10}$"
# Numbers an observation may copy, named exactly as the tools show them (validator: ``traces_analysis.validation``).
OBSERVATION_KEYS = frozenset({
    # trace_stats rows / search groups
    "spans", "error_spans", "avg_ms", "max_ms", "p50_le_ms", "p95_le_ms",
    "ref_spans", "ref_error_spans", "ref_avg_ms", "ref_max_ms", "ref_p95_le_ms",
    # trace_dependencies edges
    "calls", "error_calls", "duration_avg_ms", "duration_max_ms", "baseline_calls", "baseline_error_calls",
    "baseline_duration_avg_ms", "baseline_duration_max_ms",
    # get_trace spans
    "duration_ms", "self_ms",
})


def _check_tr(ids: list[str]) -> None:
    bad = [e for e in ids if not re.fullmatch(_TR, e)]
    if bad:
        raise ValueError(f"not complete evidence ids: {', '.join(repr(b) for b in bad[:6])} - an id is 'tr-' + "
                         f"exactly 10 hex digits: copy each one character for character from the tool result")


class TraceObservation(Strict):
    """Numbers copied from ONE ledger record, for ONE row of it.

    The row is designated by exactly one of: ``labels`` (a trace_stats row or a search group, its labels exactly
    as shown), ``edge`` (``{"caller": ..., "callee": ...}`` of trace_dependencies), ``span_id`` (a span of
    get_trace).  ``values`` holds the copied numbers under the tool's own names (``OBSERVATION_KEYS``).
    """

    evidence_id: str = Field(description="'tr-' + exactly 10 hex digits, copied from a tool result.")
    labels: dict[str, str] | None = Field(default=None, max_length=4)
    edge: dict[str, str] | None = Field(default=None, max_length=2)
    span_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")
    values: dict[str, float] = Field(min_length=1, max_length=10)
    change: Contrast | None = Field(default=None, description="spans_change / errors_change shown by the tool.")

    @field_validator("evidence_id")
    @classmethod
    def _tr(cls, v: str) -> str:
        _check_tr([v])
        return v

    @model_validator(mode="after")
    def _one_row(self) -> TraceObservation:
        if sum(x is not None for x in (self.labels, self.edge, self.span_id)) != 1:
            raise ValueError("an observation designates exactly one row: labels, edge or span_id")
        if self.edge is not None and set(self.edge) != {"caller", "callee"}:
            raise ValueError("edge is {'caller': ..., 'callee': ...}")
        unknown = sorted(set(self.values) - OBSERVATION_KEYS)
        if unknown:
            raise ValueError(f"unknown value names {unknown}: use the names shown by the tool "
                             f"({', '.join(sorted(OBSERVATION_KEYS))})")
        return self


class TraceFinding(Strict):
    id: str = Field(pattern=r"^f[0-9]{1,2}$", description="e.g. 'f1'")
    title: str = Field(min_length=5, max_length=160)
    description: str = Field(min_length=10, max_length=1200)
    service: ComponentName = Field(description="The component whose spans show the change.")
    dependency: ComponentName | None = Field(default=None, description="The callee, for dependency_* findings.")
    period: Period | None = None
    anomaly_type: TraceAnomalyType
    observations: list[TraceObservation] = Field(min_length=1, max_length=8)
    evidence_ids: list[str] = Field(min_length=1, max_length=12)
    example_trace_ids: list[str] = Field(default_factory=list, max_length=5,
                                         description="Trace ids (32 hex) that illustrate it, from tool results.")
    confidence: float = Field(ge=0.0, le=1.0)
    justification: str = Field(min_length=10, max_length=800)

    @model_validator(mode="after")
    def _ids(self) -> TraceFinding:
        _check_tr(self.evidence_ids)
        if any(not re.fullmatch(r"[0-9a-f]{32}", t) for t in self.example_trace_ids):
            raise ValueError("example_trace_ids are 32 lowercase hex digits, copied from a tool result")
        if self.anomaly_type.startswith("dependency_") and self.dependency is None:
            raise ValueError(f"{self.anomaly_type} names the 'dependency' (the callee)")
        missing = sorted({o.evidence_id for o in self.observations} - set(self.evidence_ids))
        if missing:
            raise ValueError(f"evidence_ids must include the records the observations cite: {missing}")
        return self


class TracePersistentIssue(Strict):
    """A problem present in BOTH periods (not a change), with its numbers in both."""

    id: str = Field(pattern=r"^p[0-9]{1,2}$")
    title: str = Field(min_length=5, max_length=160)
    description: str = Field(min_length=10, max_length=800)
    service: ComponentName
    observations: list[TraceObservation] = Field(min_length=1, max_length=6)
    evidence_ids: list[str] = Field(min_length=1, max_length=8)
    confidence: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _ids(self) -> TracePersistentIssue:
        _check_tr(self.evidence_ids)
        return self


class TraceHypothesis(Strict):
    statement: str = Field(min_length=10, max_length=400, description="A possible explanation, NOT a conclusion.")
    supporting_finding_ids: list[str] = Field(default_factory=list, max_length=6)
    to_verify: list[str] = Field(default_factory=list, max_length=4,
                                 description="Checks (traces, metrics, logs) that would confirm or refute it.")


class TraceLimitations(Strict):
    unavailable_sources: list[str] = Field(default_factory=list, max_length=6)
    missing_data: list[str] = Field(default_factory=list, max_length=8,
                                    description="e.g. components without spans (postgres, redis are seen only "
                                                "through client spans), sampled-only results.")
    failed_queries: list[str] = Field(default_factory=list, max_length=20)
    time_limits: list[str] = Field(default_factory=list, max_length=4)
    unverified: list[str] = Field(default_factory=list, max_length=8)


class TraceConclusion(Strict):
    most_significant: list[str] = Field(default_factory=list, max_length=6)
    further_investigation: list[str] = Field(default_factory=list, max_length=6)
    hypotheses: list[TraceHypothesis] = Field(default_factory=list, max_length=3)
    insufficient_information: list[str] = Field(default_factory=list, max_length=6)


class TracesAnalysisOutput(Strict):
    status: Literal["anomaly_found", "no_anomaly", "inconclusive", "insufficient_data"]
    summary: str = Field(min_length=5, max_length=1200)
    findings: list[TraceFinding] = Field(default_factory=list, max_length=10, description="CHANGES only.")
    persistent_issues: list[TracePersistentIssue] = Field(default_factory=list, max_length=6)
    limitations: TraceLimitations = Field(default_factory=TraceLimitations)
    conclusion: TraceConclusion = Field(default_factory=TraceConclusion)

    @model_validator(mode="before")
    @classmethod
    def _no_top_confidence(cls, data: Any) -> Any:
        if isinstance(data, dict) and "confidence" in data:
            raise ValueError("there is no top-level 'confidence': put a 'confidence' (0-1) INSIDE every finding")
        return data

    @model_validator(mode="after")
    def _consistent(self) -> TracesAnalysisOutput:
        ids = [f.id for f in self.findings]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate finding ids")
        pids = [p.id for p in self.persistent_issues]
        if len(pids) != len(set(pids)):
            raise ValueError("duplicate persistent issue ids")
        if self.status == "anomaly_found" and not self.findings:
            raise ValueError("status 'anomaly_found' needs at least one finding (a change)")
        if self.status in ("no_anomaly", "insufficient_data") and self.findings:
            raise ValueError(f"status '{self.status}' cannot carry findings")
        known = set(ids) | set(pids)
        refs = [*self.conclusion.most_significant,
                *(r for h in self.conclusion.hypotheses for r in h.supporting_finding_ids)]
        unknown = sorted({r for r in refs if r not in known})
        if unknown:
            raise ValueError(f"the conclusion cites unknown finding / issue ids: {unknown}")
        return self
