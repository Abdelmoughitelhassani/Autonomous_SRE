"""Evidence: every query an agent ran, exactly as executed, with what came back.

One evidence record per query execution.  The LLM only ever sees a compact view of these records and must
cite ``evidence_id``s; the report validators check every cited value against them.  The (filtered) raw
response is stored next to the report and fingerprinted with ``raw_sha256``.

Several observability sources share one contract (``EvidenceBase``) and one ledger per investigation:

* ``PrometheusEvidence`` (``source="prometheus"``, ids ``ev-…``) - the only producer in this increment;
* ``LogEvidence`` (``source="loki"``, ids ``lg-…``) - produced by the Loki tools (``tools/loki``);
* ``TraceEvidence`` (``source="tempo"``, ids ``tr-…``) - contract only: no client or tool produces it yet, its
  shape will be confirmed when the Tempo tools are built.

``AnyEvidence`` is the discriminated union used wherever evidence of any source is stored.  A record without
``source`` is a Prometheus record (every report written before this field existed).  ``Evidence`` remains the
name of ``PrometheusEvidence`` so the Metrics agent, its validators and the recorded reports are unchanged.

Evidence ids are deterministic: ``<prefix>-sha256(query_id|query|window.start|window.end)[:10]``.  For
Prometheus the key and the prefix are exactly those of the previous increment, so the ids do not change.

``provenance`` (optional) lists which agent attempt(s) obtained a record.  It is filled by the ledger
(``tools/ledger.py``) when the report is assembled, never by a model, is not part of the id, and is left out of
the serialised form when empty: records written before it existed load and serialise unchanged.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Annotated, Any, ClassVar, Literal

from pydantic import Discriminator, Field, Tag, model_serializer, model_validator

from .common import Strict, TimeWindow

EvidenceStatus = Literal["ok", "empty", "error", "denied"]
EvidenceSource = Literal["prometheus", "loki", "tempo"]

EVIDENCE_ID_PREFIX: dict[str, str] = {"prometheus": "ev", "loki": "lg", "tempo": "tr"}
EVIDENCE_ID_RE = re.compile(r"^(ev|lg|tr)-[0-9a-f]{10}$")


def make_evidence_id(source: EvidenceSource, query_id: str, query: str, window: TimeWindow) -> str:
    """Stable id of one query execution: same source, query and window -> same id."""
    key = f"{query_id}|{query}|{window.start.isoformat()}|{window.end.isoformat()}"
    return f"{EVIDENCE_ID_PREFIX[source]}-" + hashlib.sha256(key.encode()).hexdigest()[:10]


AGENT_NAME_PATTERN = r"^[a-z0-9_]+$"        # = AgentSpec.name


class EvidenceProvenance(Strict):
    """One agent attempt that obtained (queried, or was served from the ledger) an evidence record."""

    agent: str = Field(pattern=AGENT_NAME_PATTERN)
    attempt: int = Field(ge=1)


class EvidenceBase(Strict):
    """What every evidence record carries, whatever its source (provenance + outcome)."""

    source_name: ClassVar[str]

    evidence_id: str
    tool: str
    query_id: str
    description: str
    window: TimeWindow
    executed_at: datetime
    status: EvidenceStatus
    error: str | None = None
    truncated: bool = False
    raw_sha256: str | None = None
    duration_ms: int = 0
    provenance: list[EvidenceProvenance] = Field(
        default_factory=list, description="Agent attempts that obtained this record (harness-filled, optional).")

    @model_serializer(mode="wrap")
    def _omit_empty_provenance(self, handler: Any) -> dict[str, Any]:
        data = handler(self)
        if not data.get("provenance"):
            data.pop("provenance", None)
        return data

    @model_validator(mode="after")
    def _id_matches_source(self) -> EvidenceBase:
        prefix = EVIDENCE_ID_PREFIX[self.source_name]
        if not re.fullmatch(rf"{prefix}-[0-9a-f]{{10}}", self.evidence_id):
            raise ValueError(f"{self.source_name} evidence ids look like '{prefix}-' + 10 hex digits, "
                             f"got {self.evidence_id!r}")
        return self


# --- Prometheus ---------------------------------------------------------------------------------------------
class SeriesSummary(Strict):
    labels: dict[str, str]
    points: int
    incident_mean: float | None
    incident_min: float | None
    incident_max: float | None
    incident_last: float | None
    baseline_mean: float | None = None
    baseline_max: float | None = None
    change_ratio: float | None = Field(
        default=None, description="(incident_mean - baseline_mean) / |baseline_mean|; None without a baseline.")


class PrometheusEvidence(EvidenceBase):
    source_name: ClassVar[str] = "prometheus"

    source: Literal["prometheus"] = "prometheus"
    unit: str
    promql: str
    baseline_window: TimeWindow | None
    step_s: int
    series: list[SeriesSummary] = Field(default_factory=list)
    filtered_series: int = Field(default=0, description="Series removed by the denylist filter.")


Evidence = PrometheusEvidence   # the Metrics agent's evidence type, under its historical name


# --- Loki -------------------------------------------------------------------------------------------------
class LogCount(Strict):
    """Number of log lines of one signature (e.g. service + event + level + qualifiers), incident vs baseline."""

    labels: dict[str, str]
    incident_count: int = Field(ge=0)
    baseline_count: int | None = Field(default=None, ge=0)
    stats: dict[str, float] = Field(default_factory=dict,
                                    description="Numeric summaries of the incident lines, e.g. duration_ms_max.")


class LogBucket(Strict):
    """Lines of one signature in one time bucket."""

    start: datetime
    segment: Literal["baseline", "incident"]
    count: int = Field(ge=0)


class LogSample(Strict):
    """One log line as an agent may see it: structured fields only, after the guard's redaction."""

    timestamp: datetime
    labels: dict[str, str]
    fields: dict[str, str] = Field(default_factory=dict)


class LogEvidence(EvidenceBase):
    source_name: ClassVar[str] = "loki"

    source: Literal["loki"]
    logql: str
    baseline_window: TimeWindow | None = None
    entries: int = Field(default=0, ge=0, description="Lines matched in the investigation window.")
    baseline_entries: int | None = Field(default=None, ge=0)
    counts: list[LogCount] = Field(default_factory=list)
    timeline: list[LogBucket] = Field(default_factory=list, max_length=400)
    samples: list[LogSample] = Field(default_factory=list, max_length=50)
    filtered_entries: int = Field(default=0, ge=0, description="Lines removed by the denylist filter.")


# --- Tempo ----------------------------------------------------------------------------------------------------
# Produced by the Tempo tools (``tools/tempo``, Phase 1 Traces agent).  The shape announced before the tools existed
# is kept (``traceql``, ``trace_ids``, ``groups``, ``filtered_spans``); the fields added with the tools are optional
# and left out of the serialised form when empty, so a record written with the former shape loads and serialises
# unchanged.
class SpanGroup(Strict):
    """Spans sharing the same labels (e.g. service + span name + status): counts and duration statistics.

    ``*_p50_ms`` / ``*_p95_ms`` come from Tempo's duration histogram, whose buckets are powers of two: they are the
    UPPER BOUND of the bucket holding the quantile (resolution x2).  ``*_avg_ms`` (sum / count) and ``*_max_ms`` are
    exact.  ``baseline_*`` describe the reference period of the same record (None when it has none)."""

    labels: dict[str, str]
    spans: int = Field(ge=0)
    error_spans: int = Field(default=0, ge=0)
    duration_p50_ms: float | None = None
    duration_p95_ms: float | None = None
    duration_max_ms: float | None = None
    baseline_spans: int | None = Field(default=None, ge=0)
    duration_avg_ms: float | None = None
    baseline_error_spans: int | None = Field(default=None, ge=0)
    baseline_duration_avg_ms: float | None = None
    baseline_duration_p50_ms: float | None = None
    baseline_duration_p95_ms: float | None = None
    baseline_duration_max_ms: float | None = None

    @model_serializer(mode="wrap")
    def _omit_unset(self, handler: Any) -> dict[str, Any]:
        data = handler(self)
        for k in ("duration_avg_ms", "baseline_error_spans", "baseline_duration_avg_ms", "baseline_duration_p50_ms",
                  "baseline_duration_p95_ms", "baseline_duration_max_ms"):
            if data.get(k) is None:
                data.pop(k, None)
        return data


class TraceSpanView(Strict):
    """One span of a fetched trace, as an agent may see it (guarded projection; timings in ms from the trace
    start).  ``self_ms``: the span's duration not covered by its visible children (computed by the system)."""

    span_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    parent_span_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")
    depth: int = Field(ge=0)
    service: str
    name: str
    kind: str
    status: str
    start_offset_ms: float = Field(ge=0)
    duration_ms: float = Field(ge=0)
    self_ms: float = Field(ge=0)
    attributes: dict[str, str] = Field(default_factory=dict)
    events: list[dict[str, str]] = Field(default_factory=list, max_length=5)
    status_message: str | None = None


class DependencyEdge(Strict):
    """Calls from one component to another, seen in sampled traces (client span -> its callee), focus vs
    reference period.  ``callee`` is an application service, or a backing / external component named by the span
    (``postgres``, ``redis``, ``payment-provider``...), or ``unknown``."""

    caller: str
    callee: str
    calls: int = Field(ge=0)
    error_calls: int = Field(ge=0)
    duration_avg_ms: float | None = None
    duration_max_ms: float | None = None
    baseline_calls: int | None = Field(default=None, ge=0)
    baseline_error_calls: int | None = Field(default=None, ge=0)
    baseline_duration_avg_ms: float | None = None
    baseline_duration_max_ms: float | None = None


class TraceEvidence(EvidenceBase):
    source_name: ClassVar[str] = "tempo"

    source: Literal["tempo"]
    traceql: str
    baseline_window: TimeWindow | None = None
    trace_ids: list[Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]] = Field(default_factory=list, max_length=100)
    groups: list[SpanGroup] = Field(default_factory=list)
    filtered_spans: int = Field(default=0, ge=0, description="Spans removed by the denylist filter.")
    spans: list[TraceSpanView] = Field(default_factory=list, max_length=400,
                                       description="get_trace: the guarded span tree of one trace.")
    edges: list[DependencyEdge] = Field(default_factory=list, max_length=100,
                                        description="trace_dependencies: caller -> callee edges.")
    sampled_traces: int | None = Field(default=None, ge=0, description="Traces read to build this record.")
    baseline_sampled_traces: int | None = Field(default=None, ge=0)

    @model_serializer(mode="wrap")
    def _omit_empty(self, handler: Any) -> dict[str, Any]:
        data = handler(self)
        for k in ("provenance", "spans", "edges"):
            if not data.get(k):
                data.pop(k, None)
        for k in ("sampled_traces", "baseline_sampled_traces"):
            if data.get(k) is None:
                data.pop(k, None)
        return data


# --- any source ---------------------------------------------------------------------------------------------
def _source_of(value: Any) -> str | None:
    if isinstance(value, dict):
        return value.get("source", "prometheus")     # records written before ``source`` existed are Prometheus
    return getattr(value, "source", None)


AnyEvidence = Annotated[
    Annotated[PrometheusEvidence, Tag("prometheus")]
    | Annotated[LogEvidence, Tag("loki")]
    | Annotated[TraceEvidence, Tag("tempo")],
    Discriminator(_source_of),
]
