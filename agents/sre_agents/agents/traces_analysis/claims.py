"""Traces Analysis output -> shared ``SignalClaim``s (deterministic, no LLM, no I/O).

Same rules as the Logs adapter: one claim per finding / persistent issue; evidence ids that resolve to a Tempo
record of the ledger only (none -> ``DroppedClaim``); measures copied from the LEDGER row each observation
designates (never from the model's numbers); direction recomputed from those rows; signal a fixed mapping of the
anomaly type.  ``anomaly_type`` stays None: the shared contract reserves it for Logs types (a later contract
version may generalise it - see the Phase 1 report).

Measure of a row: statistics row -> error_spans (error types) or avg_ms (latency types) or spans (others), focus
vs reference; dependency edge -> failed share (%) or avg ms; a span of one trace -> its duration, no reference.
"""

from __future__ import annotations

from typing import Any

from ...contracts.claims import ClaimMeasure, ClaimOrigin, ClaimSet, DroppedClaim, SignalClaim, make_claim_id, \
    origin_status
from ...contracts.evidence import TraceEvidence
from ...contracts.findings import Direction, SignalKind
from ...contracts.report import ValidationVerdict
from ...contracts.traces_findings import TraceFinding, TracePersistentIssue, TracesAnalysisOutput
from ...tools.ledger import EvidenceLedger
from ...tools.loki.stats import contrast
from .validation import _row

AGENT_NAME = "traces_analysis"
TRACE_SIGNAL: dict[str, SignalKind | None] = {
    "error_increase": "errors", "latency_increase": "latency", "traffic_change": "traffic",
    "dependency_failure": "dependency", "dependency_latency": "dependency", "structure_change": None,
    "behaviour_change": None,
}
LATENCY_TYPES = {"latency_increase", "dependency_latency"}
ERROR_TYPES = {"error_increase", "dependency_failure"}
CONTRAST_DIRECTION: dict[str, Direction] = {"NEW": "increase", "UP": "increase", "GONE": "decrease",
                                           "DOWN": "decrease", "none": "flat"}


def _measure(kind: str | None, row: Any, eid: str, labels: dict[str, str]) -> tuple[ClaimMeasure, Direction | None]:
    if hasattr(row, "calls"):                                  # dependency edge
        if kind in LATENCY_TYPES:
            cur, ref, unit = row.duration_avg_ms, row.baseline_duration_avg_ms, "ms"
        else:
            cur = None if not row.calls else round(100 * row.error_calls / row.calls, 3)
            ref = None if not row.baseline_calls else round(100 * (row.baseline_error_calls or 0) / row.baseline_calls, 3)
            unit = "% failed"
        d = None if cur is None or ref is None else "increase" if cur > ref else "decrease" if cur < ref else "flat"
        return ClaimMeasure(evidence_id=eid, labels={"caller": row.caller, "callee": row.callee},
                            incident_value=cur, baseline_value=ref, unit=unit), d
    if hasattr(row, "baseline_spans"):                         # statistics row
        if kind in LATENCY_TYPES:
            cur, ref, unit = row.duration_avg_ms, row.baseline_duration_avg_ms, "ms"
            d = None if cur is None or ref is None else "increase" if cur > ref else "decrease" if cur < ref else "flat"
        elif kind in ERROR_TYPES:
            cur, ref, unit = row.error_spans, row.baseline_error_spans, "error spans"
            d = None if ref is None else CONTRAST_DIRECTION[contrast(cur, ref)[0]]
        else:
            cur, ref, unit = row.spans, row.baseline_spans, "spans"
            d = None if ref is None else CONTRAST_DIRECTION[contrast(cur, ref)[0]]
        return ClaimMeasure(evidence_id=eid, labels=dict(sorted(labels.items())[:16]),
                            incident_value=None if cur is None else float(cur),
                            baseline_value=None if ref is None else float(ref), unit=unit), d
    return ClaimMeasure(evidence_id=eid, labels={"span_id": row.span_id, "service": row.service},
                        incident_value=row.duration_ms, unit="ms"), None


def _item_claim(item: TraceFinding | TracePersistentIssue, kind: str, ledger: EvidenceLedger,
                verdict: ValidationVerdict | None, agent: str, attempt: int | None) -> SignalClaim | DroppedClaim:
    origin = ClaimOrigin(kind=kind, id=item.id)  # type: ignore[arg-type]
    cited = list(dict.fromkeys([*item.evidence_ids, *(o.evidence_id for o in item.observations)]))
    records = [ev for e in cited if isinstance(ev := ledger.get(e, source="tempo"), TraceEvidence)]
    if not records:
        return DroppedClaim(origin=origin, reason="no_resolvable_evidence", cited=cited)
    atype = item.anomaly_type if isinstance(item, TraceFinding) else None
    measures, dirs, seen = [], [], set()
    for o in item.observations:
        ev = ledger.get(o.evidence_id, source="tempo")
        if not isinstance(ev, TraceEvidence) or ev.status != "ok":
            continue
        found = _row(ev, o)
        if found is None:
            continue
        key = (o.evidence_id, str(o.labels or o.edge or o.span_id))
        if key in seen:
            continue
        seen.add(key)
        m, d = _measure(atype, found[0], o.evidence_id, o.labels or {})
        measures.append(m)
        dirs.append(d)
    direction = dirs[0] if dirs and all(d == dirs[0] for d in dirs) and dirs[0] is not None else None
    status, codes = origin_status(verdict.issues if verdict else None, item.id)
    # the claim's period: the focus period of its first record that has a reference, else of its first record
    first = next((r for r in records if r.baseline_window is not None), records[0])
    return SignalClaim(
        claim_id=make_claim_id(agent, attempt, origin, first.window), source_agent=agent, origin=origin,
        component=item.service, signal=TRACE_SIGNAL[atype] if atype else None, direction=direction,
        period=first.window, baseline_period=first.baseline_window, measures=measures[:10],
        evidence_ids=[r.evidence_id for r in records][:32], agent_confidence=item.confidence,
        validation_status=status, issue_codes=codes)


def claims_from_traces(output: TracesAnalysisOutput | None, ledger: EvidenceLedger,
                       verdict: ValidationVerdict | None, *, agent: str = AGENT_NAME,
                       attempt: int | None = None) -> ClaimSet | None:
    if output is None:
        return None
    claims, dropped = [], []
    items = [(f, "finding") for f in output.findings] + [(p, "persistent_issue") for p in output.persistent_issues]
    for item, kind in items:
        c = _item_claim(item, kind, ledger, verdict, agent, attempt)
        (dropped if isinstance(c, DroppedClaim) else claims).append(c)
    return ClaimSet(source_agent=agent, attempt=attempt, report_verdict=verdict.verdict if verdict else None,
                    claims=claims, dropped=dropped)
