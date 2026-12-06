"""Deterministic validation of a Traces Analysis output against the evidence ledger (no model involved).

Errors (the output is rejected, the runner asks for one corrected attempt):

* ``unknown_evidence``      - a cited id is not a Tempo record obtained in this investigation;
* ``error_evidence``        - a finding rests on a failed query;
* ``row_not_found``         - an observation designates a row (labels / edge / span) the record does not hold;
* ``value_mismatch``        - a copied number differs from the record (relative 1 % / absolute 0.01 tolerance);
* ``change_mismatch``       - the contrast class given is not the one the system computes for the row;
* ``unsupported_change``    - no observation of a finding shows a change of its type (thresholds below);
* ``invented_trace_id``     - an example trace id appears in no record obtained in this investigation;
* ``persistent_not_both``   - a persistent issue without numbers in both periods;
* ``no_anomaly_without_overview`` - ``no_anomaly`` without a successful statistics overview of every service;
* ``period_outside_window`` - a finding's period outside baseline + incident.

Warnings: ``service_mismatch`` (the cited rows are of other components), ``failed_query_not_reported`` (a failed
query missing from limitations.failed_queries), ``single_trace_only`` (a finding supported only by individual
traces, which show what happened in one request, not a change).

The thresholds bound what may be CALLED a change; they never select what to look at.
"""

from __future__ import annotations

from typing import Any

from ...contracts.common import TimeWindow
from ...contracts.evidence import TraceEvidence
from ...contracts.report import ValidationIssue, ValidationVerdict
from ...contracts.traces_findings import TraceObservation, TracesAnalysisOutput
from ...tools.ledger import EvidenceLedger
from ...tools.loki.stats import contrast
from ...topology import APP_SERVICES

LATENCY_RATIO = 1.5            # avg / p95 / max at least x1.5 the reference value
ERROR_RATE_DELTA = 0.02        # failed share of calls up by at least 2 points (dependency edges, samples)
REL_TOL, ABS_TOL = 0.01, 0.011

STATS_KEYS = {"spans": "spans", "error_spans": "error_spans", "avg_ms": "duration_avg_ms",
              "max_ms": "duration_max_ms", "p50_le_ms": "duration_p50_ms", "p95_le_ms": "duration_p95_ms",
              "ref_spans": "baseline_spans", "ref_error_spans": "baseline_error_spans",
              "ref_avg_ms": "baseline_duration_avg_ms", "ref_max_ms": "baseline_duration_max_ms",
              "ref_p95_le_ms": "baseline_duration_p95_ms"}
EDGE_KEYS = {k: k for k in ("calls", "error_calls", "duration_avg_ms", "duration_max_ms", "baseline_calls",
                            "baseline_error_calls", "baseline_duration_avg_ms", "baseline_duration_max_ms")}
SPAN_KEYS = {"duration_ms": "duration_ms", "self_ms": "self_ms"}


def _close(a: float, b: float | None) -> bool:
    return b is not None and (abs(a - b) <= ABS_TOL or abs(a - b) <= REL_TOL * max(abs(a), abs(b)))


def _row(ev: TraceEvidence, o: TraceObservation) -> tuple[Any, dict[str, str]] | None:
    """(the designated row, how its names map to the record's fields)."""
    if o.labels is not None:
        for g in ev.groups:
            if g.labels == o.labels:
                return g, STATS_KEYS
        return None
    if o.edge is not None:
        for e in ev.edges:
            if e.caller == o.edge["caller"] and e.callee == o.edge["callee"]:
                return e, EDGE_KEYS
        return None
    for s in ev.spans:
        if s.span_id == o.span_id:
            return s, SPAN_KEYS
    return None


def _ratio_up(cur: float | None, ref: float | None) -> bool:
    return cur is not None and ref is not None and ref > 0 and cur >= LATENCY_RATIO * ref


def _share(err: int | None, n: int | None) -> float | None:
    return None if not n or err is None else err / n


def shows_change(kind: str, row: Any) -> bool:
    """Whether a row of a record shows a change of ``kind`` (recomputed from the record's own numbers)."""
    if hasattr(row, "calls"):                                   # a dependency edge (sampled traces)
        if row.baseline_calls is None:
            return False
        fs, rs = _share(row.error_calls, row.calls), _share(row.baseline_error_calls, row.baseline_calls)
        err_up = fs is not None and fs > 0 and (rs is None or fs - rs >= ERROR_RATE_DELTA)
        lat_up = (_ratio_up(row.duration_avg_ms, row.baseline_duration_avg_ms)
                  or _ratio_up(row.duration_max_ms, row.baseline_duration_max_ms))
        appeared = (row.calls > 0) != (row.baseline_calls > 0)
        return {"error_increase": err_up, "dependency_failure": err_up, "latency_increase": lat_up,
                "dependency_latency": lat_up, "traffic_change": appeared, "structure_change": appeared,
                "behaviour_change": err_up or lat_up or appeared}.get(kind, False)
    if hasattr(row, "spans") and hasattr(row, "baseline_spans"):  # a statistics row
        if row.baseline_spans is None:
            return False
        err_cls = contrast(row.error_spans, row.baseline_error_spans or 0)[0]
        n_cls = contrast(row.spans, row.baseline_spans)[0]
        err_up = err_cls in ("NEW", "UP")
        lat_up = (_ratio_up(row.duration_avg_ms, row.baseline_duration_avg_ms)
                  or _ratio_up(row.duration_p95_ms, row.baseline_duration_p95_ms)
                  or _ratio_up(row.duration_max_ms, row.baseline_duration_max_ms))
        moved = n_cls != "none"
        return {"error_increase": err_up, "dependency_failure": err_up, "latency_increase": lat_up,
                "dependency_latency": lat_up, "traffic_change": moved, "structure_change": n_cls in ("NEW", "GONE"),
                "behaviour_change": err_up or lat_up or moved or err_cls != "none"}.get(kind, False)
    return False                                                # a span of one trace: no reference


def _covers_all_services(ledger: EvidenceLedger, produced: list[str]) -> bool:
    seen: set[str] = set()
    for i in produced:
        ev = ledger.get(i, source="tempo")
        if not isinstance(ev, TraceEvidence) or ev.query_id != "traces.stats" or ev.status == "error":
            continue
        if 'resource.service.name = "' not in ev.traceql:
            return True                                         # an all-services overview succeeded
        for s in APP_SERVICES:
            if f'resource.service.name = "{s}"' in ev.traceql:
                seen.add(s)
    return seen >= set(APP_SERVICES)


def validate_traces_findings(output: TracesAnalysisOutput, ledger: EvidenceLedger, produced: list[str], *,
                             window: TimeWindow | None = None) -> ValidationVerdict:
    issues: list[ValidationIssue] = []
    produced_set = set(produced)

    def add(sev: str, code: str, msg: str, ref: str | None = None) -> None:
        issues.append(ValidationIssue(severity=sev, code=code, message=msg[:500], ref=ref))  # type: ignore[arg-type]

    def record(eid: str, ref: str) -> TraceEvidence | None:
        ev = ledger.get(eid, source="tempo")
        if eid not in produced_set or not isinstance(ev, TraceEvidence):
            add("error", "unknown_evidence", f"{eid} is not a Tempo record obtained in this investigation: cite only "
                                             f"ids returned by your tool calls", ref)
            return None
        return ev

    def check_obs(o: TraceObservation, ref: str) -> Any:
        ev = record(o.evidence_id, ref)
        if ev is None:
            return None
        if ev.status == "error":
            add("error", "error_evidence", f"{o.evidence_id} is a FAILED query: it supports nothing (report it in "
                                           f"limitations.failed_queries)", ref)
            return None
        found = _row(ev, o)
        if found is None:
            what = o.labels or o.edge or o.span_id
            add("error", "row_not_found", f"{o.evidence_id} holds no row {what}: copy the labels / edge / span_id "
                                          f"exactly as the tool showed them", ref)
            return None
        row, names = found
        for k, v in o.values.items():
            field = names.get(k)
            if field is None:
                add("error", "value_mismatch", f"{k} is not a value of this kind of row in {o.evidence_id}", ref)
                continue
            actual = getattr(row, field)
            if not _close(v, actual):
                add("error", "value_mismatch", f"{o.evidence_id} {k}: you wrote {v}, the record holds {actual}", ref)
        if o.change is not None and hasattr(row, "baseline_spans"):
            if row.baseline_spans is None:
                add("error", "change_mismatch", f"{o.evidence_id} has no reference period: no change class", ref)
            else:
                allowed = {contrast(row.spans, row.baseline_spans)[0],
                           contrast(row.error_spans, row.baseline_error_spans or 0)[0]}
                if o.change not in allowed:
                    add("error", "change_mismatch", f"{o.evidence_id}: change {o.change} but the system computes "
                                                    f"{sorted(allowed)} for this row", ref)
        return row

    all_trace_ids = {t for i in produced if isinstance(ev := ledger.get(i, source="tempo"), TraceEvidence)
                     for t in ev.trace_ids}
    lo = window.baseline().start if window else None
    hi = window.end if window else None
    for f in output.findings:
        rows = [(o, check_obs(o, f.id)) for o in f.observations]
        for eid in f.evidence_ids:
            record(eid, f.id)
        supported = [r for _, r in rows if r is not None and shows_change(f.anomaly_type, r)]
        if not supported and all(r is not None for _, r in rows):
            only_spans = all(o.span_id is not None for o in f.observations)
            add("error", "unsupported_change",
                f"{f.id} ({f.anomaly_type}): no observation shows a change of this type between the focus and the "
                f"reference period" + (" - individual trace spans have no reference: cite trace_stats rows or "
                                       "trace_dependencies edges" if only_spans else ""), f.id)
        if supported and all(o.span_id is not None for o in f.observations):
            add("warning", "single_trace_only", f"{f.id} rests on individual traces only", f.id)
        names = {f.service, *([f.dependency] if f.dependency else [])}
        cited = set()
        for o, r in rows:
            if o.labels and "service" in o.labels:
                cited.add(o.labels["service"])
            elif o.edge:
                cited |= {o.edge["caller"], o.edge["callee"]}
            elif r is not None and hasattr(r, "service"):
                cited.add(r.service)
        if cited and not (cited & names):
            add("warning", "service_mismatch", f"{f.id} is about {sorted(names)} but cites rows of {sorted(cited)}",
                f.id)
        for t in f.example_trace_ids:
            if t not in all_trace_ids:
                add("error", "invented_trace_id", f"{f.id}: trace {t} appears in no tool result of this "
                                                  f"investigation", f.id)
        if window is not None and f.period is not None and (f.period.start < lo or f.period.end > hi):
            add("error", "period_outside_window", f"{f.id}: period outside the baseline + incident periods", f.id)
    for p in output.persistent_issues:
        for o in p.observations:
            row = check_obs(o, p.id)
            if row is None:
                continue
            both = ((hasattr(row, "baseline_spans") and row.baseline_spans and row.spans)
                    or (hasattr(row, "baseline_calls") and row.baseline_calls and row.calls))
            if not both:
                add("error", "persistent_not_both", f"{p.id}: {o.evidence_id} does not show the problem in both "
                                                    f"periods", p.id)
        for eid in p.evidence_ids:
            record(eid, p.id)
    if output.status == "no_anomaly" and not _covers_all_services(ledger, produced):
        add("error", "no_anomaly_without_overview",
            "no_anomaly needs a successful trace_stats overview of every application service (service='all' or "
            "each service): otherwise the status is 'inconclusive' or 'insufficient_data'")
    failed = [i for i in produced if isinstance(ev := ledger.get(i, source="tempo"), TraceEvidence)
              and ev.status == "error"]
    missing = [i for i in failed if i not in output.limitations.failed_queries]
    if missing:
        add("warning", "failed_query_not_reported", f"failed queries not listed in limitations.failed_queries: "
                                                    f"{', '.join(missing[:8])}")
    if any(i.severity == "error" for i in issues):
        return ValidationVerdict(verdict="invalid", issues=issues)
    return ValidationVerdict(verdict="valid_with_warnings" if issues else "valid", issues=issues)


def prune_unsupported(output: TracesAnalysisOutput, verdict: ValidationVerdict
                      ) -> tuple[TracesAnalysisOutput, list[str]] | None:
    """Drop the findings / persistent issues whose errors are local to them (after the last attempt).  None when
    a global error remains or nothing would be removed."""
    errs = [i for i in verdict.issues if i.severity == "error"]
    if not errs or any(i.ref is None for i in errs):
        return None
    bad = {i.ref for i in errs}
    findings = [f for f in output.findings if f.id not in bad]
    persistent = [p for p in output.persistent_issues if p.id not in bad]
    if len(findings) == len(output.findings) and len(persistent) == len(output.persistent_issues):
        return None
    keep = {f.id for f in findings} | {p.id for p in persistent}
    concl = output.conclusion.model_copy(update={
        "most_significant": [x for x in output.conclusion.most_significant if x in keep],
        "hypotheses": [h.model_copy(update={"supporting_finding_ids": [x for x in h.supporting_finding_ids
                                                                       if x in keep]})
                       for h in output.conclusion.hypotheses]})
    status = output.status if findings or output.status != "anomaly_found" else "inconclusive"
    data = output.model_dump()
    data.update(findings=[f.model_dump() for f in findings], persistent_issues=[p.model_dump() for p in persistent],
                conclusion=concl.model_dump(), status=status)
    return TracesAnalysisOutput.model_validate(data), sorted(bad)
