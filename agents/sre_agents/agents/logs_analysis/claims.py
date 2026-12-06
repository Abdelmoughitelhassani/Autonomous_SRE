"""Logs Analysis output -> shared ``SignalClaim``s (deterministic, no LLM, no I/O).

One claim per finding (a CHANGE) and one per persistent issue (present in BOTH windows).  Everything numeric
comes from the ledger, never from the model:

* ``evidence_ids``: the item's ``evidence_ids`` plus its observations' ids that resolve to a Loki record of the
  ledger (an item with none produces a ``DroppedClaim``);
* ``measures``: for each observation, the ledger row it designates (``validation._row``: its labels, or the
  record's totals when it gives none) with that row's counts - a row the ledger does not hold gives no measure;
* ``direction``: re-computed from those rows' counts by the system's contrast rule (``stats.contrast``:
  NEW/UP -> increase, GONE/DOWN -> decrease, none -> flat), never from the model's ``anomaly_type``; ``None``
  when the rows disagree or there is no row (e.g. a persistent issue that only selects system candidates);
* ``signal``: a fixed mapping of the finding's ``anomaly_type`` (``None`` for the types that name no signal:
  ``event_disappeared``, ``behaviour_change``; and for persistent issues, which have no type);
* ``agent_confidence``: the item's own ``confidence``;
* ``validation_status`` / ``issue_codes``: the validator issues whose ``ref`` is the item (``f1``,
  ``f1:lg-...``).
"""

from __future__ import annotations

from ...contracts.claims import ClaimMeasure, ClaimOrigin, ClaimSet, DroppedClaim, SignalClaim, make_claim_id, \
    origin_status
from ...contracts.evidence import LogEvidence
from ...contracts.findings import Direction, SignalKind
from ...contracts.logs_findings import LogFinding, LogObservation, LogsAnalysisOutput, PersistentIssue
from ...contracts.report import ValidationVerdict
from ...tools.ledger import EvidenceLedger
from ...tools.loki.stats import contrast
from .agent import AGENT_NAME
from .validation import _row

LOG_SIGNAL: dict[str, SignalKind | None] = {
    "new_error": "errors", "error_increase": "errors", "error_decrease": "errors",
    "event_disappeared": None, "restart": "runtime", "latency": "latency", "dependency_failure": "dependency",
    "database": "database", "lock_wait": "database", "resource_saturation": "saturation",
    "behaviour_change": None,
}
CONTRAST_DIRECTION: dict[str, Direction] = {"NEW": "increase", "UP": "increase", "GONE": "decrease",
                                           "DOWN": "decrease", "none": "flat"}
UNIT = "lines"
MAX_MEASURES = 10
MAX_LABELS = 16


def _row_counts(o: LogObservation, ev: LogEvidence) -> tuple[dict[str, str], int, int | None] | None:
    """(labels, incident, baseline) of the ledger row the observation designates, or None."""
    if ev.status != "ok":
        return None
    if not o.labels:
        return {}, ev.entries, ev.baseline_entries
    row, _ = _row(ev, o.labels)
    if row is None:
        return None
    return dict(row.labels), row.incident_count, row.baseline_count


def _measures(observations: list[LogObservation], ledger: EvidenceLedger) -> list[tuple[ClaimMeasure, str | None]]:
    """(measure, contrast class or None without a baseline) per observation that designates a ledger row."""
    out, seen = [], set()
    for o in observations:
        ev = ledger.get(o.evidence_id, source="loki")
        got = _row_counts(o, ev) if isinstance(ev, LogEvidence) else None
        if got is None:
            continue
        labels, inc, base = got
        key = (o.evidence_id, tuple(sorted(labels.items())))
        if key in seen:
            continue
        seen.add(key)
        cls = contrast(inc, base)[0] if base is not None else None
        out.append((ClaimMeasure(evidence_id=o.evidence_id, labels=dict(sorted(labels.items())[:MAX_LABELS]),
                                 incident_value=float(inc), baseline_value=None if base is None else float(base),
                                 unit=UNIT), cls))
    return out[:MAX_MEASURES]


def _direction(classes: list[str | None]) -> Direction | None:
    dirs = {CONTRAST_DIRECTION[c] for c in classes if c is not None}
    return dirs.pop() if len(dirs) == 1 and None not in classes else None


def _item_claim(item: LogFinding | PersistentIssue, kind: str, ledger: EvidenceLedger,
                verdict: ValidationVerdict | None, agent: str, attempt: int | None
                ) -> SignalClaim | DroppedClaim:
    origin = ClaimOrigin(kind=kind, id=item.id)  # type: ignore[arg-type]
    cited = list(dict.fromkeys([*item.evidence_ids, *(o.evidence_id for o in item.observations)]))
    records = [ev for e in cited if isinstance(ev := ledger.get(e, source="loki"), LogEvidence)]
    if not records:
        return DroppedClaim(origin=origin, reason="no_resolvable_evidence", cited=cited)
    measured = [m for m in _measures(item.observations, ledger) if m[0].evidence_id in {r.evidence_id for r in records}]
    status, codes = origin_status(verdict.issues if verdict else None, item.id)
    first = records[0]
    finding = isinstance(item, LogFinding)
    return SignalClaim(
        claim_id=make_claim_id(agent, attempt, origin, first.window), source_agent=agent, origin=origin,
        component=item.service, signal=LOG_SIGNAL[item.anomaly_type] if finding else None,
        anomaly_type=item.anomaly_type if finding else None, direction=_direction([c for _, c in measured]),
        period=first.window, baseline_period=first.baseline_window, measures=[m for m, _ in measured],
        evidence_ids=[r.evidence_id for r in records], agent_confidence=item.confidence,
        validation_status=status, issue_codes=codes)


def claims_from_logs(output: LogsAnalysisOutput | None, ledger: EvidenceLedger, verdict: ValidationVerdict | None,
                     *, agent: str = AGENT_NAME, attempt: int | None = None) -> ClaimSet | None:
    """The claims of a Logs output (``None`` when the agent produced none).  Pure: reads the ledger only."""
    if output is None:
        return None
    claims, dropped = [], []
    items = [(f, "finding") for f in output.findings] + [(p, "persistent_issue") for p in output.persistent_issues]
    for item, kind in items:
        c = _item_claim(item, kind, ledger, verdict, agent, attempt)
        (dropped if isinstance(c, DroppedClaim) else claims).append(c)
    return ClaimSet(source_agent=agent, attempt=attempt, report_verdict=verdict.verdict if verdict else None,
                    claims=claims, dropped=dropped)
