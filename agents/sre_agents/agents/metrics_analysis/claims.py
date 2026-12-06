"""Metrics Analysis output -> shared ``SignalClaim``s (deterministic, no LLM, no I/O).

One claim per observation.  Everything numeric comes from the ledger, never from the model:

* ``evidence_ids``: the cited ids that resolve to a Prometheus record of the ledger (the others are left out; an
  observation with none produces a ``DroppedClaim``);
* ``measures``: the series the observation is about, as the validator selects them (``quoted_series``: the
  series its figures quote; without figures, the series of its declared service; none when it declares neither,
  since nothing says which series it means).  Their values are the ledger statistics that the observation's
  figures matched (else the series means);
* ``component``: the service of those series when the data pins exactly one, else the declared service;
* ``signal`` / ``direction``: the observation's, from the contract's closed vocabulary (the direction is checked
  by the validator: ``validation_status`` says whether it passed);
* ``validation_status`` / ``issue_codes``: the validator issues that reference the observation.

Hypotheses are causal claims, not signal claims: they stay in the agent output (RCA is a later phase).
"""

from __future__ import annotations

from typing import get_args

from ...contracts.claims import ClaimMeasure, ClaimOrigin, ClaimSet, DroppedClaim, SignalClaim, make_claim_id, \
    origin_status
from ...contracts.evidence import Evidence, SeriesSummary
from ...contracts.findings import MetricsAnalysisOutput, Observation
from ...contracts.report import ValidationVerdict
from ...tools.ledger import EvidenceLedger
from ...topology import ComponentName
from ...workflow.validation import _close, quoted_series, series_scope
from .agent import AGENT_NAME

COMPONENTS = frozenset(get_args(ComponentName))
MAX_MEASURES = 10
MAX_LABELS = 16


def _pick(model_value: float | None, stats: tuple[float | None, ...]) -> float | None:
    """The ledger statistic the model's figure matched (validator tolerance), else the first one (the mean)."""
    if model_value is not None:
        for v in stats:
            if _close(model_value, v):
                return v
    return stats[0]


def _measure(o: Observation, ev: Evidence, s: SeriesSummary) -> ClaimMeasure:
    labels = dict(sorted(s.labels.items())[:MAX_LABELS])
    return ClaimMeasure(
        evidence_id=ev.evidence_id, labels=labels, unit=(ev.unit or None) and ev.unit[:20],
        incident_value=_pick(o.incident_value, (s.incident_mean, s.incident_min, s.incident_max, s.incident_last)),
        baseline_value=_pick(o.baseline_value, (s.baseline_mean, s.baseline_max)))


def _observation_claim(o: Observation, records: list[Evidence], verdict: ValidationVerdict | None, agent: str,
                       attempt: int | None) -> SignalClaim:
    usable = [ev for ev in records if ev.status == "ok"]
    has_values = o.incident_value is not None or o.baseline_value is not None
    pairs = quoted_series(o, usable) if (has_values or o.service is not None) else []
    pairs = pairs[:MAX_MEASURES]
    scopes = {series_scope(ev, s) for ev, s in pairs} - {None}
    component = next(iter(scopes)) if len(scopes) == 1 and next(iter(scopes)) in COMPONENTS else o.service
    status, codes = origin_status(verdict.issues if verdict else None, o.id)
    origin = ClaimOrigin(kind="observation", id=o.id)
    first = records[0]
    return SignalClaim(
        claim_id=make_claim_id(agent, attempt, origin, first.window), source_agent=agent, origin=origin,
        component=component, signal=o.signal, direction=o.direction, period=first.window,
        baseline_period=first.baseline_window, measures=[_measure(o, ev, s) for ev, s in pairs],
        evidence_ids=[ev.evidence_id for ev in records], agent_confidence=None,
        validation_status=status, issue_codes=codes)


def claims_from_metrics(findings: MetricsAnalysisOutput | None, ledger: EvidenceLedger,
                        verdict: ValidationVerdict | None, *, agent: str = AGENT_NAME,
                        attempt: int | None = None) -> ClaimSet | None:
    """The claims of a Metrics output (``None`` when the agent produced none).  Pure: reads the ledger only."""
    if findings is None:
        return None
    claims, dropped = [], []
    for o in findings.observations:
        records = [ev for e in dict.fromkeys(o.evidence_ids) if (ev := ledger.get(e, source="prometheus")) is not None]
        if not records:
            dropped.append(DroppedClaim(origin=ClaimOrigin(kind="observation", id=o.id),
                                        reason="no_resolvable_evidence", cited=list(o.evidence_ids)))
            continue
        claims.append(_observation_claim(o, records, verdict, agent, attempt))
    return ClaimSet(source_agent=agent, attempt=attempt, report_verdict=verdict.verdict if verdict else None,
                    claims=claims, dropped=dropped)
