"""Deterministic report validator: an LLM claim counts only if the evidence backs it.

Checks (``error`` makes the report invalid, ``warning`` is reported):

* every observation cites evidence that exists in this investigation and returned data;
* ``attempt_ids`` (when the workflow gives them): every cited record was obtained by THIS attempt; a record of an
  earlier attempt is ``stale_evidence`` and supports nothing;
* ``incident_value`` / ``baseline_value`` match a statistic of a cited series (5 % tolerance);
* a "flat" observation quoting a series that doubled / halved is ``change_reported_as_flat`` (error; >= 50 %:
  warning);
* a directional observation (``increase`` / ``decrease``) agrees with the cited data: with figures, the series
  they quote must show that direction; without figures, some cited series (of the declared service, if any)
  must show it, and the claim is flagged ``direction_without_values``.  A series that stayed flat is
  ``flat_series_as_change``, one that moved the other way ``direction_contradicted`` (both errors); a series
  that cannot tell (no incident data) only gives ``direction_unverifiable`` (warning).  See
  ``anomalies.series_shows`` for the rule (same +/-10 % band as the offline heuristic);
* hypotheses reference existing observations; confidence > 0.7 needs >= 2 distinct *metrics* (two queries
  of the same metric, e.g. triage and runtime readiness, are one signal);
* status is consistent with observations and hypotheses.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable

from ..agents.metrics_analysis.anomalies import series_direction, series_shows, subject
from ..contracts.evidence import Evidence, SeriesSummary
from ..contracts.findings import MetricsAnalysisOutput, Observation
from ..contracts.report import ValidationIssue, ValidationVerdict
from ..tools.prometheus.catalog import ALL_TEMPLATES
from ..tools.prometheus.evidence import EvidenceLedger
from ..topology import CONTAINER_STATS_JOBS

REL_TOLERANCE = 0.05
HIGH_CONFIDENCE = 0.7
DIRECTIONAL = ("increase", "decrease")
_OPPOSITE = {"increase": "decrease", "decrease": "increase"}
_SCOPE_IN_PROMQL = re.compile(r'(?:service|job|container_name)="([a-z][a-z0-9-]+)"')


def _close(a: float, b: float | None) -> bool:
    if b is None:
        return False
    return math.isclose(a, b, rel_tol=REL_TOLERANCE, abs_tol=1e-6)


def _matches(value: float, evidence: list[Evidence], baseline: bool) -> bool:
    for ev in evidence:
        for s in ev.series:
            stats = ((s.baseline_mean, s.baseline_max) if baseline
                     else (s.incident_mean, s.incident_min, s.incident_max, s.incident_last))
            if any(_close(value, v) for v in stats):
                return True
    return False


def _metrics_of(ev: Evidence) -> set[str]:
    template = ALL_TEMPLATES.get(ev.query_id)
    return set(template.metrics) if template else {ev.query_id}


def series_scope(ev: Evidence, s: SeriesSummary) -> str | None:
    """The service a series is about: its labels (``subject``), else the one component its PromQL pins
    (aggregations such as ``sum by (le)`` drop the label); None when unknown or ambiguous."""
    sub = subject(s)
    if sub is not None:
        return sub
    pinned = set(_SCOPE_IN_PROMQL.findall(ev.promql)) - CONTAINER_STATS_JOBS
    return pinned.pop() if len(pinned) == 1 else None


def quotes(o: Observation, s: SeriesSummary) -> bool:
    """The observation's figures (when it gives any) are this series' statistics."""
    if o.incident_value is not None and not any(
            _close(o.incident_value, v) for v in (s.incident_mean, s.incident_min, s.incident_max, s.incident_last)):
        return False
    return o.baseline_value is None or any(_close(o.baseline_value, v) for v in (s.baseline_mean, s.baseline_max))


def _quotes_one(o: Observation, s: SeriesSummary) -> bool:
    """At least one of the observation's figures is a statistic of this series."""
    incident = (s.incident_mean, s.incident_min, s.incident_max, s.incident_last)
    return ((o.incident_value is not None and any(_close(o.incident_value, v) for v in incident))
            or (o.baseline_value is not None and any(_close(o.baseline_value, v) for v in (s.baseline_mean,
                                                                                         s.baseline_max))))


def quoted_series(o: Observation, usable: Iterable[Evidence]) -> list[tuple[Evidence, SeriesSummary]]:
    """The cited series the observation is about: those its figures quote; without figures, those of its
    declared service (every cited series when it declares none)."""
    pairs = [(ev, s) for ev in usable for s in ev.series]
    if o.incident_value is not None or o.baseline_value is not None:
        return [(ev, s) for ev, s in pairs if quotes(o, s)]
    if o.service is None:
        return pairs
    return [(ev, s) for ev, s in pairs if series_scope(ev, s) == o.service]


FLAT_WARN_CHANGE = 0.5      # "flat" claimed for a series whose mean moved by >= 50 %: warning
FLAT_ERROR_CHANGE = 1.0     # ... doubled (or more), or halved / vanished: error


def _flat_issues(o: Observation, usable: list[Evidence]) -> list[tuple[str, str, str]]:
    """A 'flat' observation whose quoted series clearly changed (the symmetric case of ``flat_series_as_change``;
    found with the dynamic agents, whose own queries have no catalogue deviation rule to catch it).  Only checked
    when the observation quotes figures; a modest move is tolerated (noise), a doubling or halving is not."""
    if o.direction != "flat" or not usable or (o.incident_value is None and o.baseline_value is None):
        return []
    candidates = quoted_series(o, usable)
    if not candidates:
        return []

    def moved(s) -> float | None:
        if s.incident_mean is None:
            return None
        if s.baseline_mean is None:          # the series appeared during the incident
            return float("inf") if s.incident_mean else None
        base = abs(s.baseline_mean)
        if base < 1e-9:
            return float("inf") if abs(s.incident_mean) > 1e-6 else 0.0
        return abs(s.incident_mean - s.baseline_mean) / base

    changes = [m for _, s in candidates if (m := moved(s)) is not None]
    if not changes or min(changes) < FLAT_WARN_CHANGE:
        return []                             # at least one quoted series is (close to) flat
    queries = sorted({ev.query_id for ev, _ in candidates})
    sev = "error" if min(changes) >= FLAT_ERROR_CHANGE else "warning"
    pct = "more than 100" if min(changes) == float("inf") else f"{min(changes) * 100:.0f}"
    msg = (f"observation {o.id} claims 'flat' but the cited series {queries} changed by {pct} % between baseline "
           "and incident")
    return [(sev, "change_reported_as_flat", msg)]


def _direction_issues(o: Observation, usable: list[Evidence]) -> list[tuple[str, str, str]]:
    """(severity, code, message) for a directional observation that its cited data does not show."""
    if o.direction == "flat":
        return _flat_issues(o, usable)
    if o.direction not in DIRECTIONAL or not usable:
        return []
    out: list[tuple[str, str, str]] = []
    has_values = o.incident_value is not None or o.baseline_value is not None
    if not has_values:
        out.append(("warning", "direction_without_values",
                     f"observation {o.id} claims '{o.direction}' without incident_value / baseline_value: copy the "
                     "figures of the series that shows it"))
    candidates = quoted_series(o, usable)
    if has_values and not candidates:
        # No single series has both figures.  Figures that each match SOME series must not escape the check:
        # the direction is checked against every series quoted by either figure (a "decrease" built from the
        # incident value of one series and the baseline of another is caught here).
        if (o.incident_value is not None and not _matches(o.incident_value, usable, baseline=False)) or \
                (o.baseline_value is not None and not _matches(o.baseline_value, usable, baseline=True)):
            return out                      # a figure matches no series at all: value_mismatch reports it
        candidates = [(ev, s) for ev in usable for s in ev.series if _quotes_one(o, s)]
        out.append(("warning", "figures_from_different_series",
                    f"observation {o.id}: incident_value and baseline_value come from different series; copy both "
                    "figures from the one series the observation is about"))
    shown = [series_shows(o.direction, s) for _, s in candidates]
    if any(v is True for v in shown):
        return out
    if candidates and all(v is False for v in shown):
        moved = {series_direction(s) for _, s in candidates}
        queries = sorted({ev.query_id for ev, _ in candidates})
        if _OPPOSITE[o.direction] in moved:
            out.append(("error", "direction_contradicted",
                        f"observation {o.id} claims '{o.direction}' but the cited series {queries} moved the other "
                        "way between baseline and incident"))
        else:
            out.append(("error", "flat_series_as_change",
                        f"observation {o.id} claims '{o.direction}' but the cited series {queries} stayed flat "
                        "(within 10 % of the baseline, no spike or dip): a flat series is not a change"))
        return out
    out.append(("warning", "direction_unverifiable",
                f"observation {o.id}: '{o.direction}' cannot be checked against the cited data "
                + ("(no series of the declared service)" if not candidates else "(no incident data)")))
    return out


def validate_findings(findings: MetricsAnalysisOutput | None, ledger: EvidenceLedger,
                      profile: str = "v1", attempt_ids: Iterable[str] | None = None) -> ValidationVerdict:
    """``profile="v2"`` adds the Metrics v2 rules (attribution, independence, contradiction, ignored evidence).

    ``attempt_ids``: the records obtained by the attempt that produced ``findings`` (``ledger.ids_for``).  When
    given, only they can support the findings, and the v2 rules only consider them (evidence the attempt never
    saw is neither support nor "ignored").  ``None`` (direct calls, recorded reports): the whole ledger.
    """
    issues: list[ValidationIssue] = []

    def err(code: str, msg: str, ref: str | None = None) -> None:
        issues.append(ValidationIssue(severity="error", code=code, message=msg[:500], ref=ref))

    def warn(code: str, msg: str, ref: str | None = None) -> None:
        issues.append(ValidationIssue(severity="warning", code=code, message=msg[:500], ref=ref))

    if findings is None:
        return ValidationVerdict(verdict="invalid", issues=[
            ValidationIssue(severity="error", code="no_findings", message="the agent produced no findings")])

    scope = ledger if attempt_ids is None else ledger.subset(attempt_ids)
    obs_queries: dict[str, set[str]] = {}
    for o in findings.observations:
        stale = [e for e in o.evidence_ids if e in ledger and e not in scope]
        if stale:
            err("stale_evidence", f"observation {o.id} cites {stale}, obtained by an earlier attempt and not by this "
                                  "one: query it again in this attempt, or do not cite it", o.id)
        live = [e for e in o.evidence_ids if e not in stale]
        # Metrics findings are checked against Prometheus evidence only (the ledger may hold other sources).
        other = [e for e in live if e in scope and scope.get(e, source="prometheus") is None]
        if other:
            err("unsupported_evidence_source", f"observation {o.id} cites non-Prometheus evidence {other}", o.id)
        cited = [scope.get(e, source="prometheus") for e in live if e not in other]
        missing = [e for e in live if e not in ledger]
        if missing:
            err("unknown_evidence", f"observation {o.id} cites unknown evidence {missing}", o.id)
        present = [ev for ev in cited if ev is not None]
        usable = [ev for ev in present if ev.status == "ok"]
        if present and not usable and o.direction != "absent":
            err("evidence_without_data", f"observation {o.id} cites evidence that returned no data", o.id)
        obs_queries[o.id] = set().union(*(_metrics_of(ev) for ev in present)) if present else set()
        if o.incident_value is not None and usable and not _matches(o.incident_value, usable, baseline=False):
            err("value_mismatch", f"observation {o.id}: incident_value {o.incident_value} matches no cited series",
                o.id)
        if o.baseline_value is not None and usable and not _matches(o.baseline_value, usable, baseline=True):
            err("value_mismatch", f"observation {o.id}: baseline_value {o.baseline_value} matches no cited baseline",
                o.id)
        for sev, code, msg in _direction_issues(o, usable):
            (err if sev == "error" else warn)(code, msg, o.id)

    for h in findings.hypotheses:
        unknown = [i for i in (*h.supporting_observation_ids, *h.contradicting_observation_ids) if i not in obs_queries]
        if unknown:
            err("unknown_observation", f"hypothesis {h.id} references unknown observations {unknown}", h.id)
        queries = set().union(*(obs_queries.get(i, set()) for i in h.supporting_observation_ids))
        if h.confidence > HIGH_CONFIDENCE and len(queries) < 2:
            err("overconfident", f"hypothesis {h.id}: confidence {h.confidence} needs supporting observations from "
                                 f">= 2 different metrics (got {sorted(queries)})", h.id)
        if not h.refutation_checks:
            warn("no_refutation_check", f"hypothesis {h.id} lists no refutation check", h.id)

    if findings.status == "anomaly_found" and not (findings.hypotheses and findings.observations):
        err("inconsistent_status", "status anomaly_found requires observations and hypotheses")
    if findings.status == "no_anomaly" and any(h.confidence > 0.5 for h in findings.hypotheses):
        err("inconsistent_status", "status no_anomaly with a hypothesis of confidence > 0.5")
    if findings.status != "no_anomaly" and not findings.observations:
        err("inconsistent_status", f"status {findings.status} without any observation")

    if profile == "v2":
        from .validation_v2 import v2_issues  # local import: v1 stays independent of the v2 rules
        issues.extend(v2_issues(findings, scope))
    elif profile != "v1":
        raise ValueError(f"unknown validation profile {profile!r}")

    if any(i.severity == "error" for i in issues):
        verdict = "invalid"
    elif issues:
        verdict = "valid_with_warnings"
    else:
        verdict = "valid"
    return ValidationVerdict(verdict=verdict, issues=issues)
