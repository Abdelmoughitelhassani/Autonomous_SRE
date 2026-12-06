"""Metrics v2 validation rules (added on top of the v1 checks).

All rules are generic: they know which metrics measure which component (``families``) and when a
series deviates (``anomalies``); they know nothing about scenarios.  They only *reject or flag* a
claim - a passing report is "supported by the evidence", never "proven".

* ``attribution_unsupported`` (error): a hypothesis blames a component without citing that
  component's own metrics (e.g. PostgreSQL blamed with only a service's failing dependency check).
  Which service a cited series belongs to comes from its labels or its PromQL, never from the
  ``service`` the observation declares; the observation's figures must be that series' statistics.
* ``observation_scope_mismatch`` (warning): an observation declares a service other than the one of
  the series whose figures it quotes.
* ``overconfident_single_family`` (error): confidence > 0.7 with support from fewer than two
  independent signal families (alerts are derived from metrics and do not count).
* ``contradicted_by_own_metrics`` (error / warning): the component's own metrics are in the evidence
  and none of them deviates.
* ``ignored_strong_evidence`` (error) / ``unaddressed_anomaly`` (warning): a strong deviation was
  available and is neither cited nor discussed.  It is an error only for a high-confidence hypothesis
  and a *resource* family on the same service (a competing cause); symptom families only warn.
  A deviation is *addressed* only by a structured reference: an observation that cites its evidence id AND is
  about its series (quotes that series' figures, or - without figures - declares that series' service).
  The prompt also allows explaining a deviation in ``uncertainties``: an exact evidence-id or query-id token
  in the uncertainties or the summary (token match, not a substring) is an *acknowledgement* - it is not
  addressing (``anomaly_acknowledged_without_citation``, warning, so the report is never plain ``valid``), but
  it keeps the deviation out of ``ignored_strong_evidence``, as before.  Citing the evidence record while
  quoting another of its series (a triage record holds every service) is an acknowledgement too.
* ``inconsistent_confidence`` (warning): status inconclusive with a high-confidence hypothesis.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from ..agents.metrics_analysis.anomalies import anomalies, deviation, subject
from ..contracts.evidence import Evidence, SeriesSummary
from ..contracts.findings import MetricsAnalysisOutput, Observation
from ..contracts.report import ValidationIssue
from ..tools.prometheus.evidence import EvidenceLedger
from ..tools.prometheus.families import attribution_families, family_of_query
from .validation import quoted_series
from .validation import quotes as _quotes
from .validation import series_scope as _series_scope

HIGH_CONFIDENCE = 0.7
EXPLORATORY_CONFIDENCE = 0.5
NON_INDEPENDENT = frozenset({"alerts"})
# Families that measure a resource whose saturation/failure could be a competing cause.  An ignored strong
# deviation in one of them blocks a high-confidence hypothesis; one in a symptom family (inbound HTTP,
# health, alerts, business) is usually a consequence and only produces a warning.
RESOURCE_FAMILIES = frozenset({"db_pool", "db_query", "postgres", "process", "cpu", "memory", "http_client",
                               "events", "payment_provider"})


def _series_in_scope(ev: Evidence, s: SeriesSummary, kind: str, name: str) -> bool:
    if kind == "service":
        return _series_scope(ev, s) == name
    if kind == "network_path":
        return s.labels.get("target") == name
    return True   # database / external_dependency / ingress: the families are already component-specific


def _obs_supports(o: Observation, ledger: EvidenceLedger, families: frozenset[str], kind: str, name: str) -> bool:
    """Support comes from a cited series of the component, never from the service the observation declares."""
    for eid in o.evidence_ids:
        ev = ledger.get(eid, source="prometheus")
        if ev is None or ev.status != "ok" or not (family_of_query(ev.query_id) & families):
            continue
        if any(_series_in_scope(ev, s, kind, name) and _quotes(o, s) for s in ev.series):
            return True
    return False


def _declared_scope_mismatch(o: Observation, ledger: EvidenceLedger) -> list[str] | None:
    """Services of the cited series the observation quotes, when they are known and exclude ``o.service``."""
    if o.service is None:
        return None
    scopes = {_series_scope(ev, s) for eid in o.evidence_ids
              if (ev := ledger.get(eid, source="prometheus")) is not None
              and ev.status == "ok" for s in ev.series if _quotes(o, s)} - {None}
    return sorted(scopes) if scopes and o.service not in scopes else None


def _own_series(ledger: EvidenceLedger, families: frozenset[str], kind: str, name: str
                ) -> Iterable[tuple[Evidence, SeriesSummary]]:
    for ev in ledger.of_source("prometheus"):
        if ev.status == "ok" and family_of_query(ev.query_id) & families:
            for s in ev.series:
                if _series_in_scope(ev, s, kind, name):
                    yield ev, s


def _families_of(obs_ids: Iterable[str], obs: dict[str, Observation], ledger: EvidenceLedger) -> set[str]:
    out: set[str] = set()
    for oid in obs_ids:
        o = obs.get(oid)
        if o is None:
            continue
        for eid in o.evidence_ids:
            ev = ledger.get(eid, source="prometheus")
            if ev is not None:
                out |= family_of_query(ev.query_id)
    return out


_TOKEN_SPLIT = re.compile(r"[^a-z0-9_.-]+")


def _tokens(texts: Iterable[str]) -> set[str]:
    """Exact tokens (query ids such as ``db.pool_utilization``, evidence ids ``ev-...``) of free text."""
    return {t.strip(".-") for text in texts for t in _TOKEN_SPLIT.split(text.lower()) if t.strip(".-")}


def _addresses(o: Observation, a: dict, ledger: EvidenceLedger) -> bool:
    """Observation ``o`` is a structured reference to strong deviation ``a``: it cites the deviation's evidence
    and is about the deviating series itself (not about another series of the same record)."""
    if a["evidence_id"] not in o.evidence_ids:
        return False
    ev = ledger.get(a["evidence_id"], source="prometheus")
    if ev is None or ev.status != "ok":
        return False
    if o.incident_value is None and o.baseline_value is None and o.service is None:
        return False                    # no figure and no service: it cannot say which series it is about
    for _, s in quoted_series(o, [ev]):
        d = deviation(ev.query_id, s)
        if d is not None and d[0] == "strong" and subject(s) == a.get("service") \
                and s.labels.get("target") == a.get("target"):
            return True
    return False


def v2_issues(findings: MetricsAnalysisOutput, ledger: EvidenceLedger) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []

    def add(sev: str, code: str, msg: str, ref: str | None = None) -> None:
        issues.append(ValidationIssue(severity=sev, code=code, message=msg[:500], ref=ref))

    obs = {o.id: o for o in findings.observations}
    cited = {e for o in findings.observations for e in o.evidence_ids}
    mentioned = _tokens([*findings.uncertainties, findings.summary])

    for o in findings.observations:
        actual = _declared_scope_mismatch(o, ledger)
        if actual:
            add("warning", "observation_scope_mismatch",
                f"observation {o.id} declares service {o.service} but the cited series belong to {actual}", o.id)

    for h in findings.hypotheses:
        kind, name, sub = h.component.kind, h.component.name, h.component.subsystem
        fams = attribution_families(kind, sub)
        label = f"{kind}:{name}" + (f"/{sub}" if sub else "")
        support = [obs[i] for i in h.supporting_observation_ids if i in obs]
        # A hypothesis above 0.5 is a claim and must be supported; a low-confidence alternative is exploratory.
        claim = "error" if h.confidence > EXPLORATORY_CONFIDENCE else "warning"
        # 1. attribution -------------------------------------------------------------------------------
        if not fams:
            add(claim, "attribution_unsupported",
                f"hypothesis {h.id} blames {label}, which no catalogue metric measures directly", h.id)
        elif not any(_obs_supports(o, ledger, fams, kind, name) for o in support):
            add(claim, "attribution_unsupported",
                f"hypothesis {h.id} blames {label} but cites none of its own metrics (families {sorted(fams)}); "
                "symptoms such as alerts, readiness or dependency checks do not attribute a cause", h.id)
        # 2. independence ----------------------------------------------------------------------------------
        support_fams = _families_of(h.supporting_observation_ids, obs, ledger) - NON_INDEPENDENT
        if h.confidence > HIGH_CONFIDENCE and len(support_fams) < 2:
            add("error", "overconfident_single_family",
                f"hypothesis {h.id}: confidence {h.confidence} needs support from >= 2 independent signal families "
                f"(got {sorted(support_fams)})", h.id)
        # 3. contradiction by the component's own metrics ------------------------------------------------
        if fams and h.confidence > 0.5:
            ruled = [(ev, s, deviation(ev.query_id, s)) for ev, s in _own_series(ledger, fams, kind, name)]
            ruled = [(ev, s, d) for ev, s, d in ruled if d is not None]
            if ruled and all(d[0] == "flat" for _, _, d in ruled):
                queries = sorted({ev.query_id for ev, _, _ in ruled})
                acknowledged = bool(h.contradicting_observation_ids)
                sev = "error" if (not acknowledged or h.confidence > HIGH_CONFIDENCE) else "warning"
                add(sev, "contradicted_by_own_metrics",
                    f"hypothesis {h.id} blames {label} but its own metrics show no deviation ({queries})", h.id)

    # 4. strong deviations that were available but ignored ----------------------------------------------
    strong = [a for a in anomalies(ledger.of_source("prometheus"), limit=50) if a["strength"] == "strong"]
    addressed = [a for a in strong if any(_addresses(o, a, ledger) for o in findings.observations)]
    acknowledged = [a for a in strong if a not in addressed
                    and (a["evidence_id"] in cited or a["query"] in mentioned or a["evidence_id"] in mentioned)]
    ignored = [a for a in strong if a not in addressed and a not in acknowledged]
    if acknowledged:
        add("warning", "anomaly_acknowledged_without_citation",
            "strong deviations mentioned (or their evidence cited for another series) but not addressed by an "
            "observation of the deviating series: "
            + "; ".join(f"{a.get('service') or '-'} {a['query']} ({a['evidence_id']})" for a in acknowledged[:6]))
    if ignored:
        add("warning", "unaddressed_anomaly",
            "strong deviations neither cited nor discussed: "
            + "; ".join(f"{a.get('service') or '-'} {a['query']} ({a['reason']}, {a['evidence_id']})"
                        for a in ignored[:6]))
    top = findings.hypotheses[0] if findings.hypotheses else None
    if top is not None and top.confidence > HIGH_CONFIDENCE and top.component.kind == "service":
        top_fams = _families_of(top.supporting_observation_ids, obs, ledger)
        same = [a for a in ignored if a.get("service") == top.component.name and a["family"] not in top_fams
                and a["family"] in RESOURCE_FAMILIES]
        if same:
            a = same[0]
            add("error", "ignored_strong_evidence",
                f"hypothesis {top.id} (confidence {top.confidence}) ignores a strong deviation on the same service: "
                f"{a['query']} - {a['reason']} ({a['evidence_id']}); cite it or explain why it is not the cause",
                top.id)

    if findings.status == "inconclusive" and top is not None and top.confidence > HIGH_CONFIDENCE:
        add("warning", "inconsistent_confidence",
            f"status inconclusive but hypothesis {top.id} has confidence {top.confidence}")
    return issues
