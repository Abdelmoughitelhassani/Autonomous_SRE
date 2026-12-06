"""Metrics v3.2 (2026-12-05): deterministic hardening after the v3.1 r2 pilot - no LLM, no new data.

* ``denial_help``: what a refused query gets back besides its error - the refusal kind (syntax / unknown metric /
  limit), the closest ALLOWED metrics, the allowlist grouped by family (on the first refusal of a run), and, when
  the text is a catalogue query id written as PromQL (pilot W07), the PromQL and metrics of that query.  It never
  widens the allowlist: it only describes it.
* ``build_fallback``: the INCONCLUSIVE report the harness writes when the agent obtained valid evidence but did not
  deliver a valid report (budget exhausted, repair round exhausted, recoverable-policy stop).  It is built ONLY from
  records of the ledger obtained by this agent (values copied, never computed) and from the journal (its hypotheses
  are listed as unverified, its open checks as not run).  It asserts no cause (no hypothesis, no suspected or
  verified root cause), keeps ``incident_detected`` "uncertain" (DET-2's level is recorded beside it, never turned
  into a claim) and says in every field that it is a harness fallback.  No evidence -> no report (technical failure).
"""

from __future__ import annotations

import difflib
import json
import re
from typing import Any

from ...contracts.findings_v31 import MetricsAnalysisOutputV31
from ...runtime.runtime import guard_stop_code
from ...tools.prometheus.catalog import ALL_TEMPLATES
from ...tools.prometheus.explore import METRIC_INFO
from ...tools.prometheus.families import family_of_query
from ...topology import series_subject
from .anomalies import series_direction
from .v31 import strong_deviation

FALLBACK_MARK = "HARNESS FALLBACK (INCONCLUSIVE)"
MAX_FALLBACK_OBSERVATIONS = 8
FLAT_MAX_MOVE = 0.4                  # a "flat" fact only for a series that moved < 40 % (validator warns at 50 %)
SERVICES = frozenset({"api-gateway", "order-service", "payment-service", "inventory-service"})
# Run statuses after which a fallback report may be written.  "failed" (provider / billing / internal errors -
# e.g. an uncertain billing status) stays a technical failure: those are safety stops, not budget limits.
FALLBACK_STATUSES = frozenset({"budget_exhausted", "invalid_output", "aborted_policy", "timeout"})
# Policy stops caused by these rules are security stops: no fallback report.
SECURITY_RULES = frozenset({"tool_not_allowed", "denied_query"})
# Spending-guard refusals after which no fallback is written: the campaign itself is halted (bound violation, cap
# exceeded, unpriced model, ...).  An uncertain billing status is "budget_uncertain" -> run status "failed" (excluded).
HALT_CODES = ("budget_halted", "budget_uncertain", "budget_unknown_model")
_QUERY_ID = re.compile(r"[a-z_]+\.[a-z0-9_]+")


# --- refused queries --------------------------------------------------------------------------------------------
def allowed_by_family() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for m in sorted(METRIC_INFO.values(), key=lambda m: (m.family, m.name)):
        out.setdefault(m.family, []).append(m.name)
    return out


def denial_help(tool: str, arguments: str, exc: Exception, first: bool) -> dict[str, Any]:
    kind = getattr(exc, "kind", "security")
    try:
        args = json.loads(arguments or "{}")
    except ValueError:
        args = {}
    text = str(args.get("promql") or args.get("metric") or "") if isinstance(args, dict) else ""
    out: dict[str, Any] = {}
    if kind == "syntax":
        ids = [q for q in dict.fromkeys(_QUERY_ID.findall(text)) if q in ALL_TEMPLATES]
        if ids:
            out["hint"] = ("this text names catalogue query ids (labels of evidence records), not PromQL: write "
                           "PromQL over the metric names below")
            out["query_ids"] = {q: {"promql_template": ALL_TEMPLATES[q].promql[:240],
                                    "metrics": sorted(ALL_TEMPLATES[q].metrics)} for q in ids[:3]}
        else:
            out["hint"] = ("not valid PromQL: check brackets, quotes and matchers; metric names contain letters, "
                           "digits, '_' and ':' only")
    elif kind == "unknown_metric":
        m = re.search(r"metric '([^']+)'", str(exc))
        name = m.group(1) if m else text
        close = difflib.get_close_matches(name, sorted(METRIC_INFO), n=6, cutoff=0.3)
        out["closest_allowed_metrics"] = [{"name": c, "family": METRIC_INFO[c].family, "unit": METRIC_INFO[c].unit,
                                           "kind": METRIC_INFO[c].kind} for c in close]
    if first and kind in ("syntax", "unknown_metric"):
        out["allowed_metrics_by_family"] = allowed_by_family()
    elif kind in ("syntax", "unknown_metric"):
        out["allowed_metrics"] = "see the list in your first rejected query, or list_metrics"
    return out


# --- fallback report --------------------------------------------------------------------------------------------
_SIGNAL_BY_FAMILY = {"http_client": "dependency", "health": "availability", "db_pool": "saturation",
                     "db_query": "database", "postgres": "database", "process": "runtime", "cpu": "saturation",
                     "memory": "runtime", "events": "runtime", "payment_provider": "dependency",
                     "business": "business", "service_graph": "dependency", "alerts": "availability"}


def _signal(query_id: str, promql: str | None) -> str:
    fams = sorted(family_of_query(query_id))
    fam = fams[0] if fams else ""
    if fam == "http_server":
        text = f"{query_id} {promql or ''}"
        if "error" in text:
            return "errors"
        if "latency" in text or "duration" in text:
            return "latency"
        return "traffic"
    return _SIGNAL_BY_FAMILY.get(fam, "runtime")


def _moved(s) -> float | None:
    if s.incident_mean is None or s.baseline_mean is None:
        return None
    base = abs(s.baseline_mean)
    if base < 1e-9:
        return None
    return abs(s.incident_mean - s.baseline_mean) / base


def fallback_eligible(run) -> bool:
    """A run (the last attempt) after which the harness may write the fallback report."""
    if run is None or run.status not in FALLBACK_STATUSES:
        return False
    if run.status == "aborted_policy" and any(v.rule in SECURITY_RULES for v in run.violations):
        return False                       # a security stop is never turned into a report
    if guard_stop_code(run.stop_reason) in HALT_CODES:
        return False                       # the spending guard halted the campaign (anomaly, cap, unpriced model)
    return True


def fallback_eligible_runs(runs) -> bool:
    """Every attempt counts (2026-12-05): no fallback when ANY attempt was stopped for security or by a spending-guard
    halt / uncertain billing, even if a later attempt ended otherwise; the last attempt must itself be eligible."""
    if not runs or not fallback_eligible(runs[-1]):
        return False
    for r in runs:
        if r.status == "failed" or guard_stop_code(r.stop_reason) in HALT_CODES:
            return False
        if r.status == "aborted_policy" and any(v.rule in SECURITY_RULES for v in r.violations):
            return False
    return True


def _check_ledger(journal: list[dict[str, Any]]) -> dict[str, Any]:
    return next((e for e in journal if e.get("type") == "check_ledger"), {})


def build_fallback(evidence_ids: list[str], ledger, journal: list[dict[str, Any]], det=None, *,
                   status: str, reason: str) -> MetricsAnalysisOutputV31 | None:
    usable = []
    for eid in dict.fromkeys(evidence_ids):
        ev = ledger.get(eid, source="prometheus") if ledger is not None else None
        if ev is not None and ev.status == "ok" and ev.series:
            usable.append(ev)
    candidates = []
    for ev in usable:
        for s in ev.series:
            if s.incident_mean is None:
                continue
            direction = series_direction(s)
            if direction in ("increase", "decrease"):
                strong = strong_deviation(ev, s)
                candidates.append((1 if strong else 0, abs(s.change_ratio or 0.0), ev, s, direction, strong))
            elif direction == "flat" and (_moved(s) is not None and _moved(s) < FLAT_MAX_MOVE):
                candidates.append((-1, 0.0, ev, s, "flat", False))
    if not candidates:
        return None                       # no exploitable evidence: the run stays a technical failure
    candidates.sort(key=lambda c: (-c[0], -c[1], c[2].evidence_id))
    distinct = len({(series_subject(s.labels), s.incident_mean, s.baseline_mean) for _, _, _, s, _, _ in candidates})
    observations = []
    seen = set()
    for _, _, ev, s, direction, strong in candidates:
        if len(observations) >= MAX_FALLBACK_OBSERVATIONS:
            break
        subject = series_subject(s.labels)
        key = (subject, s.incident_mean, s.baseline_mean)   # the same series seen through several queries: once
        if key in seen:
            continue
        seen.add(key)
        label = ev.query_id if not ev.query_id.startswith("dyn.") else (ev.promql or ev.query_id)
        stmt = (f"fact ({'strong ' if strong else ''}{direction}): {subject or 'series'} {label[:120]} incident mean "
                f"{s.incident_mean:.4g} vs baseline mean "
                + (f"{s.baseline_mean:.4g}" if s.baseline_mean is not None else "absent") + " (copied from evidence)")
        observations.append({
            "id": f"o{len(observations) + 1}", "statement": stmt[:300],
            "service": subject if subject in SERVICES else None, "signal": _signal(ev.query_id, ev.promql),
            "direction": direction, "baseline_value": s.baseline_mean, "incident_value": s.incident_mean,
            "unit": ev.unit if ev.unit and len(ev.unit) <= 20 else None, "evidence_ids": [ev.evidence_id]})
    led = _check_ledger(journal)
    checks = {c["id"]: c for c in led.get("checks", [])}
    hyps = led.get("hypotheses", [])
    executed = sorted(i for i, c in checks.items() if c["status"] == "done")
    pending = sorted(i for i, c in checks.items() if c["status"] in ("open", "unresolved"))
    impossible = sorted(i for i, c in checks.items() if c["status"] == "not_possible")
    uncertainties = [(f"hypothesis of the agent {h['id']}, NOT a conclusion (journal status {h.get('status')}, "
                      f"never accepted in a report): {h.get('statement', '')}")[:300] for h in hyps[:5]]
    uncertainties += [f"check {i} not run ({checks[i]['status']}): {checks[i].get('goal', '')}"[:300]
                      for i in pending[:4]]
    rejected = led.get("rejected_items") or []
    if rejected and len(uncertainties) < 10:
        uncertainties.append(f"{len(rejected)} item(s) of the agent were rejected by the harness (see journal)")
    strong_n = sum(1 for o in observations if o["statement"].startswith("fact (strong"))
    omitted = distinct - len(observations)
    summary = (f"{FALLBACK_MARK}: no conclusion of the agent was accepted (run {status}). "
               f"{len(usable)} evidence records with data were obtained; {len(observations)} copied series facts "
               "are listed "
               f"({strong_n} strong deviations; {omitted} other series facts not listed, all records stay in the "
               f"evidence ledger). {len(hyps)} hypotheses of the agent remain unverified; "
               f"{len(pending)} committed checks were not run. No root cause is asserted.")
    data = {
        "incident_detected": "uncertain",
        "anomaly_observed": any(o["direction"] in ("increase", "decrease") for o in observations),
        "summary": summary[:800], "observations": observations, "hypotheses": [],
        "suspected_root_cause": None, "verified_root_cause": None,
        "supporting_evidence": [], "contradicting_evidence": [],
        "executed_checks": executed, "open_checks": pending, "impossible_checks": impossible,
        "inconclusive_reason": (f"{FALLBACK_MARK}: the agent did not deliver a valid report ({status}: {reason}); "
                                "facts are copied from its evidence, its hypotheses stay unverified")[:400],
        "affected_services": [], "uncertainties": uncertainties[:10],
        "harness_adjustments": [f"{FALLBACK_MARK}: report written by the harness from validated evidence and the "
                                "journal, without any LLM call",
                                f"{len(observations)} of {distinct} distinct series facts listed (strongest first); "
                                "none dropped from the evidence ledger",
                                f"run ended {status}: {reason}"[:300]],
        "detection_level": det.level if det is not None else None,
        "detection_basis": det.basis() if det is not None else [],
    }
    if det is not None:
        data["harness_adjustments"].append(
            f"DET-2 level {det.level} recorded; incident_detected kept 'uncertain' in a fallback report")
    return MetricsAnalysisOutputV31.model_validate(data)
