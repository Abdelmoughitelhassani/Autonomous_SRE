"""Metrics v3.1: the deterministic parts (no LLM) - optional triage tool, check relevance, output enforcement.

* ``ScanAnomaliesTool`` exposes the Metrics v2 triage (deterministic deviation flags over every service) as a TOOL
  the agent may call, counted in its tool budget.  Its result is a list of hints ranked strong first, never a
  conclusion: the agent can contradict it with its own queries, and signals it does not cover are not ruled out.
* ``check_relevance`` decides whether fresh evidence measures what a journal check declared it would observe
  (its ``targets`` signal families and, if named, its ``service``).
* ``enforce_output`` applies the v3.1 contract to a submitted report from the HARNESS state: it fills the executed /
  open / impossible checks from the check ledger, caps the confidence of a suspected cause whose checks are not all
  done, refuses "verified" unless the checks ran and support it, and downgrades a "yes" detection that no strong
  deviation supports.  Every correction is listed in ``harness_adjustments``.  It never upgrades anything.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar

from ...contracts.agent import Permission
from ...contracts.evidence import Evidence, SeriesSummary
from ...contracts.findings_v31 import MetricsAnalysisOutputV31
from ...tools.base import Tool, ToolContext, ToolOutput
from ...tools.prometheus.families import family_of_query
from ...tools.prometheus.tools import NoArgs, TriageV2Tool
from ...topology import series_subject
from . import anomalies as anomalies_v2

SCAN_TOOL = "scan_anomalies"
SCAN_MAX_ANOMALIES = 12
CONFIDENCE_CAP_OPEN_CHECK = 0.7     # a suspected cause with a check not done never exceeds this
CONFIDENCE_CAP_REFUTED = 0.4        # ... and a cause one of its own checks refuted never exceeds this
VERIFYING_KINDS = frozenset({"refute", "discriminate", "temporal_order", "independent_signal"})
DYN_STRONG_RATIO = 1.0              # dynamic queries (no deterministic rule): a doubling (or halving) is strong
_CHECK_REF = re.compile(r"^\s*(c[0-9]{1,2})\s*:")


def _r4(v: Any) -> Any:
    return float(f"{v:.4g}") if isinstance(v, float) else v


class ScanAnomaliesTool(Tool):
    name: ClassVar[str] = SCAN_TOOL
    description: ClassVar[str] = (
        "Deterministic first pass over every service (traffic, errors, latency, health, connection pools, outbound "
        "calls, DB queries, CPU, restarts, consumer lag, PostgreSQL, alerts): deviations ranked strong first with "
        "their evidence ids and exact statistics, plus the queries that stayed flat. HINTS, not conclusions: "
        "confirm or contradict them with your own queries; what it does not cover is not ruled out.")
    args_model: ClassVar = NoArgs
    required_permission: ClassVar[Permission] = Permission.METRICS_READ

    async def run(self, args, ctx: ToolContext) -> ToolOutput:
        out = await TriageV2Tool().run(NoArgs(), ctx)
        evidence = [e for e in (ctx.ledger.get(i) for i in out.evidence_ids) if e is not None]
        found = anomalies_v2.anomalies(evidence, limit=50)
        deviating = {a["evidence_id"] for a in found}
        return ToolOutput(content={
            "tool": self.name, "note": "hints, not conclusions",
            "anomalies": [{k: _r4(v) for k, v in a.items()} for a in found[:SCAN_MAX_ANOMALIES]],
            "more_anomalies": max(len(found) - SCAN_MAX_ANOMALIES, 0),
            "flat": sorted({e.query_id for e in evidence if e.evidence_id not in deviating and e.status == "ok"}),
            "no_data": sorted({e.query_id for e in evidence if e.status != "ok"})}, evidence_ids=out.evidence_ids)


# --- check relevance -----------------------------------------------------------------------------------------------
def evidence_families(ev: Evidence) -> set[str]:
    return family_of_query(ev.query_id)


def _about(ev: Evidence, service: str) -> bool:
    if not ev.series:                         # "nothing returned" for that service is an answer about it
        return service in (ev.promql or "") or service in ev.query_id
    return any(series_subject(s.labels) in (service, None) for s in ev.series) or service in (ev.promql or "")


def check_relevance(fresh_ids: list[str], check: dict[str, Any], ledger) -> bool:
    """At least one fresh record measures one of the check's target families (and its service, if named)."""
    targets = set(check.get("targets") or [])
    service = check.get("service")
    for eid in fresh_ids:
        ev = ledger.get(eid) if ledger is not None else None
        if ev is None:
            continue
        if not (evidence_families(ev) & targets):
            continue
        if service and not _about(ev, service):
            continue
        return True
    return False


# --- detection support ---------------------------------------------------------------------------------------------
TRAFFIC_QUERIES = frozenset({"golden.request_rate", "triage.request_rate"})
TRAFFIC_STRONG_RATIO = 1.0          # inbound traffic doubled (or halved): a load incident, not normal variation


def strong_deviation(ev: Evidence, s: SeriesSummary) -> bool:
    """A deviation beyond normal variation (detection support).  The v2 rules, plus: inbound traffic at least doubled
    or halved (v2 rates any >= 50 % change "moderate"; Experiment 1 recorded <= +71 % on the other incident windows
    and <= +34 % on the controls, +240..+290 % on the traffic surge), and for dynamic queries a doubling / halving."""
    if (ev.query_id in TRAFFIC_QUERIES and s.change_ratio is not None
            and max(s.baseline_mean or 0, s.incident_mean or 0) >= 0.2
            and (s.change_ratio >= TRAFFIC_STRONG_RATIO or s.change_ratio <= -0.5)):
        return True
    d = anomalies_v2.deviation(ev.query_id, s)
    if d is not None:
        return d[0] == "strong"
    ch = s.change_ratio
    return ev.query_id.startswith("dyn.") and ch is not None and (ch >= DYN_STRONG_RATIO or ch <= -0.5) and bool(
        s.incident_max or s.baseline_mean)


def detection_supported(output: MetricsAnalysisOutputV31 | dict[str, Any], ledger) -> tuple[bool, list[str]]:
    """Does a cited series OF THE OBSERVED COMPONENT show a STRONG deviation (deterministic rules)?

    Only series the observation is about count (its declared service, or every series when it declares none): a
    strong deviation of another service that happens to sit in the same record does not make this observation an
    incident."""
    if ledger is None:
        return False, []
    observations = output["observations"] if isinstance(output, dict) else [
        o.model_dump() for o in output.observations]
    hits = []
    for o in observations:
        service = o.get("service")
        for eid in o.get("evidence_ids") or []:
            ev = ledger.get(eid)
            if ev is None or ev.status != "ok":
                continue
            if any(strong_deviation(ev, s) for s in ev.series
                   if service is None or series_subject(s.labels) in (service, None)):
                hits.append(eid)
    return bool(hits), sorted(set(hits))


# --- enforcement ---------------------------------------------------------------------------------------------------
def linked_checks(hyp_id: str, refutation_checks: list[str], checks: dict[str, dict[str, Any]]) -> list[dict]:
    ids = {c["id"] for c in checks.values() if hyp_id in (c.get("hypothesis_ids") or [])}
    for text in refutation_checks:
        m = _CHECK_REF.match(text)
        if m and m.group(1) in checks:
            ids.add(m.group(1))
    return [checks[i] for i in sorted(ids)]


def enforce_output(output: MetricsAnalysisOutputV31, journal_state: dict[str, Any], finalizing: bool,
                   ledger) -> MetricsAnalysisOutputV31:
    data = output.model_dump(mode="json", exclude={"status", "confidence", "rca_status"})
    adj: list[str] = list(data.get("harness_adjustments") or [])
    checks: dict[str, dict[str, Any]] = journal_state.get("checks", {})
    executed = sorted(i for i, c in checks.items() if c["status"] == "done")
    pending = sorted(i for i, c in checks.items() if c["status"] in ("open", "unresolved"))
    impossible = sorted(i for i, c in checks.items() if c["status"] == "not_possible")
    if (sorted(data["executed_checks"]), sorted(data["open_checks"]), sorted(data["impossible_checks"])) != (
            executed, pending, impossible) and (data["executed_checks"] or data["open_checks"]
                                                or data["impossible_checks"]):
        adj.append("executed/open/impossible checks replaced by the harness check ledger")
    data.update(executed_checks=executed, open_checks=pending, impossible_checks=impossible)
    if data.get("detection_level") is not None or data.get("detection_basis"):
        adj.append("detection_level / detection_basis written by the model were cleared (harness-only fields)")
    data.update(detection_level=None, detection_basis=[])
    reasons: list[str] = []

    sid = data.get("suspected_root_cause")
    hyps = data.get("hypotheses") or []
    if sid is not None and hyps:
        top = hyps[0]
        linked = linked_checks(sid, top.get("refutation_checks") or [], checks)
        not_done = [c for c in linked if c["status"] != "done"]
        refuting = [c for c in linked if c["status"] == "done" and c.get("effect") == "refutes"]
        verifying = [c for c in linked if c["status"] == "done" and c["kind"] in VERIFYING_KINDS]
        cap = None
        if refuting:
            cap = CONFIDENCE_CAP_REFUTED
            reasons.append("a check of the suspected cause refuted it: " + ", ".join(c["id"] for c in refuting))
        elif not_done:
            cap = CONFIDENCE_CAP_OPEN_CHECK
            reasons.append("checks of the suspected cause not done: " + "; ".join(
                f"{c['id']} ({c['status']}: {c['goal'][:70]})" for c in not_done[:4]))
        if cap is not None and top["confidence"] > cap:
            adj.append(f"confidence of {sid} capped {top['confidence']} -> {cap}")
            top["confidence"] = cap
        if data.get("verified_root_cause") is not None:
            jh = journal_state.get("hypotheses", {}).get(sid)
            why = None
            if not_done or refuting:
                why = "its checks are not all done and supporting"
            elif not verifying:
                why = "no refutation / discrimination check of it was executed"
            elif jh is None or jh.get("status") != "well_supported":
                why = "the journal does not record it as well_supported"
            if why:
                data["verified_root_cause"] = None
                adj.append(f"verified_root_cause {sid} -> not verified: {why}")
                reasons.append(f"root cause not verified: {why}")
    if data["incident_detected"] == "yes":
        ok, _ = detection_supported(data, ledger)
        if not ok:
            data["incident_detected"] = "uncertain"
            adj.append("incident_detected yes -> uncertain: no cited series shows a strong deviation")
            reasons.append("deviations observed, none strong enough to establish an incident")
    if finalizing and pending:
        reasons.append("budget exhausted before these checks ran: " + ", ".join(pending))
    needs_reason = data["incident_detected"] == "uncertain" or (
        data.get("suspected_root_cause") is not None and data.get("verified_root_cause") is None)
    if needs_reason and reasons:
        base = data.get("inconclusive_reason") or ""
        extra = "; ".join(r for r in reasons if r not in base)
        data["inconclusive_reason"] = (base + ("; " if base and extra else "") + extra)[:400] or None
    elif needs_reason and not data.get("inconclusive_reason"):
        data["inconclusive_reason"] = "root cause not verified"
    data["harness_adjustments"] = adj[:20]
    return MetricsAnalysisOutputV31.model_validate(data)
