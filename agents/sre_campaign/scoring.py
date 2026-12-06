"""Scoring of campaign records - EVALUATOR SIDE, after the investigations only.

Ground truth comes from ``sre_eval.ground_truth`` (the cached simulator ground truth, read with the operator's
token) and the existing ``EXPECTATIONS``.  A schema-valid output is never "correct" by itself: correctness is
always measured against the ground truth.

Per record (one investigation):
* Metrics: ``sre_eval.scoring.score`` - CORRECT (component + mechanism + category) / PARTIAL / WRONG /
  NO_ANOMALY_CLAIMED / NO_HYPOTHESIS / TECHNICAL_FAILURE; on a control window TN (no anomaly, no hypothesis) or FP.
* Logs: ``detected`` (status anomaly_found), ``localised`` (a validated change claim on the expected component);
  on a control window FP when it reports a change.
* Claims (both agents): validated / failed / dropped.  ``unsupported`` = failed + dropped (cited nothing that
  resolves, or contradicted by the validator); ``hallucination_rate`` = unsupported / (claims + dropped);
  ``evidence_precision`` = validated claims / claims.  These are validator-level measures, not proofs.
* Cost (settled amounts of the guard ledger) and latency.

Aggregates: detection confusion counts per agent (positive = anomaly_found), precision, recall, diagnostic
accuracy, mean hallucination rate, cost per investigation and per scenario, latency.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from statistics import mean, median
from typing import Any

from sre_eval.ground_truth import Expectation, expectation_for, load_ground_truth
from sre_eval.scoring import classify_technical, diagnosis_of, score

SCORER_VERSION = "2"
# v2 (2026-12-03, after the GPT-6 Luna pilot; the pilot's v1 scores are kept as written):
# * a control investigated as "inconclusive" without hypothesis is INCONCLUSIVE everywhere (v1 counted it FP in the
#   record and TN in the aggregate);
# * Logs localisation: a validated change claim on the expectation's PARTIAL component (e.g. payment-service for an
#   external provider outage) is PARTIAL_LOCALISED (v1: DETECTED_NOT_LOCALISED);
# * the dynamic agents (Metrics v3 = "metrics_dynamic", Logs v2 = "logs_dynamic") are scored like their predecessors.
# v2 + Metrics v3.1 branch (2026-12-03): applies ONLY to reports carrying ``incident_detected`` (no earlier report
# does, so every existing score is unchanged).  Incidents: same RCA scoring (top hypothesis = suspected cause).
# Controls: TN / FP / INCONCLUSIVE from ``incident_detected`` (no / yes / uncertain).
SCORER_V31_RULE = "v2 + v3.1 detection axis"
AGENT_KEYS = ("metrics", "logs", "metrics_dynamic", "logs_dynamic")
METRICS_KEYS = ("metrics", "metrics_dynamic")
VALIDATED = ("passed", "passed_with_warnings")
DIRECTIONAL = ("increase", "decrease")


def claim_stats(agent: dict | None) -> dict[str, Any] | None:
    cs = (agent or {}).get("claims")
    if not cs:
        return None
    claims, dropped = cs.get("claims", []), cs.get("dropped", [])
    ok = sum(c["validation_status"] in VALIDATED for c in claims)
    failed = sum(c["validation_status"] == "failed" for c in claims)
    total = len(claims) + len(dropped)
    return {"claims": len(claims), "validated": ok, "failed": failed, "dropped": len(dropped),
            "unsupported": failed + len(dropped),
            "hallucination_rate": round((failed + len(dropped)) / total, 4) if total else None,
            "evidence_precision": round(ok / len(claims), 4) if claims else None}


def _expected_component(exp: Expectation) -> str | None:
    return exp.scope or (exp.correct[0].name if exp.correct else None)


def score_metrics(agent: dict | None, control: bool, exp: Expectation | None) -> dict[str, Any] | None:
    if agent is None:
        return None
    diag = diagnosis_of(agent.get("findings"))
    technical = classify_technical(agent.get("status"), agent.get("error"))
    positive = diag.status == "anomaly_found"
    findings = agent.get("findings") or {}
    v31 = "incident_detected" in findings          # Metrics v3.1 report (detection / RCA axes), scored on its axes
    if control and v31:
        # A control is a false positive only when an incident is CLAIMED; an "uncertain" detection is not a claim.
        outcome = {"no": "TN", "yes": "FP", "uncertain": "INCONCLUSIVE"}[findings["incident_detected"]]
        detail = findings["incident_detected"]
    elif control:
        if diag.status == "no_anomaly" and not diag.hypotheses:
            outcome = "TN"
        elif diag.status is None:
            outcome = "TECHNICAL_FAILURE"
        elif diag.status == "inconclusive" and not diag.hypotheses:
            outcome = "INCONCLUSIVE"         # no incident claimed, but not a clean "no anomaly" either
        else:
            outcome = "FP"
        detail = diag.status
    else:
        outcome, detail = score(diag, technical, exp)        # type: ignore[arg-type]
    out = {"outcome": outcome, "detail": detail, "status": diag.status, "positive": positive,
           "technical": technical, "validator_outcome": agent.get("outcome"), "top": diag.top,
           "claims": claim_stats(agent)}
    if v31:
        out["v31"] = {k: findings.get(k) for k in ("incident_detected", "anomaly_observed", "rca_status",
                                                   "suspected_root_cause", "verified_root_cause", "confidence",
                                                   "executed_checks", "open_checks", "harness_adjustments")}
        out["scoring_rule"] = SCORER_V31_RULE
    return out


def score_logs(agent: dict | None, control: bool, exp: Expectation | None) -> dict[str, Any] | None:
    if agent is None:
        return None
    findings = agent.get("findings") or {}
    status = findings.get("status")
    changed = {c.get("component") for c in ((agent.get("claims") or {}).get("claims", []))
               if c["validation_status"] in VALIDATED and c.get("direction") in DIRECTIONAL}
    out = {"status": status, "positive": status == "anomaly_found", "validator_outcome": agent.get("outcome"),
           "claims": claim_stats(agent), "changed_components": sorted(c for c in changed if c)}
    if status is None:
        out["outcome"] = "TECHNICAL_FAILURE"
    elif control:
        out["outcome"] = "FP" if out["positive"] else "TN"
    else:
        want = _expected_component(exp) if exp else None
        partial = {p.name for p in exp.partial} if exp else set()
        out["expected_component"] = want
        if not out["positive"]:
            out["outcome"] = "NOT_DETECTED"
        elif want in changed:
            out["outcome"] = "LOCALISED"
        elif partial & changed:
            out["outcome"] = "PARTIAL_LOCALISED"
        else:
            out["outcome"] = "DETECTED_NOT_LOCALISED"
    return out


def score_record(rec: dict[str, Any], *, control: bool, exp: Expectation | None) -> dict[str, Any]:
    agents = rec.get("agents", {})
    return {"investigation_id": rec["investigation_id"], "window_id": rec["window_id"], "mode": rec["mode"],
            "scenario_id": rec["scenario_id"], "control": control,
            **{k: ((score_metrics if k in METRICS_KEYS else score_logs)(agents.get(k), control, exp)
                   if k in agents else None) for k in AGENT_KEYS},
            "comparison": rec.get("comparison"), "cost_eur": rec.get("cost_eur", 0.0),
            "duration_ms": rec.get("duration_ms"), "timed_out": rec.get("timed_out", False),
            "leak_hits": rec.get("leak_hits", []), "provider_proof": rec.get("provider_proof")}


def _confusion(scores: list[dict[str, Any]], agent: str) -> dict[str, Any]:
    tp = fp = fn = tn = tech = 0
    for s in scores:
        a = s.get(agent)
        if a is None:
            continue
        if a.get("outcome") == "TECHNICAL_FAILURE":
            tech += 1
            if not s["control"]:
                fn += 1
            continue
        if s["control"]:
            fp, tn = fp + (a.get("outcome") == "FP"), tn + (a.get("outcome") == "TN")
        else:
            tp, fn = tp + a["positive"], fn + (not a["positive"])
    inconclusive = sum(1 for s in scores if s["control"] and (s.get(agent) or {}).get("outcome") == "INCONCLUSIVE")
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "control_inconclusive": inconclusive, "technical_failures": tech,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None}


def _accuracy(incidents: list[dict[str, Any]], key: str) -> dict[str, Any]:
    rows = [s[key] for s in incidents if s.get(key)]
    if not rows:
        return {}
    n = len(rows)
    if key in METRICS_KEYS:
        return {"correct": round(sum(r["outcome"] == "CORRECT" for r in rows) / n, 4),
                "correct_or_partial": round(sum(r["outcome"] in ("CORRECT", "PARTIAL") for r in rows) / n, 4), "n": n}
    return {"localised": round(sum(r["outcome"] == "LOCALISED" for r in rows) / n, 4),
            "localised_or_partial": round(sum(r["outcome"] in ("LOCALISED", "PARTIAL_LOCALISED") for r in rows) / n, 4),
            "n": n}


def aggregate(scores: list[dict[str, Any]]) -> dict[str, Any]:
    incidents = [s for s in scores if not s["control"]]
    metrics_inc = [s["metrics"] for s in incidents if s.get("metrics")]
    logs_inc = [s["logs"] for s in incidents if s.get("logs")]
    rates = [c["hallucination_rate"] for s in scores for a in AGENT_KEYS
             if s.get(a) and (c := s[a].get("claims")) and c["hallucination_rate"] is not None]
    per_scenario: dict[str, float] = defaultdict(float)
    for s in scores:
        per_scenario[s["scenario_id"]] += s["cost_eur"] or 0.0
    durations = [s["duration_ms"] for s in scores if s.get("duration_ms") is not None]
    return {
        "investigations": len(scores),
        "scorer_version": SCORER_VERSION,
        "detection": {"metrics_analysis": _confusion(scores, "metrics"), "logs_analysis": _confusion(scores, "logs"),
                      **{f"{k}_analysis": _confusion(scores, k) for k in ("metrics_dynamic", "logs_dynamic")
                         if any(s.get(k) for s in scores)}},
        "accuracy_by_agent": {k: acc for k in AGENT_KEYS if (acc := _accuracy(incidents, k))},
        "diagnostic_accuracy": {
            "metrics_correct": round(sum(m["outcome"] == "CORRECT" for m in metrics_inc) / len(metrics_inc), 4)
            if metrics_inc else None,
            "metrics_correct_or_partial": round(sum(m["outcome"] in ("CORRECT", "PARTIAL") for m in metrics_inc)
                                                / len(metrics_inc), 4) if metrics_inc else None,
            "logs_localised": round(sum(lg["outcome"] == "LOCALISED" for lg in logs_inc) / len(logs_inc), 4)
            if logs_inc else None},
        "claims": {"mean_hallucination_rate": round(mean(rates), 4) if rates else None,
                   "unsupported_total": sum(c["unsupported"] for s in scores for a in AGENT_KEYS
                                            if s.get(a) and (c := s[a].get("claims")))},
        "cost_eur": {"total": round(sum(s["cost_eur"] or 0 for s in scores), 6),
                     "per_investigation_mean": round(mean(s["cost_eur"] or 0 for s in scores), 6) if scores else None,
                     "per_scenario": {k: round(v, 6) for k, v in sorted(per_scenario.items())}},
        "latency_ms": {"median": median(durations) if durations else None,
                       "max": max(durations) if durations else None},
        "timeouts": sum(s["timed_out"] for s in scores),
        "leak_hits": sorted({h for s in scores for h in s["leak_hits"]}),
    }


def score_campaign(m, out_dir: Path, eval_data: Path) -> dict[str, Any]:
    """Score every record of a campaign run (after the investigations): ground truth is read here only."""
    kinds = {e.scenario_id: e.kind for e in m.scenarios}
    expectations: dict[str, Expectation] = {}
    scores = []
    for p in sorted((out_dir / "records").glob("*.json")):
        rec = json.loads(p.read_text(encoding="utf-8"))
        sid = rec["scenario_id"]
        control = kinds.get(sid) == "control"
        if not control and sid not in expectations:
            expectations[sid] = expectation_for(load_ground_truth(eval_data, sid))
        scores.append(score_record(rec, control=control, exp=None if control else expectations[sid]))
    return {"records": len(scores), "aggregate": aggregate(scores), "scores": scores}
