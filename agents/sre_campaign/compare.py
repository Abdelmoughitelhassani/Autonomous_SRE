"""Paired comparison of two agents on the same windows - EVALUATOR SIDE, after the investigations only.

    python -m sre_campaign.compare --manifest M [--eval-data DIR] [--pairs metrics:metrics_dynamic,logs:logs_dynamic]
                                   [--against-manifest M2]   (pair agent X of M with agent X of M2: run-to-run noise)

What is measured, per agent and window (one "unit"), from the campaign records and ``scoring.score_record``:

* **detection quality** (incidents): detected = a completed run reporting ``anomaly_found``; precision = detected
  incidents / (detected incidents + false-positive controls); recall = detected / incidents;
* **RCA quality** (incidents): ``rca_correct`` (Metrics: CORRECT = component + mechanism + category; Logs: no root
  cause is produced -> not applicable), ``localised`` (Metrics: CORRECT or PARTIAL; Logs: LOCALISED), and the
  primary endpoint ``success`` (Metrics: CORRECT; Logs: LOCALISED);
* **conclusion** of every unit: success / partial / wrong / inconclusive / incomplete / technical (incidents), TN / FP /
  inconclusive / incomplete / technical (controls).  An inconclusive or incomplete investigation is NEVER a success;
  ``incomplete`` = the run stopped for lack of budget (``budget_exhausted``) or time (``timeout``);
* **evidence quality**: validated claims, unsupported claims (failed + dropped), evidence precision;
* **real autonomy** (``sre_eval.autonomy``): data tool calls, distinct tools, authored queries, verifications done,
  hypotheses refuted, observation-driven calls;
* **cost and efficiency**: LLM calls, input / output tokens, settled cost (guard ledger), duration;
* **robustness**: incomplete / technical / timed-out units.

Controls are always reported separately from incidents.  Paired analysis: per-window table, discordant pairs, exact
McNemar (two-sided binomial on the discordant pairs) for binary endpoints, exact sign test for paired numeric
differences, Wilson 95 % intervals for proportions.  Nothing is called significant here: p-values are printed with
the sample size, and the smallest discordant count that could reach p < 0.05 at that size.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from statistics import mean, median
from typing import Any

from sre_eval.autonomy import analyse_run

from .scoring import score_campaign

PAIRS_DEFAULT = (("metrics", "metrics_dynamic"), ("logs", "logs_dynamic"))
AGENT_NAME = {"metrics": "metrics_analysis", "metrics_dynamic": "metrics_analysis", "logs": "logs_analysis",
              "logs_dynamic": "logs_analysis"}
INCOMPLETE_STATUSES = ("budget_exhausted", "timeout")
NUMERIC = ("llm_calls", "input_tokens", "output_tokens", "tool_calls", "distinct_tools", "verifications_done",
           "hypotheses_refuted", "authored_queries", "observation_driven_calls", "duration_ms", "cost_eur")


# --- statistics (exact, small-sample) -------------------------------------------------------------------------------
def wilson(k: int, n: int, z: float = 1.959964) -> list[float] | None:
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def binom_two_sided(k: int, n: int) -> float:
    """Exact two-sided binomial test of k successes in n trials at p = 0.5 (McNemar exact / sign test)."""
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(min(k, n - k) + 1)) / 2 ** n
    return round(min(1.0, 2 * tail), 6)


def min_discordant_for(alpha: float = 0.05, n_max: int = 30) -> int | None:
    """Smallest number of discordant pairs, all in one direction, whose exact two-sided p is below ``alpha``."""
    for n in range(1, n_max + 1):
        if binom_two_sided(0, n) < alpha:
            return n
    return None


# --- one unit = one agent on one window --------------------------------------------------------------------------
def _agent_status(agent: dict[str, Any]) -> str | None:
    runs = agent.get("runs") or []
    return runs[-1].get("status") if runs else agent.get("status")


def _conclusion(key: str, score: dict[str, Any], control: bool, incomplete: bool) -> str:
    outcome = str(score.get("outcome"))
    if incomplete and outcome in ("None", "TECHNICAL_FAILURE"):
        return "incomplete"
    if outcome == "TECHNICAL_FAILURE":
        return "technical"
    if control:
        return {"TN": "TN", "FP": "FP", "INCONCLUSIVE": "inconclusive"}.get(outcome, "technical")
    if key.startswith("metrics"):
        return {"CORRECT": "success", "PARTIAL": "partial", "WRONG": "wrong", "NO_ANOMALY_CLAIMED": "wrong",
                "NO_HYPOTHESIS": "inconclusive"}.get(outcome, "technical")
    return {"LOCALISED": "success", "PARTIAL_LOCALISED": "partial", "DETECTED_NOT_LOCALISED": "wrong",
            "NOT_DETECTED": "inconclusive" if score.get("status") == "inconclusive" else "wrong"}.get(outcome,
                                                                                                    "technical")


def unit(key: str, rec: dict[str, Any], score: dict[str, Any], control: bool) -> dict[str, Any]:
    agent = rec["agents"][key]
    status = _agent_status(agent)
    incomplete = status in INCOMPLETE_STATUSES or bool(rec.get("timed_out"))
    concl = _conclusion(key, score, control, incomplete)
    runs = agent.get("runs") or []
    auto = [analyse_run(r) for r in runs]
    usage = [r.get("usage") or {} for r in runs]
    billing = [b for b in rec.get("billing", []) if b.get("agent") == AGENT_NAME[key]]
    outcome = score.get("outcome")
    claims = score.get("claims") or {}
    metrics_key = key.startswith("metrics")
    return {
        "window_id": rec["window_id"], "scenario_id": rec["scenario_id"], "control": control, "mode": rec["mode"],
        "agent": key, "outcome": outcome, "conclusion": concl, "run_status": status, "incomplete": incomplete,
        "detected": (not control) and score.get("positive") is True and not incomplete,
        "success": concl == "success",
        "rca_correct": (outcome == "CORRECT") if metrics_key and not control else None,
        "localised": (outcome in (("CORRECT", "PARTIAL") if metrics_key else ("LOCALISED",))) if not control else None,
        "false_positive": control and concl == "FP",
        "claims_validated": claims.get("validated"), "claims_unsupported": claims.get("unsupported"),
        "evidence_precision": claims.get("evidence_precision"),
        "llm_calls": sum(u.get("llm_calls") or 0 for u in usage),
        "input_tokens": sum(u.get("input_tokens") or 0 for u in usage),
        "output_tokens": sum(u.get("output_tokens") or 0 for u in usage),
        "tool_calls": sum(a["data_tool_calls"] for a in auto),
        "distinct_tools": len({t for a in auto for t in a["tool_sequence"]}),
        "authored_queries": sum(a["authored_queries"] for a in auto),
        "observation_driven_calls": sum(a["observation_driven_calls"] for a in auto),
        "verifications_done": sum(a["checks"]["done"] for a in auto),
        "hypotheses_refuted": sum(a["hypotheses_refuted"] for a in auto),
        "duration_ms": sum(u.get("duration_ms") or 0 for u in usage),
        "cost_eur": round(sum((b.get("actual_micro_eur") or 0) for b in billing if b.get("status") == "settled")
                          / 1e6, 6),
        "attempts": len(runs), "budget": (rec.get("agent_budgets") or {}).get(key),
    }


def collect(m, out_dir: Path, eval_data: Path) -> dict[str, dict[str, dict[str, Any]]]:
    """agent key -> window id -> unit (repetition 1 only: pairs are window-matched single runs)."""
    scored = score_campaign(m, out_dir, eval_data)
    by_id = {}
    for p in sorted((out_dir / "records").glob("*.json")):
        rec = json.loads(p.read_text(encoding="utf-8"))
        by_id[rec["investigation_id"]] = rec
    units: dict[str, dict[str, dict[str, Any]]] = {}
    for s in scored["scores"]:
        rec = by_id[s["investigation_id"]]
        if rec.get("repetition", 1) != 1:
            continue
        for key in rec.get("agents", {}):
            if key in AGENT_NAME and s.get(key) is not None:
                units.setdefault(key, {})[rec["window_id"]] = unit(key, rec, s[key], s["control"])
    return units


# --- aggregates -------------------------------------------------------------------------------------------------
def _rate(rows: list[dict[str, Any]], field: str) -> dict[str, Any]:
    vals = [r[field] for r in rows if r.get(field) is not None]
    k = sum(bool(v) for v in vals)
    return {"k": k, "n": len(vals), "rate": round(k / len(vals), 4) if vals else None, "wilson95": wilson(k, len(vals))}


def summarise(units: dict[str, dict[str, Any]]) -> dict[str, Any]:
    rows = list(units.values())
    inc = [r for r in rows if not r["control"]]
    ctl = [r for r in rows if r["control"]]
    tp = sum(r["detected"] for r in inc)
    fp = sum(r["false_positive"] for r in ctl)
    return {
        "incidents": {"n": len(inc), "detection": _rate(inc, "detected"), "success": _rate(inc, "success"),
                      "rca_correct": _rate(inc, "rca_correct"), "localised": _rate(inc, "localised"),
                      "precision": round(tp / (tp + fp), 4) if tp + fp else None,
                      "recall": round(tp / len(inc), 4) if inc else None,
                      "conclusions": _count(inc, "conclusion")},
        "controls": {"n": len(ctl), "false_positive": _rate(ctl, "false_positive"),
                     "conclusions": _count(ctl, "conclusion")},
        "evidence": {"claims_validated": sum(r["claims_validated"] or 0 for r in rows),
                     "claims_unsupported": sum(r["claims_unsupported"] or 0 for r in rows),
                     "mean_evidence_precision": _mean(r["evidence_precision"] for r in rows)},
        "autonomy": {k: _mean(r[k] for r in rows) for k in ("tool_calls", "distinct_tools", "authored_queries",
                                                             "observation_driven_calls", "verifications_done",
                                                             "hypotheses_refuted")},
        "cost_efficiency": {"llm_calls_mean": _mean(r["llm_calls"] for r in rows),
                            "input_tokens_mean": _mean(r["input_tokens"] for r in rows),
                            "output_tokens_mean": _mean(r["output_tokens"] for r in rows),
                            "duration_ms_median": median([r["duration_ms"] for r in rows]) if rows else None,
                            "cost_eur_total": round(sum(r["cost_eur"] for r in rows), 6),
                            "cost_per_success_eur": (round(sum(r["cost_eur"] for r in inc) / s, 6)
                                                     if (s := sum(r["success"] for r in inc)) else None)},
        "robustness": {"incomplete": sum(r["incomplete"] for r in rows),
                       "technical": sum(r["conclusion"] == "technical" for r in rows)},
    }


def _count(rows: list[dict[str, Any]], field: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        out[r[field]] = out.get(r[field], 0) + 1
    return dict(sorted(out.items()))


def _mean(values) -> float | None:
    vals = [v for v in values if v is not None]
    return round(mean(vals), 4) if vals else None


# --- paired analysis --------------------------------------------------------------------------------------------
def paired(a: dict[str, dict[str, Any]], b: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Window-matched comparison of agent ``a`` (reference) and agent ``b`` (candidate)."""
    common = sorted(set(a) & set(b))
    windows = [{"window_id": w, "scenario_id": a[w]["scenario_id"], "control": a[w]["control"],
                "a": a[w]["conclusion"], "b": b[w]["conclusion"],
                "a_outcome": a[w]["outcome"], "b_outcome": b[w]["outcome"],
                **{f"delta_{k}": _delta(b[w][k], a[w][k]) for k in ("llm_calls", "input_tokens", "cost_eur")}}
               for w in common]
    inc = [w for w in common if not a[w]["control"]]
    ctl = [w for w in common if a[w]["control"]]
    binary = {}
    for field, rows in (("success", inc), ("detected", inc), ("localised", inc), ("false_positive", ctl)):
        only_a = sum(1 for w in rows if a[w][field] and not b[w][field])
        only_b = sum(1 for w in rows if b[w][field] and not a[w][field])
        binary[field] = {"n_pairs": len(rows), "both": sum(1 for w in rows if a[w][field] and b[w][field]),
                         "neither": sum(1 for w in rows if not a[w][field] and not b[w][field]),
                         "only_reference": only_a, "only_candidate": only_b,
                         "mcnemar_exact_p": binom_two_sided(min(only_a, only_b), only_a + only_b),
                         "discordant_needed_for_p05": min_discordant_for(0.05, max(len(rows), 1))}
    numeric = {}
    for k in NUMERIC:
        diffs = [d for w in common if (d := _delta(b[w][k], a[w][k])) is not None]
        pos, neg = sum(d > 0 for d in diffs), sum(d < 0 for d in diffs)
        numeric[k] = {"n_pairs": len(diffs), "median_delta": median(diffs) if diffs else None,
                      "min_delta": min(diffs) if diffs else None, "max_delta": max(diffs) if diffs else None,
                      "candidate_higher": pos, "candidate_lower": neg, "ties": len(diffs) - pos - neg,
                      "sign_test_exact_p": binom_two_sided(min(pos, neg), pos + neg)}
    return {"windows": windows, "binary": binary, "numeric": numeric,
            "disagreements": [w for w in windows if w["a"] != w["b"]],
            "caveats": [f"{len(inc)} incident pairs and {len(ctl)} control pairs, one run each: exploratory only",
                        ("a p-value is not a claim of superiority; with this n most real differences cannot reach "
                         "significance, and an absence of significance is not evidence of equivalence"),
                        "results cover these simulator scenarios and this model only (no generalisation claimed)"]}


def _delta(x, y):
    if x is None or y is None:
        return None
    return round(x - y, 6)


def compare(units: dict[str, dict[str, dict[str, Any]]], pairs, against: dict | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"per_agent": {k: summarise(v) for k, v in units.items()}, "pairs": {}}
    for ref, cand in pairs:
        if ref in units and cand in units:
            out["pairs"][f"{ref}_vs_{cand}"] = paired(units[ref], units[cand])
    if against is not None:
        for k in sorted(set(units) & set(against)):
            out["pairs"][f"{k}_run_to_run"] = paired(units[k], against[k])
    return out


def main(argv: list[str] | None = None) -> int:
    from .cli import DEFAULT_EVAL_DATA, paths
    from .plan import load_manifest
    ap = argparse.ArgumentParser(prog="sre_campaign.compare")
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--eval-data", type=Path, default=DEFAULT_EVAL_DATA)
    ap.add_argument("--pairs", default=",".join(f"{a}:{b}" for a, b in PAIRS_DEFAULT))
    ap.add_argument("--against-manifest", type=Path)
    a = ap.parse_args(argv)
    m = load_manifest(a.manifest)
    units = collect(m, paths(m, a.manifest, a.eval_data)["out"], a.eval_data)
    against = None
    if a.against_manifest:
        m2 = load_manifest(a.against_manifest)
        against = collect(m2, paths(m2, a.against_manifest, a.eval_data)["out"], a.eval_data)
    pairs = [tuple(p.split(":")) for p in a.pairs.split(",") if p]
    print(json.dumps({"campaign_id": m.campaign_id, "manifest_sha256": m.sha256(),
                      **compare(units, pairs, against)}, indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
