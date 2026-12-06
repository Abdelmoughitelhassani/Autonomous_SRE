"""Phase 0 / P4, EVALUATOR side (2026-12-05): score the scan rankings written by ``scripts/phase0_scan_collect.py``.

    python -m sre_eval.phase0_scan_score --rankings <rankings.json> --eval-data <eval-data> --out <score.json>

Runs without network.  Reads the evaluator-only labels (``inputs/W*.scenario``) and the cached ground truth; the
agent-side step never saw them.  For each incident window: the rank (1-based) of the first anomaly that is a
DISCRIMINATOR of the expected cause (``ground_truth.EXPECTATIONS[...].discriminators``, restricted to its scope
service when it has one), in the legacy and the robust ranking; "top-3 hit" = rank <= 3.  For each control window:
how many anomalies each ranking lists, and how many it calls strong.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .ground_truth import EXPECTATIONS, expectation_for, load_ground_truth


def rank_of(anomalies: list[dict], exp) -> int | None:
    for i, a in enumerate(anomalies, 1):
        if a.get("query") in exp.discriminators and (exp.scope is None or a.get("service") == exp.scope):
            return i
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rankings", type=Path, required=True)
    ap.add_argument("--eval-data", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--split", type=Path, default=None,
                    help="benchmarks/metrics-p0/split-continuation.json (lot of each (dataset, block))")
    ap.add_argument("--lot", choices=("dev", "heldout", "all"), default="all",
                    help="score only this lot (windows of other lots are skipped: their scenario label is never read)")
    a = ap.parse_args(argv)
    data = json.loads(a.rankings.read_text())
    lots = {}
    if a.split is not None:
        sp = json.loads(a.split.read_text())
        for b in sp["blocks"]:
            lots[(b["dataset"], b["block"])] = b["lot"]
    blocks: dict[str, dict[str, int]] = {}

    def lot_of(ds: str, wid: str) -> str:
        if ds == "dynamic-compare-2026-12":
            return "dev"                                  # split.json: all 11 existing windows are development
        if ds not in blocks:
            lab = json.loads((a.eval_data / "campaigns" / ds / "labels" / "window_labels.json").read_text())
            blocks[ds] = {w["id"]: w["campaign_block"] for w in lab["windows"]}
        return lots[(ds, blocks[ds][wid])]

    rows = []
    for key, w in sorted(data["windows"].items()):
        ds, wid = key.split("/")
        lot = lot_of(ds, wid) if (lots or ds == "dynamic-compare-2026-12") else "unknown"
        if a.lot != "all" and lot != a.lot:
            continue
        scen = (a.eval_data / "campaigns" / ds / "inputs" / f"{wid}.scenario").read_text().strip()
        row = {"window": key, "scenario": scen, "lot": lot}
        if scen in ("none", "control", ""):
            row["control"] = True
            for k in ("legacy", "robust"):
                an = w[k]["anomalies"]
                row[k] = {"listed": len(an) + w[k]["more_anomalies"],
                          "strong": sum(1 for x in an if x.get("strength") == "strong"),
                          "top3": [f"{x.get('service')}:{x.get('query')}" for x in an[:3]]}
        else:
            row["control"] = False
            exp = expectation_for(load_ground_truth(a.eval_data, scen))
            row["discriminators"] = sorted(exp.discriminators)
            row["scope"] = exp.scope
            for k in ("legacy", "robust"):
                r = rank_of(w[k]["anomalies"], exp)
                row[k] = {"rank": r, "top3": r is not None and r <= 3,
                          "covered_by_scan": any(d.startswith("triage.") for d in exp.discriminators),
                          "first3": [f"{x.get('service')}:{x.get('query')}" for x in w[k]["anomalies"][:3]]}
        rows.append(row)
    inc = [r for r in rows if not r["control"]]
    ctl = [r for r in rows if r["control"]]
    summary = {k: {"incidents": len(inc), "top3_hits": sum(r[k]["top3"] for r in inc),
                   "found_at_all": sum(r[k]["rank"] is not None for r in inc),
                   "controls": len(ctl), "control_strong_total": sum(r[k]["strong"] for r in ctl),
                   "control_listed_total": sum(r[k]["listed"] for r in ctl)} for k in ("legacy", "robust")}
    out = {"lot": a.lot, "summary": summary, "rows": rows, "note": "evaluator-only; scan coverage = the triage query set "
           "(identical for both rankings); a cause whose discriminators are outside it cannot be hit by either"}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
