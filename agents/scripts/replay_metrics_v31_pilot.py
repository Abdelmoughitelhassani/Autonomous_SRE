"""Replay the 72 recorded calls of the Metrics v3.1 r2 pilot through the v3.1 (baseline) and v3.2 (candidate) harness.

    PYTHONPATH=/app python scripts/replay_metrics_v31_pilot.py --records <pilot records dir> \
        --det2 <det2_code_levels.json> --billing-check --out <output dir>

No provider, no network, no ground truth (see ``sre_eval.replay_pilot``).  The pilot records are only read (their
sha256 is checked before and after).  Writes ``<out>/<profile>/records/W..-D-r1.json`` (scorable with
``sre_campaign.scoring.score_campaign``) and ``<out>/replay-summary.json``.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import sys
from collections import Counter
from pathlib import Path

import structlog

from sre_eval.replay_pilot import Recording, replay

POLICY = {"tool_not_allowed", "denied_query", "repeated_call"}


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def violations(agent: dict) -> Counter:
    return Counter(v["rule"] for r in agent["runs"] for v in r["violations"])


def run_view(agent: dict) -> list[dict]:
    return [{"status": r["status"], "stop_reason": r["stop_reason"], "llm_calls": r["usage"]["llm_calls"],
             "tool_calls": r["usage"]["tool_calls"], "input_tokens": r["usage"]["input_tokens"],
             "output_tokens": r["usage"]["output_tokens"], "rules": [v["rule"] for v in r["violations"]]}
            for r in agent["runs"]]


def summary_of(rec: dict, recording: Recording | None = None) -> dict:
    a = rec["agents"]["metrics_dynamic"]
    f = a.get("findings") or {}
    v = violations(a)
    ids_obtained = {e["evidence_id"] for e in rec["evidence"]
                    if any(p.get("agent") == "metrics_analysis" for p in e.get("provenance") or [])}
    cited = {i for o in f.get("observations", []) for i in o["evidence_ids"]} | set(
        f.get("supporting_evidence", [])) | set(f.get("contradicting_evidence", []))
    out = {"outcome": a["outcome"], "status": a["status"],
           "report": ("fallback_inconclusive" if a["outcome"] == "inconclusive_fallback"
                      else "model" if f else "none"),
           "validation": (a.get("validation") or {}).get("verdict"),
           "incident_detected": f.get("incident_detected"), "detection_level": f.get("detection_level"),
           "rca_status": f.get("rca_status"), "suspected_root_cause": f.get("suspected_root_cause"),
           "top_hypothesis": (f.get("hypotheses") or [{}])[0].get("component") if f.get("hypotheses") else None,
           "confidence": f.get("confidence"), "observations": len(f.get("observations", [])),
           "open_checks": f.get("open_checks"), "violations": dict(v),
           "policy_violations": sum(n for r, n in v.items() if r in POLICY),
           "repeated_calls": v.get("repeated_call", 0) + v.get("reused_call", 0),
           "refused_queries": v.get("denied_query", 0) + v.get("rejected_query", 0),
           "evidence_obtained": len(ids_obtained), "evidence_cited": len(cited),
           "llm_calls": sum(r["usage"]["llm_calls"] for r in a["runs"]),
           "input_tokens": sum(r["usage"]["input_tokens"] for r in a["runs"]),
           "output_tokens": sum(r["usage"]["output_tokens"] for r in a["runs"]), "runs": run_view(a)}
    if "replay" in rec:
        rp = rec["replay"]
        out["replay"] = {k: rp[k] for k in ("answers_recorded", "answers_used", "refused_past_end",
                                            "tool_results_served")}
        out["replay"]["tool_calls_without_recording"] = len(rp["tool_calls_without_recording"])
        if recording is not None:
            billed = [b["actual_micro_eur"] for b in recording.rec["billing"] if b["status"] == "settled"]
            out["theoretical_cost_eur"] = round(sum(billed[:rp["answers_used"]]) / 1e6, 6)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=Path, required=True)
    ap.add_argument("--det2", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--profiles", nargs="+", default=["v3.1", "v3.2"])
    a = ap.parse_args(argv)
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    files = sorted(a.records.glob("W*-D-r1.json"))
    before = {p.name: sha(p) for p in files}
    det2 = json.loads(a.det2.read_text())
    summary: dict = {"records": len(files), "record_sha256_before": before, "windows": {}}
    replays: dict[str, dict[str, dict]] = {p: {} for p in a.profiles}
    for p in files:
        recording = Recording(p)
        wid = recording.rec["window_id"]
        w = summary["windows"][wid] = {"scenario_id": recording.rec["scenario_id"],
                                       "pilot": summary_of(recording.rec),
                                       "pilot_cost_eur": recording.rec.get("cost_eur")}
        w["pilot"]["theoretical_cost_eur"] = round(sum(
            b["actual_micro_eur"] for b in recording.rec["billing"] if b["status"] == "settled") / 1e6, 6)
        for prof in a.profiles:
            out = asyncio.run(replay(recording, prof, det2.get(wid)))
            replays[prof][wid] = out
            d = a.out / prof / "records"
            d.mkdir(parents=True, exist_ok=True)
            (d / p.name).write_text(json.dumps(out, indent=1, sort_keys=True), encoding="utf-8")
            w[prof] = summary_of(out, recording)
        # fidelity of the baseline: the v3.1 harness on the recorded answers must reproduce the pilot
        if "v3.1" in replays:
            base = replays["v3.1"][wid]["agents"]["metrics_dynamic"]
            orig = recording.agent
            same_transcripts = [r1["transcript"] == r2["transcript"] for r1, r2 in zip(base["runs"], orig["runs"])]
            w["baseline_fidelity"] = {
                "same_outcome": base["outcome"] == orig["outcome"], "same_status": base["status"] == orig["status"],
                "same_runs": run_view(base) == run_view(orig),
                "same_findings": base["findings"] == orig["findings"],
                "same_transcripts": all(same_transcripts) and len(base["runs"]) == len(orig["runs"]),
                "same_validation": base["validation"] == orig["validation"]}
        if {"v3.1", "v3.2"} <= set(replays):
            fb, fc = replays["v3.1"][wid]["replay"]["fingerprints"], replays["v3.2"][wid]["replay"]["fingerprints"]
            first = next((i for i, (x, y) in enumerate(zip(fb, fc)) if x != y), None)
            w["first_divergent_request"] = (first + 1) if first is not None else None
            w["requests_identical_to_baseline"] = first if first is not None else min(len(fb), len(fc))
    after = {p.name: sha(p) for p in files}
    summary["record_sha256_after"] = after
    summary["records_unchanged"] = before == after
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "replay-summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True), encoding="utf-8")
    print(json.dumps({"records_unchanged": summary["records_unchanged"],
                      "fidelity": {w: v.get("baseline_fidelity") for w, v in summary["windows"].items()}},
                     indent=1))
    return 0 if summary["records_unchanged"] else 1


if __name__ == "__main__":
    sys.exit(main())
