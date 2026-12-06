"""Phase 0 offline replays (2026-12-05): no provider, no network, no ground truth.

    PYTHONPATH=/app python scripts/replay_phase0.py --records <pilot r2 records> --det2 <det2_code_levels.json> \
        --out <dir>

1. Harness replay of the 72 recorded pilot answers (``sre_eval.replay_pilot``) through
   * ``v3.1``  - must reproduce the pilot exactly (fidelity of the replay itself),
   * ``v3.2``  - the reference candidate, unchanged,
   * ``v3.2+P6`` - the v3.2 harness with ONLY the P6 normaliser switched on (``spec_overrides``): what P6 changes on
     the same model outputs.  (The full ``v3.2-p0`` profile cannot be replayed on these answers: they call
     ``scan_anomalies``, which ``v3.2-p0`` replaces - every later answer would be counterfactual.)
2. Static audit of every structured output the model actually sent (each ``submit_findings`` and
   ``record_investigation_step`` argument in the 11 records, repairs included): validated as sent, then after the
   P6 normaliser; each error classified formal / semantic with the runtime's own classifier.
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
from pydantic import TypeAdapter, ValidationError

from sre_agents.contracts.evidence import AnyEvidence
from sre_agents.contracts.findings_v31 import MetricsAnalysisOutputV31
from sre_agents.contracts.investigation_v31 import InvestigationStepV31
from sre_agents.agents.metrics_analysis.p0 import normalize_metrics
from sre_agents.runtime.runtime import describe_validation_errors
from sre_agents.tools.ledger import EvidenceLedger
from sre_eval.replay_pilot import Recording, replay

FORMAL_RULES = ("invalid_output", "invalid_journal")
MODELS = {"submit_findings": MetricsAnalysisOutputV31, "record_investigation_step": InvestigationStepV31}


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def kinds(text: str, model) -> list[str]:
    try:
        model.model_validate_json(text)
        return []
    except ValidationError as exc:
        return [d["kind"] for d in describe_validation_errors(exc, 50) if d.get("kind")]


class _Ctx:
    def __init__(self, ledger: EvidenceLedger) -> None:
        self.ledger = ledger


def _ledger(rec: dict) -> EvidenceLedger:
    led, ta = EvidenceLedger(), TypeAdapter(AnyEvidence)
    for e in rec.get("evidence", []):
        led.add(ta.validate_python({k: v for k, v in e.items() if k != "provenance"}))
    return led


def static_audit(files: list[Path]) -> dict:
    rows, tot = [], Counter()
    for p in files:
        rec = json.loads(p.read_text())
        ctx = _Ctx(_ledger(rec))
        for ri, run in enumerate(rec["agents"]["metrics_dynamic"]["runs"]):
            for m in run["transcript"]:
                for tc in m.get("tool_calls") or []:
                    name = tc["function"]["name"]
                    if name not in MODELS:
                        continue
                    args = tc["function"]["arguments"] or "{}"
                    before = kinds(args, MODELS[name])
                    norm, notes = normalize_metrics(args, MODELS[name], ctx)
                    after = kinds(norm, MODELS[name])
                    row = {"window": rec["window_id"], "run": ri + 1, "tool": name,
                           "formal_before": before.count("formal"), "semantic_before": before.count("semantic"),
                           "formal_after": after.count("formal"), "semantic_after": after.count("semantic"),
                           "normalized": [f"{n['path']}:{n['action']}" for n in notes]}
                    rows.append(row)
                    tot[f"{name}:sent"] += 1
                    tot[f"{name}:rejected_before"] += bool(before)
                    tot[f"{name}:formal_only_before"] += bool(before) and "semantic" not in before
                    tot[f"{name}:rejected_after"] += bool(after)
                    tot[f"{name}:formal_after"] += "formal" in after
                    tot[f"{name}:semantic_after"] += "semantic" in after
    return {"totals": dict(sorted(tot.items())), "outputs": rows}


def view(rec: dict) -> dict:
    a = rec["agents"]["metrics_dynamic"]
    rules = Counter(v["rule"] for r in a["runs"] for v in r["violations"])
    f = a.get("findings") or {}
    led = (a["runs"][-1]["journal"] or [{}])[-1] if a["runs"] else {}
    return {"outcome": a["outcome"], "status": a["status"], "report": "model" if f and a["outcome"] !=
            "inconclusive_fallback" else ("fallback" if f else "none"),
            "formal_rejections": {k: rules.get(k, 0) for k in FORMAL_RULES},
            "format_repairs": sum(((r["journal"] or [{}])[-1].get("format_repairs", 0)) for r in a["runs"]),
            "normalized_items": sum(len(((r["journal"] or [{}])[-1].get("normalized_items") or []))
                                    for r in a["runs"]),
            "suspected_root_cause": f.get("suspected_root_cause"), "incident_detected": f.get("incident_detected"),
            "llm_calls": sum(r["usage"]["llm_calls"] for r in a["runs"]),
            "answers_used": rec["replay"]["answers_used"], "refused_past_end": rec["replay"]["refused_past_end"],
            "last_ledger_keys": sorted(led)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=Path, required=True)
    ap.add_argument("--det2", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    files = sorted(a.records.glob("W*-D-r1.json"))
    before = {p.name: sha(p) for p in files}
    det2 = json.loads(a.det2.read_text())
    variants = {"v3.1": ("v3.1", None), "v3.2": ("v3.2", None),
                "v3.2+P6": ("v3.2", {"output_normalizer": normalize_metrics})}
    out: dict = {"windows": {}, "static": static_audit(files)}
    for p in files:
        recording = Recording(p)
        wid = recording.rec["window_id"]
        w = out["windows"][wid] = {}
        for label, (prof, over) in variants.items():
            rec = asyncio.run(replay(recording, prof, det2.get(wid), spec_overrides=over, label=label))
            d = a.out / label / "records"
            d.mkdir(parents=True, exist_ok=True)
            (d / p.name).write_text(json.dumps(rec, indent=1, sort_keys=True), encoding="utf-8")
            w[label] = view(rec)
            if label == "v3.1":
                base, orig = rec["agents"]["metrics_dynamic"], recording.agent
                w["v3.1_fidelity"] = (base["outcome"] == orig["outcome"] and base["findings"] == orig["findings"]
                                      and [r["transcript"] for r in base["runs"]]
                                      == [r["transcript"] for r in orig["runs"]])
    tot = Counter()
    for w in out["windows"].values():
        for label in variants:
            v = w[label]
            tot[f"{label}:formal_rejections"] += sum(v["formal_rejections"].values())
            tot[f"{label}:format_repairs"] += v["format_repairs"]
            tot[f"{label}:normalized_items"] += v["normalized_items"]
            tot[f"{label}:report_{v['report']}"] += 1
            tot[f"{label}:agent_failed"] += v["outcome"] == "agent_failed"
    out["totals"] = dict(sorted(tot.items()))
    out["v3.1_fidelity_all"] = all(w["v3.1_fidelity"] for w in out["windows"].values())
    after = {p.name: sha(p) for p in files}
    out["records_unchanged"] = before == after
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "phase0-replay-summary.json").write_text(json.dumps(out, indent=1, sort_keys=True), encoding="utf-8")
    print(json.dumps({"records_unchanged": out["records_unchanged"], "v3.1_fidelity_all": out["v3.1_fidelity_all"],
                      "totals": out["totals"], "static": out["static"]["totals"]}, indent=1))
    return 0 if out["records_unchanged"] else 1


if __name__ == "__main__":
    sys.exit(main())
