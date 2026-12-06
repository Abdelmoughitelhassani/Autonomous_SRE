"""Build the versioned experiment profiles of the before/after comparison from the reference manifest (read-only).

    PYTHONPATH=agents python agents/scripts/build_experiment_manifests.py \
        --reference agents/campaign/manifest.dynamic-compare-2026-12.json --out-dir agents/campaign/experiments

Two experiments, never mixed:

* **Experiment 1 - equal budgets** (``manifest.dynamic-equal-budget-2026-12.json``, new campaign id, own ledger):
  Metrics v3 (mode D) runs with EXACTLY the Metrics v2 budget of mode A, Logs v2 (mode E) with EXACTLY the Logs v1
  budget of mode B (LLM calls, tool calls, input / output tokens, tokens per call, wall clock, timeouts, retries,
  policy limits).  Same windows, neutral inputs, model, request parameters, timeouts and scorer.  The difference
  A vs D (B vs E) is then the architecture, not the budget.  It is run at the HISTORICAL (lower) level: raising
  A / B to the dynamic budgets would loosen the old agents' validated production limits, which the manifest
  validator forbids (protected; not changed).
* **Experiment 2 - native budgets**: the reference manifest itself, unchanged (same file, same hash).  It measures
  what each configuration achieves as shipped; it does NOT isolate the effect of the architecture.

Everything is derived from the reference (nothing typed by hand); both manifests stay ``enabled: false``; an
existing output file is never overwritten.  No network, no LLM.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from sre_campaign.plan import CampaignManifest, load_manifest, load_pricing, plan

EQUAL_ID = "dynamic-equal-budget-2026-12"
EQUAL_FILE = "manifest.dynamic-equal-budget-2026-12.json"
REGISTRY_FILE = "experiments.json"
PROFILE_VERSION = "1"


def equal_budget_manifest(ref: CampaignManifest) -> CampaignManifest:
    data = json.loads(ref.model_dump_json())
    data.update(
        campaign_id=EQUAL_ID, enabled=False,
        purpose=("PROPOSED (not approved) experiment 1 - EQUAL BUDGETS: Metrics v2 (A) vs Metrics v3 dynamic (D) and "
                 "Logs v1 (B) vs Logs v2 dynamic (E), where D runs with exactly A's budget and E with exactly B's "
                 f"budget; every other setting identical to {ref.campaign_id}. Isolates the architecture from the "
                 "budget. 44 single-agent investigations."),
        pricing_file=f"../{ref.pricing_file}",
        metrics_dynamic_budget=data["metrics_budget"], logs_dynamic_budget=data["logs_budget"])
    return CampaignManifest.model_validate(data)


def file_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reference", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    a = ap.parse_args(argv)
    ref = load_manifest(a.reference)
    eq = equal_budget_manifest(ref)
    assert ref.metrics_dynamic_budget and ref.logs_dynamic_budget and eq.metrics_dynamic_budget \
        and eq.logs_dynamic_budget, "the reference must plan modes D and E"
    a.out_dir.mkdir(parents=True, exist_ok=True)
    eq_path, reg_path = a.out_dir / EQUAL_FILE, a.out_dir / REGISTRY_FILE
    for p in (eq_path, reg_path):
        if p.exists():
            print(f"refusing to overwrite {p}", file=sys.stderr)
            return 2
    eq_path.write_text(json.dumps(json.loads(eq.model_dump_json()), indent=1) + "\n", encoding="utf-8")
    pricing, _ = load_pricing((a.reference.parent / ref.pricing_file).resolve(), allow_unverified=True)
    plans = {"exp1": plan(eq, pricing), "exp2": plan(ref, pricing)}
    rel_ref = Path("..") / a.reference.name
    registry = {
        "profile_version": PROFILE_VERSION,
        "generated_by": "scripts/build_experiment_manifests.py",
        "status": "PROPOSED - not approved, not run; each experiment needs its own explicit authorisation",
        "shared_conditions": {
            "dataset": ref.dataset, "windows": "W01-W11 (8 incidents + 3 no-incident controls)",
            "model": ref.provider.model_dump(), "pricing_file": ref.pricing_file,
            "scenario_timeouts_s": sorted({s.investigation_timeout_s for s in ref.scenarios}),
            "repetitions": "1 per window and mode (A, B, D, E); C not run",
            "scorer": "sre_campaign.scoring (SCORER_VERSION 2) + sre_campaign.compare (paired analysis)",
            "agent_input": "neutral IncidentInput of the window only (no scenario, no ground truth)"},
        "experiments": {
            "exp1-equal-budget": {
                "manifest": EQUAL_FILE, "campaign_id": eq.campaign_id, "approval_sha256": eq.sha256(),
                "file_sha256": file_sha(eq_path),
                "question": "At the SAME budget, does the dynamic architecture investigate better than the old one?",
                "comparisons": [["A", "D"], ["B", "E"]],
                "budgets": {"A": eq.metrics_budget.model_dump(), "D": eq.metrics_dynamic_budget.model_dump(),
                            "B": eq.logs_budget.model_dump(), "E": eq.logs_dynamic_budget.model_dump()},
                "isolates": "architecture (prompts, tools, journal, verification), budget held equal",
                "worst_case_eur": plans["exp1"]["total"]["worst_case_eur"],
                "limits": [("the dynamic agents were designed for larger budgets: at 8 calls (Metrics) their "
                            "journal and verification steps compete with data calls - this is part of what is measured"),
                           ("the attempts structure is the same for both members of a pair (Metrics: 2 full runs; "
                            "Logs: 1 run + 1 repair at 50 %)")]},
            "exp2-native-budgets": {
                "manifest": str(rel_ref), "campaign_id": ref.campaign_id, "approval_sha256": ref.sha256(),
                "file_sha256": file_sha(a.reference),
                "question": "What does each configuration achieve with its own budget, as shipped?",
                "comparisons": [["A", "D"], ["B", "E"]],
                "budgets": {"A": ref.metrics_budget.model_dump(), "D": ref.metrics_dynamic_budget.model_dump(),
                            "B": ref.logs_budget.model_dump(), "E": ref.logs_dynamic_budget.model_dump()},
                "isolates": "NOTHING: architecture and budget change together (practical outcome only)",
                "worst_case_eur": plans["exp2"]["total"]["worst_case_eur"]}},
        "reading_rules": [
            "exp2 differences are never reported as an effect of the architecture",
            "an inconclusive or incomplete investigation is never a success",
            "controls are analysed separately from incidents",
            ("1 run x 8 incidents: per-window paired results, discordant pairs and exact tests are reported; no "
             "superiority is claimed without significance, and significance at n=8 needs >= 6/6 discordant pairs"),
            ("if both experiments run, A and B run twice on every window (exp1 and exp2): their A-vs-A disagreement "
             "measures run-to-run noise, the floor any A-vs-D difference must exceed")]}
    reg_path.write_text(json.dumps(registry, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({"written": [str(eq_path), str(reg_path)],
                      "worst_case_eur": {k: v["total"]["worst_case_eur"] for k, v in plans.items()}}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
