"""Build the Metrics v3.1 pilot manifest from the Experiment 1 manifest (read-only), DISABLED.

    PYTHONPATH=agents python agents/scripts/build_v31_pilot_manifest.py \
        --source agents/campaign/experiments/manifest.dynamic-equal-budget-2026-12.json \
        --out agents/campaign/experiments/manifest.metrics-v31-pilot-2026-12.json

Identical to Experiment 1 (same dataset and windows, model, request parameters, pricing, scenario timeouts, D budget
= A budget) except: new campaign id (its own ledger), mode D ONLY (A, B, C, E: 0 repetitions), Metrics profile
``v3.1``, and the spending limits.  Never overwrites a file.

* ``--revision 1`` (2026-12-03, superseded, kept for reproducibility): internal = planned worst case (0.5225 EUR), cap
  = internal / 0.8 (0.6532 EUR): the 20 % reserve was ABOVE the announced limit.
* ``--revision 2`` (2026-12-04): the announced limit is the ABSOLUTE cap, reserve included: cap = 0.5225 EUR,
  internal (what the guard may ever admit) = cap x (1 - 20 %) = 0.418 EUR; the planned worst case must fit the
  internal budget (v3.1 prices its second attempt as a repair at 50 % of the run budget).
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

from sre_campaign.plan import MIN_RESERVE_SHARE, CampaignManifest, load_manifest, load_pricing, plan

PILOT_ID = "metrics-v31-pilot-2026-12"
PILOT_ID_R2 = "metrics-v31-pilot-2026-12-r2"
PILOT_ABSOLUTE_CAP_EUR = 0.5225            # the announced maximum of the pilot, reserve included (revision 2)


def pilot_manifest_r2(src: CampaignManifest, pricing) -> CampaignManifest:
    m1 = pilot_manifest(src, pricing)
    data = json.loads(m1.model_dump_json())
    internal = round(PILOT_ABSOLUTE_CAP_EUR * (1 - MIN_RESERVE_SHARE), 6)
    data.update(campaign_id=PILOT_ID_R2,
                purpose=data["purpose"].replace("strict spending limit = planned worst case",
                                                f"absolute spending cap {PILOT_ABSOLUTE_CAP_EUR} EUR reserve included "
                                                f"(guard admits at most {internal} EUR)"))
    data["budget"].update(cap_eur=PILOT_ABSOLUTE_CAP_EUR, internal_eur=internal)
    m = CampaignManifest.model_validate(data)
    worst = plan(m, pricing)["total"]["worst_case_eur"]
    if worst > internal:
        raise ValueError(f"the planned worst case {worst} EUR does not fit the internal budget {internal} EUR")
    return m


def pilot_manifest(src: CampaignManifest, pricing) -> CampaignManifest:
    data = json.loads(src.model_dump_json())
    for s in data["scenarios"]:
        s["repetitions"] = {"A": 0, "B": 0, "C": 0, "D": 1, "E": 0}
    data.update(campaign_id=PILOT_ID, enabled=False, metrics_dynamic_profile="v3.1",
                purpose=("PROPOSED (not approved) Metrics v3.1 pilot: mode D only on the 11 windows of "
                         f"{src.campaign_id} (8 incidents + 3 controls), D budget = Experiment 1 D budget = A budget; "
                         "strict spending limit = planned worst case. 11 single-agent investigations."))
    draft = CampaignManifest.model_validate(data)
    worst = plan(draft, pricing)["total"]["worst_case_eur"]
    cap = math.ceil(worst / (1 - MIN_RESERVE_SHARE) * 1e4) / 1e4      # schema reserve, rounded UP to 0.0001 EUR
    data["budget"].update(internal_eur=worst, cap_eur=cap)
    return CampaignManifest.model_validate(data)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--revision", type=int, choices=(1, 2), default=2)
    a = ap.parse_args(argv)
    if a.out.exists():
        print(f"refusing to overwrite {a.out}", file=sys.stderr)
        return 2
    src = load_manifest(a.source)
    pricing, _ = load_pricing((a.source.parent / src.pricing_file).resolve(), allow_unverified=True)
    m = pilot_manifest(src, pricing) if a.revision == 1 else pilot_manifest_r2(src, pricing)
    a.out.write_text(json.dumps(json.loads(m.model_dump_json()), indent=1) + "\n", encoding="utf-8")
    p = plan(m, pricing)
    print(json.dumps({"written": str(a.out), "approval_sha256_disabled": m.sha256(),
                      "approval_sha256_if_enabled": m.model_copy(update={"enabled": True}).sha256(),
                      "worst_case_eur": p["total"]["worst_case_eur"], "internal_eur": m.budget.internal_eur,
                      "cap_eur": m.budget.cap_eur, "investigations": p["total"]["investigations"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
