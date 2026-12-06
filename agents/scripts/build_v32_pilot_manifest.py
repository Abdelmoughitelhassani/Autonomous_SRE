"""Build the Metrics v3.2 pilot manifest from the v3.1 r2 pilot manifest (read-only), DISABLED.

    PYTHONPATH=agents python agents/scripts/build_v32_pilot_manifest.py \
        --source agents/campaign/experiments/manifest.metrics-v31-pilot-2026-12-r2.json \
        --image-digest sha256:<candidate pilot image id> \
        --runtime-fingerprint <sha256 printed by: docker run --rm --network none --entrypoint python \
                               autonomous-sre/agent-orchestrator-pilot@sha256:<id> -m sre_campaign.integrity> \
        --out agents/campaign/experiments/manifest.metrics-v32-pilot-2026-12.json

Identical to r2 (same dataset and 11 windows, model and request parameters, pricing, D budget, scenario timeouts,
absolute cap 0.5225 EUR reserve included, internal budget 0.418 EUR) except: a new campaign id (hence its OWN ledger
path ``<dataset>/llm/metrics-v32-pilot-2026-12/budget.sqlite3``, never r2's), ``enabled: false`` (forced), Metrics
profile ``v3.2``, and the runtime identity: ``image_digest`` (checked on the host by scripts/verify_pilot_image.py)
and ``runtime_fingerprint`` (checked by the campaign process itself before any ledger or provider request), both
inside the approval hash, so an approval binds the image.  Never overwrites a file; never writes the source;
creates no ledger.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from sre_campaign.plan import MIN_RESERVE_SHARE, load_manifest, load_pricing, plan

PILOT_ID_V32 = "metrics-v32-pilot-2026-12"
ABSOLUTE_CAP_EUR = 0.5225
IMAGE = "autonomous-sre/agent-orchestrator-pilot"


def v32_manifest(src, pricing, image_digest: str, runtime_fingerprint: str):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest):
        raise ValueError("image digest must be sha256:<64 hex>")
    if not re.fullmatch(r"[0-9a-f]{64}", runtime_fingerprint):
        raise ValueError("runtime fingerprint must be 64 hex")
    if src.budget.cap_eur != ABSOLUTE_CAP_EUR:
        raise ValueError(f"source cap {src.budget.cap_eur} != {ABSOLUTE_CAP_EUR}: refusing to change a cap")
    data = json.loads(src.model_dump_json())
    data.update(
        campaign_id=PILOT_ID_V32, enabled=False, metrics_dynamic_profile="v3.2", image_digest=image_digest,
        runtime_fingerprint=runtime_fingerprint,
        purpose=("PROPOSED (not approved) Metrics v3.2 pilot: mode D only on the same 11 windows as "
                 f"{src.campaign_id} (8 incidents + 3 controls), same model, request parameters, pricing and D "
                 f"budget; absolute spending cap {ABSOLUTE_CAP_EUR} EUR reserve included (guard admits at most "
                 f"{round(ABSOLUTE_CAP_EUR * (1 - MIN_RESERVE_SHARE), 6)} EUR). Runs ONLY on image "
                 f"{IMAGE}@{image_digest} (Metrics agent 0.3.2). Own ledger; no link to the r2 ledger."))
    m = type(src).model_validate(data)
    worst = plan(m, pricing)["total"]["worst_case_eur"]
    if worst > m.budget.internal_eur:
        raise ValueError(f"planned worst case {worst} EUR does not fit the internal budget {m.budget.internal_eur}")
    return m


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", type=Path, required=True)
    ap.add_argument("--image-digest", required=True)
    ap.add_argument("--runtime-fingerprint", required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.out.exists():
        print(f"refusing to overwrite {a.out}", file=sys.stderr)
        return 2
    src = load_manifest(a.source)
    pricing, _ = load_pricing((a.source.parent / src.pricing_file).resolve(), allow_unverified=True)
    m = v32_manifest(src, pricing, a.image_digest, a.runtime_fingerprint)
    a.out.write_text(json.dumps(json.loads(m.model_dump_json()), indent=1) + "\n", encoding="utf-8")
    p = plan(m, pricing)
    print(json.dumps({"written": str(a.out), "approval_sha256_disabled": m.sha256(),
                      "approval_sha256_if_enabled": m.model_copy(update={"enabled": True}).sha256(),
                      "worst_case_eur": p["total"]["worst_case_eur"], "internal_eur": m.budget.internal_eur,
                      "cap_eur": m.budget.cap_eur, "investigations": p["total"]["investigations"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
