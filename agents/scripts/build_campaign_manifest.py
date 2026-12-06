"""Build the real-LLM campaign manifest from the simulator's own catalogue (read-only).  No network, no LLM.

    PYTHONPATH=agents python scripts/build_campaign_manifest.py --simulator-dir sandbox/simulator \
        --out agents/campaign/manifest.openai-2026-12.json

    # GPT-6 Luna (reasoning model, Chat Completions + tools => reasoning_effort none), a 3-window pilot:
    ... --profile gpt-6-luna --campaign-id pilot-gpt6-luna-2026-12 --dataset campaigns/pilot-gpt6-luna-2026-12 \
        --scenarios db_pool_exhaustion,payment_provider_outage --control-windows 1 --reps A=1,B=1,C=0 \
        --cap-eur 2.0 --internal-eur 1.6 --out agents/campaign/manifest.pilot-gpt6-luna-2026-12.json

Scenario ids, names, descriptions, expected signals and root causes are copied from ``SCENARIOS`` (nothing is
typed by hand); the catalogue's sha256 is recorded.  Agent budgets are the production code defaults (never
loosened).  The manifest is created with ``enabled: false``.  An existing file is never overwritten.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from sre_agents.agents.logs_analysis.agent import DEFAULT_BUDGET as LOGS_BUDGET
from sre_campaign.plan import CampaignManifest, metrics_reference_budget

# Window lengths of the existing campaign driver (scripts/run_full_campaign.py plan, full-2026-11-25b):
# 300 s, except the payment provider outage (600 s: its rate alerts need 5 minutes).
WINDOW_S = {"payment_provider_outage": 600}
INCIDENT_REPS = {"A": 1, "B": 1, "C": 2}
CONTROL_REPS = {"A": 1, "B": 1, "C": 1}
TIMEOUT_S = 900.0    # Metrics 2 x 120 s and Logs 240 s + 120 s run concurrently in mode C, plus margin
# Request shape per model family (see sre_agents/llm/openai_compat.py and sre_campaign/plan.ProviderConfig).
PROVIDER_PROFILES = {
    "gpt-4.1-mini": {"model": "gpt-4.1-mini", "temperature": 0.0, "final_output_mode": "tool"},
    # OpenAI docs (2026-12-03): Chat Completions function calling only with reasoning_effort "none";
    # max_tokens is deprecated for reasoning models; temperature support not documented -> not sent.
    "gpt-6-luna": {"model": "gpt-6-luna", "temperature": None, "final_output_mode": "tool",
                   "reasoning_effort": "none", "max_tokens_param": "max_completion_tokens",
                   "service_tier": "default"},
}

PRICING_FILES = {"gpt-4.1-mini": "pricing.openai.json", "gpt-6-luna": "pricing.gpt6-luna.json"}

def _dynamic_budgets() -> dict:
    from sre_agents.agents.logs_analysis.agent import DYNAMIC_BUDGET as LOGS_DYNAMIC
    from sre_agents.agents.metrics_analysis.agent import DYNAMIC_BUDGET as METRICS_DYNAMIC
    return {"metrics_dynamic_budget": METRICS_DYNAMIC.model_dump(), "logs_dynamic_budget": LOGS_DYNAMIC.model_dump()}


def parse_reps(text: str) -> dict[str, int]:
    out = {}
    for part in text.split(","):
        k, v = part.split("=")
        out[k.strip()] = int(v)
    return out


def load_catalog(simulator_dir: Path):
    """``SCENARIOS`` of the simulator package (``<simulator_dir>/app/catalog.py``), imported read-only."""
    sys.path.insert(0, str(simulator_dir))
    from app.catalog import SCENARIOS    # noqa: E402 - the simulator package, by path
    return SCENARIOS


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--simulator-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--campaign-id", default="openai-2026-12")
    ap.add_argument("--dataset", default="campaigns/openai-2026-12")
    ap.add_argument("--profile", choices=sorted(PROVIDER_PROFILES), default="gpt-4.1-mini")
    ap.add_argument("--scenarios", default="", help="comma-separated subset of the catalogue (default: all)")
    ap.add_argument("--control-windows", type=int, default=2)
    ap.add_argument("--reps", type=parse_reps, default=None, help="e.g. A=1,B=1,C=0 (incidents and controls)")
    ap.add_argument("--cap-eur", type=float, default=10.0)
    ap.add_argument("--internal-eur", type=float, default=7.5)
    ap.add_argument("--purpose", default="")
    ap.add_argument("--dynamic-budgets", action="store_true",
                    help="add the dynamic agents' default budgets (modes D = Metrics v3, E = Logs v2)")
    a = ap.parse_args(argv)
    if a.out.exists():
        print(f"refusing to overwrite {a.out}", file=sys.stderr)
        return 2
    scenarios = load_catalog(a.simulator_dir)
    if a.scenarios:
        wanted = [x.strip() for x in a.scenarios.split(",") if x.strip()]
        unknown = set(wanted) - {s.scenario_id for s in scenarios}
        if unknown:
            print(f"not in the simulator catalogue: {sorted(unknown)}", file=sys.stderr)
            return 2
        scenarios = [s for s in scenarios if s.scenario_id in wanted]
    incident_reps = a.reps or INCIDENT_REPS
    control_reps = a.reps or CONTROL_REPS
    catalog = a.simulator_dir / "app" / "catalog.py"
    entries = [{
        "scenario_id": s.scenario_id, "kind": "incident", "name": s.name, "description": s.description,
        "expected_signals": [{"signal": x.signal, "description": x.description} for x in s.expected_symptoms],
        "root_cause": s.ground_truth.root_cause, "windows": 1, "window_s": WINDOW_S.get(s.scenario_id, 300),
        "repetitions": incident_reps, "investigation_timeout_s": TIMEOUT_S} for s in scenarios]
    if a.control_windows:
        entries.append({"scenario_id": "control", "kind": "control", "name": "No-incident control window",
                        "description": "Steady traffic, no scenario active (one before and one after the incidents)."
                        if a.control_windows == 2 else "Steady traffic, no scenario active.",
                        "expected_signals": [], "root_cause": None, "windows": a.control_windows, "window_s": 300,
                        "repetitions": control_reps, "investigation_timeout_s": TIMEOUT_S})
    manifest = CampaignManifest.model_validate({
        "campaign_id": a.campaign_id, "enabled": False,
        "purpose": a.purpose or (
                   "First real-LLM (OpenAI) campaign of the Metrics and Logs agents on the 8 simulator scenarios "
                   "and 2 no-incident controls; modes A (Metrics), B (Logs), C (both, compared)."),
        "dataset": a.dataset,
        "provider": PROVIDER_PROFILES[a.profile],
        "budget": {"cap_eur": a.cap_eur, "internal_eur": a.internal_eur, "eur_per_usd": 1.0, "input_safety": 1.25},
        "pricing_file": PRICING_FILES[a.profile], "metrics_profile": "v2",
        "metrics_budget": metrics_reference_budget().model_dump(), "logs_budget": LOGS_BUDGET.model_dump(),
        **(_dynamic_budgets() if a.dynamic_budgets else {}),
        "catalog_sha256": hashlib.sha256(catalog.read_bytes()).hexdigest(), "scenarios": entries})
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(manifest.model_dump_json(indent=1) + "\n", encoding="utf-8")
    print(f"{a.out}: {len(entries)} entries, sha256 {manifest.sha256()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
