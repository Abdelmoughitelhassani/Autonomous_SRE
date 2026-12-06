"""Real-LLM campaign CLI.  Nothing here calls a provider except ``run`` once every gate holds.

    python -m sre_campaign.cli dry-run        --manifest M [--eval-data DIR]
    python -m sre_campaign.cli run            --manifest M [--eval-data DIR]           (gated, paid)
    python -m sre_campaign.cli score          --manifest M [--eval-data DIR]           (evaluator, after runs)
    python -m sre_campaign.cli budget-status  --manifest M [--eval-data DIR]
    python -m sre_campaign.cli budget-reconcile --manifest M                              (lists what blocks the guard)
    python -m sre_campaign.cli budget-resolve --manifest M --reservation ID --operator NAME --note TEXT
                                              [--input-tokens N --output-tokens N] [--premium-tier]
                                                                      (audited reconciliation of uncertain / orphaned)
    python -m sre_campaign.cli budget-release-unsent --manifest M --reservation ID --operator NAME --note TEXT
                                              (audited release of an orphan that never reached "sending")

The API key is read from ``LLM_API_KEY`` (environment only) by ``run``; it is never printed or written.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from pydantic import SecretStr

from sre_agents.llm.budget import SCHEMA_VERSION, BudgetConfigMismatch, CampaignBudget, PricingTable, read_ledger

from .plan import MIN_RESERVE_SHARE, CampaignManifest, load_manifest, load_pricing, plan
from .runner import APPROVAL_ENV, CampaignRefused, Deps, gates, run_campaign

AGENTS_DIR = Path(__file__).resolve().parents[1]
DEFAULT_EVAL_DATA = AGENTS_DIR / "eval-data"


def paths(m: CampaignManifest, manifest_path: Path, eval_data: Path) -> dict[str, Path]:
    dataset = eval_data / m.dataset
    out = dataset / "llm" / m.campaign_id
    return {"dataset": dataset, "out": out, "ledger": out / "budget.sqlite3",
            "pricing": (manifest_path.parent / m.pricing_file).resolve()}


def open_budget(m: CampaignManifest, pricing: PricingTable, ledger: Path) -> CampaignBudget:
    """The campaign's guard, bound to this exact manifest (hash), model, budget, cap, rate and pricing."""
    return CampaignBudget(ledger, campaign_id=m.campaign_id, budget_eur=m.budget.internal_eur,
                          eur_per_usd=m.budget.eur_per_usd, pricing=pricing, input_safety=m.budget.input_safety,
                          cap_eur=m.budget.cap_eur, manifest_sha256=m.sha256(), model=m.provider.model,
                          min_reserve_share=MIN_RESERVE_SHARE)


def dry_run(manifest_path: Path, eval_data: Path) -> dict:
    """Everything the campaign would do and cost.  Reads files only: no provider, no network, no ledger write."""
    m = load_manifest(manifest_path)
    p = paths(m, manifest_path, eval_data)
    table, raw = load_pricing(p["pricing"], allow_unverified=True)
    entry = raw["models"].get(m.provider.model, {})
    verified = entry.get("verified") is True
    pl = plan(m, table)
    ledger = None
    if p["ledger"].is_file():          # an existing campaign ledger is reported read-only, never created or written
        ledger = read_ledger(p["ledger"])
        ledger["bound_to_this_manifest"] = (ledger["schema_version"] == SCHEMA_VERSION
                                            and ledger["manifest_sha256"] == m.sha256())
    reasons = gates(m, provider_name=os.environ.get("LLM_PROVIDER", "offline"),
                    api_key_present=bool(os.environ.get("LLM_API_KEY")), budget=None, dataset_dir=p["dataset"],
                    pricing_verified=verified)
    if not pl["fits_internal_budget"]:
        reasons.append("the planned worst case exceeds the internal budget")
    return {
        "campaign_id": m.campaign_id, "manifest_sha256": m.sha256(), "enabled": m.enabled,
        "model": {**m.provider.model_dump(), "pricing_usd_per_mtok": {k: entry.get(k) for k in
                                                                     ("input_usd_per_mtok", "output_usd_per_mtok")},
                  "ledger_charged_usd_per_mtok": {"input": table.price(m.provider.model).input_usd_per_mtok,
                                                  "output": table.price(m.provider.model).output_usd_per_mtok},
                  "pricing_verified": verified, "pricing_source": entry.get("source"),
                  "pricing_checked_on": entry.get("verified_on")},
        "budget": {"authorised_cap_eur": m.budget.cap_eur, "internal_budget_eur": m.budget.internal_eur,
                   "safety_reserve_eur": m.budget.reserve_eur, "eur_per_usd_used": m.budget.eur_per_usd,
                   "prompt_estimate_safety_factor": m.budget.input_safety},
        "guard": {"ledger_schema": SCHEMA_VERSION, "reservation": "guaranteed bound per request: prompt bytes + "
                  "framing allowances, max_completion_tokens, highest input-side rate, long-context rates above "
                  "272K, x2 premium tier", "admission": "committed + reservation <= internal budget (atomic)",
                  "crash_recovery": "orphaned requests block until reconciled (budget-reconcile)",
                  "ledger_bound_to": ["campaign_id", "manifest_sha256", "model", "budget", "cap", "eur_per_usd",
                                      "input_safety", "max_tier_factor", "pricing_fingerprint"]},
        "agent_budgets": {"metrics": m.metrics_budget.model_dump(), "logs": m.logs_budget.model_dump(),
                          **{k: b.model_dump() for k, b in (("metrics_dynamic", m.metrics_dynamic_budget),
                                                            ("logs_dynamic", m.logs_dynamic_budget)) if b is not None}},
        "scenarios": [{"scenario_id": s.scenario_id, "kind": s.kind, "windows": s.windows,
                       "repetitions": s.repetitions, "timeout_s": s.investigation_timeout_s,
                       "expected_signals": len(s.expected_signals)} for s in m.scenarios],
        "per_mode_worst_case": pl["per_mode"], "plan": pl["scenarios"], "totals": pl["total"],
        "planned_worst_case_eur": pl["total"]["worst_case_eur"],
        "margin_to_internal_budget_eur": round(m.budget.internal_eur - pl["total"]["worst_case_eur"], 6),
        "paths": {k: str(v) for k, v in p.items()}, "existing_ledger": ledger,
        "eligible_to_start": not reasons, "not_eligible_because": reasons,
    }


def _print(obj) -> None:
    print(json.dumps(obj, indent=1, default=str))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sre_campaign")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("dry-run", "run", "score", "budget-status", "budget-reconcile", "budget-resolve",
                 "budget-release-unsent"):
        s = sub.add_parser(name)
        s.add_argument("--manifest", type=Path, required=True)
        s.add_argument("--eval-data", type=Path, default=DEFAULT_EVAL_DATA)
        if name in ("budget-resolve", "budget-release-unsent"):
            s.add_argument("--reservation", required=True)
            s.add_argument("--operator", required=True)
            s.add_argument("--note", required=True)
        if name == "budget-resolve":
            s.add_argument("--input-tokens", type=int)
            s.add_argument("--output-tokens", type=int)
            s.add_argument("--premium-tier", action="store_true")
    a = ap.parse_args(argv)

    if a.cmd == "dry-run":
        _print(dry_run(a.manifest, a.eval_data))
        return 0

    m = load_manifest(a.manifest)
    p = paths(m, a.manifest, a.eval_data)
    if a.cmd == "score":
        from .scoring import score_campaign
        _print(score_campaign(m, p["out"], a.eval_data))
        return 0
    pricing, _ = load_pricing(p["pricing"])                 # verified prices only from here on
    if a.cmd.startswith("budget-"):
        if not p["ledger"].is_file():
            print("no ledger yet (the campaign never ran)")
            return 0
        try:
            budget = open_budget(m, pricing, p["ledger"])
        except BudgetConfigMismatch as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            _print(read_ledger(p["ledger"]))                  # read-only view; nothing is written
            return 2
        if a.cmd == "budget-reconcile":
            _print({"pending": budget.pending_reconciliation(), "summary": budget.summary()})
            return 0
        if a.cmd == "budget-resolve":
            charged = budget.resolve_uncertain(a.reservation, operator=a.operator, input_tokens=a.input_tokens,
                                               output_tokens=a.output_tokens, note=a.note,
                                               premium_tier=a.premium_tier)
            print(f"reconciled: charged {charged / 1e6:.6f} EUR")
        if a.cmd == "budget-release-unsent":
            budget.release_unsent(a.reservation, operator=a.operator, note=a.note)
            print("released: the request provably never left the process")
        budget.check_orphans()
        _print(budget.summary())
        return 0

    # --- run: paid, gated ----------------------------------------------------------------------------------------
    from sre_agents.llm.openai_compat import OpenAICompatProvider
    from sre_agents.tools.loki.client import LokiReadClient
    from sre_agents.tools.prometheus.client import PrometheusReadClient

    provider = os.environ.get("LLM_PROVIDER", "offline")
    key = os.environ.get("LLM_API_KEY", "")
    # Every gate that needs no ledger is checked FIRST: a refused run must not create the ledger (it would be bound
    # to the hash of a not-yet-approved manifest and refuse the approved one later).
    reasons = gates(m, provider_name=provider, api_key_present=bool(key), budget=None, dataset_dir=p["dataset"],
                    pricing_verified=True)
    if reasons:
        print("REFUSED: " + "; ".join(reasons), file=sys.stderr)
        return 2
    try:
        budget = open_budget(m, pricing, p["ledger"]) if (p["dataset"] / "inputs").is_dir() else None
    except BudgetConfigMismatch as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    reasons = gates(m, provider_name=provider, api_key_present=bool(key), budget=budget, dataset_dir=p["dataset"],
                    pricing_verified=True)
    if reasons or budget is None:
        print("REFUSED: " + "; ".join(reasons or ["no windows"]), file=sys.stderr)
        return 2
    secret = SecretStr(key)
    del key
    deps = Deps(
        llm_factory=lambda agent: OpenAICompatProvider(m.provider.base_url, secret, m.provider.model,
                                                       temperature=m.provider.temperature,
                                                       reasoning_effort=m.provider.reasoning_effort,
                                                       max_tokens_param=m.provider.max_tokens_param,
                                                       service_tier=m.provider.service_tier),
        provider_name=provider,
        prometheus=lambda: PrometheusReadClient(os.environ.get("CAMPAIGN_PROMETHEUS_URL", "http://prometheus:9090")),
        loki=lambda: LokiReadClient(os.environ.get("CAMPAIGN_LOKI_URL", "http://loki:3100")),
        budget=budget)
    try:
        result = asyncio.run(run_campaign(m, p["dataset"], p["out"], deps, execute=True, gate_reasons=reasons))
    except CampaignRefused as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    _print(result)
    return 0 if result["stopped"] is None else 3


if __name__ == "__main__":
    sys.exit(main())


__all__ = ["APPROVAL_ENV", "dry_run", "main"]
