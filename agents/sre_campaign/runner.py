"""Campaign runner: investigate already-recorded incident windows with a real LLM, behind the budget guard.

The campaign has two phases:

1. **Windows** (free, no LLM): ``scripts/run_full_campaign.py run`` injects the scenarios one at a time through the
   simulator's CLI, then ``build-windows`` writes neutral inputs ``inputs/Wxx.json`` (same title for every window,
   no scenario) and evaluator-only labels.  This runner never talks to the simulator.
2. **Investigations** (paid, this module): for each window, the existing agents investigate the recorded window
   on the live Prometheus / Loki (historical queries), with ``BudgetedLLM`` around the provider:
   * mode A - Metrics Analysis alone (the existing LangGraph workflow, ``run_investigation``);
   * mode B - Logs Analysis alone (``run_logs_investigation``);
   * mode C - both agents, concurrently and independently, on the same window and one shared evidence ledger
     (provenance tells which agent obtained what); their claims are then COMPARED.  This is a side-by-side
     comparison, not a multi-agent workflow: no agent sees the other's output, nothing is correlated or decided.

The scenario label of a window (``inputs/Wxx.scenario``) only selects the entry's modes and repetitions; it is
never put into anything an agent receives, and every transcript is leak-checked.  Ground truth is read by the
scorer only, after the investigations (``scoring.py``).

``run_campaign(..., execute=True)`` refuses to start unless every gate holds (see ``gates``).
"""

from __future__ import annotations

import asyncio
import json
import os
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sre_agents.agents.logs_analysis import LogsAnalysisAgent, run_logs_investigation
from sre_agents.agents.logs_analysis.claims import claims_from_logs
from sre_agents.agents.metrics_analysis import MetricsAnalysisAgent
from sre_agents.agents.metrics_analysis.claims import claims_from_metrics
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.claims import ClaimSet
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.base import LLMProvider
from sre_agents.llm.budget import BudgetedLLM, CampaignBudget
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.base import LokiSource, ObservabilitySources, PrometheusSource, ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.client import LokiReadClient
from sre_agents.tools.loki.evidence import LokiEvidenceCollector
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import PrometheusEvidenceCollector
from sre_agents.tools.prometheus.tools import build_registry
from sre_agents.workflow.graph import run_investigation

from .integrity import runtime_mismatch
from .leak import leak_check
from .plan import CampaignManifest, Mode, ScenarioEntry, mode_worst_case

APPROVAL_ENV = "SRE_CAMPAIGN_APPROVED"
# scripts/run_full_campaign.py build-windows labels a no-injection window "none"; the manifest calls it "control".
LABEL_ALIASES = {"none": "control"}
DIRECTIONAL = ("increase", "decrease")


class CampaignRefused(RuntimeError):
    pass


@dataclass
class Deps:
    """Everything with I/O, injectable (tests use fakes and mocked provider responses)."""

    llm_factory: Callable[[str], LLMProvider]             # agent name -> a NEW inner provider for that run
    provider_name: str                                     # "openai_compat" for a real campaign
    prometheus: Callable[[], PrometheusReadClient]
    loki: Callable[[], LokiReadClient]
    budget: CampaignBudget
    collector_limits: dict[str, int] | None = None


# --- one investigation ------------------------------------------------------------------------------------------
def billing_key(iid: str, agent: str) -> str:
    """Spending is keyed per (investigation, agent): each agent's cap is its own, even in mode C."""
    return f"{iid}/{agent}"


def _claims_view(cs: ClaimSet | None) -> dict[str, Any] | None:
    return cs.model_dump(mode="json") if cs is not None else None


async def _metrics(m: CampaignManifest, deps: Deps, inc: IncidentInput, ledger: EvidenceLedger, iid: str,
                   cap: float, *, dynamic: bool = False) -> dict[str, Any]:
    llm = BudgetedLLM(deps.llm_factory("metrics_analysis"), deps.budget, agent="metrics_analysis",
                      investigation_id=billing_key(iid, "metrics_analysis"), investigation_cap_eur=cap)
    client = deps.prometheus()
    lim = deps.collector_limits or {}
    collector = PrometheusEvidenceCollector(client, max_series=lim.get("max_series", 50),
                                            max_points=lim.get("max_points", 240), min_step_s=lim.get("min_step_s", 15))
    ctx = ToolContext(window=inc.effective_window(), ledger=ledger,
                      sources=ObservabilitySources(prometheus=PrometheusSource(client, collector)))
    reg = build_registry(phase0=dynamic and m.metrics_dynamic_profile == "v3.2-p0")
    agent = MetricsAnalysisAgent(AgentRuntime(llm, reg, final_output_mode=m.provider.final_output_mode),
                                 m.metrics_dynamic_budget if dynamic else m.metrics_budget,
                                 profile=m.metrics_dynamic_profile if dynamic else m.metrics_profile)
    try:
        state = await run_investigation(agent, ctx, iid, inc, inc.effective_window())
    finally:
        await client.aclose()
        await llm.aclose()
    runs = state.get("agent_runs", [])
    claims = claims_from_metrics(state.get("findings"), ledger, state.get("validation"), agent=agent.spec.name,
                                 attempt=state.get("attempt"))
    return {"agent": agent.spec.name, "agent_version": agent.spec.version, "profile": agent.profile.name,
            "outcome": state.get("outcome"),
            "status": runs[-1].status if runs else None, "error": runs[-1].error if runs else None,
            "findings": state["findings"].model_dump(mode="json") if state.get("findings") else None,
            "validation": state["validation"].model_dump(mode="json") if state.get("validation") else None,
            "claims": _claims_view(claims), "runs": [r.model_dump(mode="json") for r in runs]}


async def _logs(m: CampaignManifest, deps: Deps, inc: IncidentInput, ledger: EvidenceLedger, iid: str,
                cap: float, *, dynamic: bool = False) -> dict[str, Any]:
    llm = BudgetedLLM(deps.llm_factory("logs_analysis"), deps.budget, agent="logs_analysis",
                      investigation_id=billing_key(iid, "logs_analysis"), investigation_cap_eur=cap)
    client = deps.loki()
    agent = LogsAnalysisAgent(AgentRuntime(llm, build_registry(), final_output_mode=m.provider.final_output_mode),
                              m.logs_dynamic_budget if dynamic else m.logs_budget, version="v2" if dynamic else "v1")
    ctx = ToolContext(window=inc.effective_window(), ledger=ledger, sources=ObservabilitySources(
        loki=LokiSource(client, LokiEvidenceCollector(client), agent.thresholds)))
    try:
        result, runs = await run_logs_investigation(agent, ctx, iid, inc, inc.effective_window())
    finally:
        await client.aclose()
        await llm.aclose()
    claims = claims_from_logs(result.output, ledger, result.validation, agent=agent.spec.name,
                              attempt=result.metadata.attempts if result.output is not None else None)
    return {"agent": agent.spec.name, "agent_version": agent.spec.version, "version": agent.version,
            "outcome": result.metadata.outcome, "status": result.metadata.status,
            "error": "; ".join(result.metadata.errors)[:500] or None,
            "findings": result.output.model_dump(mode="json") if result.output else None,
            "validation": result.validation.model_dump(mode="json") if result.validation else None,
            "metadata": result.metadata.model_dump(mode="json"), "claims": _claims_view(claims),
            "runs": [r.model_dump(mode="json") for r in runs]}


def compare_claims(metrics: dict | None, logs: dict | None) -> dict[str, Any]:
    """Mode C: what the two independent investigations agree on, per component (no correlation, no decision).

    Only claims that passed their agent's validator are compared; the others are counted as missing support."""
    def changed(agent: dict | None) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for c in ((agent or {}).get("claims") or {}).get("claims", []):
            if c["validation_status"] in ("passed", "passed_with_warnings") and c.get("component") \
                    and c.get("direction") in DIRECTIONAL:
                out.setdefault(c["component"], set()).add(c["direction"])
        return out

    def unsupported(agent: dict | None) -> int:
        cs = (agent or {}).get("claims") or {}
        return sum(c["validation_status"] == "failed" for c in cs.get("claims", [])) + len(cs.get("dropped", []))

    mc, lc = changed(metrics), changed(logs)
    both = sorted(set(mc) & set(lc))
    return {"components_both": both, "metrics_only": sorted(set(mc) - set(lc)),
            "logs_only": sorted(set(lc) - set(mc)),
            "direction_conflicts": sorted(c for c in both if mc[c] != lc[c] and len(mc[c] | lc[c]) > 1),
            "unsupported_claims": {"metrics_analysis": unsupported(metrics), "logs_analysis": unsupported(logs)},
            "note": "side-by-side comparison of independent investigations; not a correlation or a diagnosis"}


def _mode_budgets(m: CampaignManifest, mode: Mode) -> dict[str, Any]:
    """The runtime budget each agent of ``mode`` ran with (recorded: comparisons must see the budget profile)."""
    table: dict[str, dict[str, Budget | None]] = {
        "A": {"metrics": m.metrics_budget}, "B": {"logs": m.logs_budget},
        "C": {"metrics": m.metrics_budget, "logs": m.logs_budget},
        "D": {"metrics_dynamic": m.metrics_dynamic_budget}, "E": {"logs_dynamic": m.logs_dynamic_budget}}
    return {k: (b.model_dump() if b is not None else None) for k, b in table[mode].items()}


async def investigate(m: CampaignManifest, entry: ScenarioEntry, window_id: str, inc: IncidentInput, mode: Mode,
                      rep: int, deps: Deps) -> dict[str, Any]:
    """One investigation of one window in one mode.  Never raises for an agent failure: it is recorded."""
    iid = uuid.uuid4().hex
    price = deps.budget.pricing.price(m.provider.model)
    caps = {a: mode_worst_case(a, m, price)["worst_case_eur"] for a in ("A", "B", "D", "E")}   # one agent each
    ledger = EvidenceLedger()
    started = time.perf_counter()
    jobs: dict[str, Any] = {}
    if mode in ("A", "C"):
        jobs["metrics"] = _metrics(m, deps, inc, ledger, iid, caps["A"])
    if mode in ("B", "C"):
        jobs["logs"] = _logs(m, deps, inc, ledger, iid, caps["B"])
    if mode == "D":
        jobs["metrics_dynamic"] = _metrics(m, deps, inc, ledger, iid, caps["D"], dynamic=True)
    if mode == "E":
        jobs["logs_dynamic"] = _logs(m, deps, inc, ledger, iid, caps["E"], dynamic=True)
    try:
        done = await asyncio.wait_for(asyncio.gather(*jobs.values(), return_exceptions=True),
                                      timeout=entry.investigation_timeout_s)
        results = dict(zip(jobs, done, strict=True))
        timed_out = False
    except TimeoutError:
        results, timed_out = {}, True
    agents = {k: (v if isinstance(v, dict) else {"error": f"{type(v).__name__}: {str(v)[:300]}"})
              for k, v in results.items()}
    transcripts = [msg for a in agents.values() for r in a.get("runs", []) for msg in r.get("transcript", [])]
    billing = [row for a in ("metrics_analysis", "logs_analysis")
               for row in deps.budget.investigation_rows(billing_key(iid, a))]
    settled = [r for r in billing if r["status"] == "settled"]
    return {
        "investigation_id": iid, "campaign_id": m.campaign_id, "window_id": window_id, "mode": mode, "repetition": rep,
        "manifest_sha256": m.sha256(), "investigation_cap_eur": caps.get(mode),
        "agent_budgets": _mode_budgets(m, mode),
        "scenario_id": entry.scenario_id,          # evaluator-side metadata: never part of the agent input
        "incident_input": inc.model_dump(mode="json"), "timed_out": timed_out,
        "duration_ms": int((time.perf_counter() - started) * 1000),
        "agents": agents,
        "comparison": compare_claims(agents.get("metrics"), agents.get("logs")) if mode == "C" else None,
        "evidence": [e.model_dump(mode="json") for e in ledger.with_provenance()],
        "billing": billing,
        "cost_eur": sum((r["actual_micro_eur"] or 0) for r in settled) / 1e6,
        "provider_proof": {"provider": deps.provider_name,
                           "settled_requests": len(settled),
                           "with_request_id": sum(1 for r in settled if r["request_id"]),
                           "response_models": sorted({r["response_model"] for r in settled if r["response_model"]})},
        # markers: an incident's scenario id, root cause and name (a control has no ground truth to leak; its id
        # "control" is an ordinary word of the prompts)
        "leak_hits": leak_check(entry.scenario_id if entry.kind == "incident" else "",
                                {"ground_truth": {"root_cause": entry.root_cause or ""}}, transcripts,
                                [entry.name] if entry.kind == "incident" else []),
    }


# --- the campaign ---------------------------------------------------------------------------------------------
def investigation_need_micro_eur(m: CampaignManifest, mode: Mode, budget: CampaignBudget) -> int:
    """Planned worst case of one investigation in ``mode`` (the runtime's token budgets at standard prices)."""
    price = budget.pricing.price(m.provider.model)
    return round(mode_worst_case(mode, m, price)["worst_case_eur"] * 1e6)


def windows(dataset_dir: Path) -> list[tuple[str, IncidentInput, str]]:
    """(window id, neutral input, evaluator-side scenario label) of every window built by phase 1."""
    out = []
    for p in sorted((dataset_dir / "inputs").glob("W*.json")):
        label = p.with_suffix(".scenario")
        if not label.is_file():
            raise CampaignRefused(f"{p.name}: no scenario label next to it")
        raw = label.read_text(encoding="utf-8").strip()
        out.append((p.stem, IncidentInput.model_validate_json(p.read_text(encoding="utf-8")),
                    LABEL_ALIASES.get(raw, raw)))
    return out


def window_shortfall(m: CampaignManifest, dataset_dir: Path) -> dict[str, int]:
    """Scenario id -> how many planned windows are missing from the dataset (empty = every window is there)."""
    try:
        found = [label for _, _, label in windows(dataset_dir)]
    except (CampaignRefused, ValueError) as exc:
        return {f"unreadable inputs: {str(exc)[:120]}": 1}
    return {s.scenario_id: s.windows - found.count(s.scenario_id) for s in m.scenarios
            if found.count(s.scenario_id) < s.windows}


def gates(m: CampaignManifest, *, provider_name: str, api_key_present: bool, budget: CampaignBudget | None,
          dataset_dir: Path, pricing_verified: bool) -> list[str]:
    """Every reason the campaign may NOT start (empty = eligible)."""
    reasons = []
    if not m.enabled:
        reasons.append("manifest.enabled is false (operator approval pending)")
    if m.runtime_fingerprint is not None:
        mismatch = runtime_mismatch(m.runtime_fingerprint)
        if mismatch:
            reasons.append(f"runtime integrity: {mismatch}")
    if os.environ.get(APPROVAL_ENV, "") != m.sha256():
        reasons.append(f"{APPROVAL_ENV} does not hold the sha256 of this exact manifest")
    if provider_name != "openai_compat":
        reasons.append(f"provider is {provider_name!r}: a real-LLM campaign needs openai_compat (never offline)")
    if not api_key_present:
        reasons.append("LLM_API_KEY is not set in the campaign environment")
    if not pricing_verified:
        reasons.append("the model's price is not marked verified in the pricing file")
    if not (dataset_dir / "inputs").is_dir():
        reasons.append(f"no windows yet: run phase 1 (scripts/run_full_campaign.py) to build {dataset_dir}/inputs")
    else:
        missing = window_shortfall(m, dataset_dir)
        if missing:
            reasons.append(f"planned windows not recorded in the dataset: {missing}")
    if budget is not None and budget.blocked:
        reasons.append(f"budget ledger blocked: {budget.summary()}")
    return reasons


async def run_campaign(m: CampaignManifest, dataset_dir: Path, out_dir: Path, deps: Deps, *, execute: bool,
                       gate_reasons: list[str]) -> dict[str, Any]:
    """Run every planned investigation.  ``execute`` without an empty ``gate_reasons`` is refused."""
    if not execute:
        raise CampaignRefused("execute=False: use the dry-run")
    if gate_reasons:
        raise CampaignRefused("campaign not eligible: " + "; ".join(gate_reasons))
    if not m.enabled:                       # defence in depth: never trust the caller's gate list alone
        raise CampaignRefused("manifest.enabled is false")
    if m.runtime_fingerprint is not None and (mismatch := runtime_mismatch(m.runtime_fingerprint)):
        raise CampaignRefused(f"runtime integrity: {mismatch}")
    by_id = {s.scenario_id: s for s in m.scenarios}
    records_dir = out_dir / "records"
    records_dir.mkdir(parents=True, exist_ok=True)
    done, skipped = [], []
    used: dict[str, int] = {}
    for window_id, inc, label in windows(dataset_dir):
        entry = by_id.get(label)
        if entry is None:
            skipped.append({"window": window_id, "reason": "label not in the manifest"})
            continue
        used[label] = used.get(label, 0) + 1
        if used[label] > entry.windows:          # never more windows than planned (and priced) by the manifest
            skipped.append({"window": window_id, "reason": f"beyond the {entry.windows} planned window(s)"})
            continue
        for mode in ("A", "B", "C", "D", "E"):
            for rep in range(1, entry.repetitions.get(mode, 0) + 1):     # type: ignore[call-overload]
                path = records_dir / f"{window_id}-{mode}-r{rep}.json"
                if path.exists():                                        # resumable, never overwritten
                    continue
                if deps.budget.blocked:
                    return {"stopped": "budget blocked or exhausted", "budget": deps.budget.summary(),
                            "done": done, "skipped": skipped}
                need = investigation_need_micro_eur(m, mode, deps.budget)            # type: ignore[arg-type]
                if deps.budget.remaining_micro_eur() < need:
                    # Never START an investigation the remaining budget cannot carry to its planned worst case:
                    # it would be cut short (explicitly incomplete) instead of measured.
                    return {"stopped": f"remaining budget below the worst case of a complete mode-{mode} "
                                       f"investigation ({need / 1e6:.6f} EUR): not started",
                            "budget": deps.budget.summary(), "done": done, "skipped": skipped}
                rec = await investigate(m, entry, window_id, inc, mode, rep, deps)       # type: ignore[arg-type]
                path.write_text(json.dumps(rec, indent=1, default=str), encoding="utf-8")
                done.append(path.name)
    return {"stopped": None, "budget": deps.budget.summary(), "done": done, "skipped": skipped}
