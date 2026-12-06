"""Experiment profiles (equal vs native budgets) and the paired comparison - files and synthetic records only."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from sre_campaign.cli import paths
from sre_campaign.compare import binom_two_sided, compare, min_discordant_for, paired, summarise, unit, wilson
from sre_campaign.plan import LIMIT_FIELDS, load_manifest, load_pricing, plan

AGENTS = Path(__file__).resolve().parents[2]
REF = AGENTS / "campaign" / "manifest.dynamic-compare-2026-12.json"
EXP = AGENTS / "campaign" / "experiments"
EQ_LIVE = EXP / "manifest.dynamic-equal-budget-2026-12.json"
# Experiment 1 was approved and RUN (2026-12-03): its live manifest is enabled.  The protocol assertions below are
# checked on the manifest AS BUILT (byte copy taken before activation; its file hash is the one experiments.json
# records), and ``test_experiment_1_live_manifest_is_the_built_one_approved`` binds the live file to it: the
# activation changed ``enabled`` and nothing else, and the live hash is the approved one.
EQ = Path(__file__).resolve().parents[1] / "fixtures" / "manifest.dynamic-equal-budget-2026-12.as-built.json"
EQ_AS_BUILT_FILE_SHA = "49002422022089e228aec286a420771b9fe6be122bf44c515581ac8fea03a1a6"
EQ_APPROVED_SHA = "f2165a6fff007fec2ebc5e11e280451f9255d8a633f92a18af3bbb7b3d904343"
REFERENCE_APPROVAL_SHA = "373d1d164fc6dd9371629e374f6595870b33707aa3d399a22ba0077bc5abb234"


# --- the profiles ---------------------------------------------------------------------------------------------------
def test_the_reference_manifest_is_untouched_and_disabled():
    ref = load_manifest(REF)
    assert ref.sha256() == REFERENCE_APPROVAL_SHA and ref.enabled is False


def binding_problems(built_path: Path, live_path: Path, approved_sha: str) -> list[str]:
    """Why ``live_path`` is NOT the manifest built at ``built_path`` (approved as ``approved_sha`` when enabled)."""
    built, live = json.loads(built_path.read_text()), json.loads(live_path.read_text())
    problems = [f"field {k!r} changed" for k in sorted(built.keys() | live.keys())
                if k != "enabled" and built.get(k) != live.get(k)]
    if built.get("enabled") is not False:
        problems.append("the reference copy must be the disabled, as-built manifest")
    m = load_manifest(live_path)
    want = approved_sha if m.enabled else load_manifest(built_path).sha256()
    if m.sha256() != want:
        problems.append(f"approval hash {m.sha256()} != {want}")
    return problems


def test_experiment_1_live_manifest_is_the_built_one_approved():
    assert hashlib.sha256(EQ.read_bytes()).hexdigest() == EQ_AS_BUILT_FILE_SHA        # the fixture is the original
    assert binding_problems(EQ, EQ_LIVE, EQ_APPROVED_SHA) == []


@pytest.mark.parametrize("tamper", [
    lambda d: d["metrics_dynamic_budget"].update(max_llm_calls=14),          # a budget raised after approval
    lambda d: d["budget"].update(cap_eur=9.0),                                # the spending cap
    lambda d: d.update(purpose=d["purpose"] + " (edited)"),                   # any text
    lambda d: d["scenarios"][0]["repetitions"].update(D=2),                   # the investigation plan
    lambda d: d.update(campaign_id="another-campaign"),                       # the ledger binding
    lambda d: d["provider"].update(model="another-model"),                    # the model
])
def test_an_unauthorised_change_of_the_experiment_1_manifest_is_detected(tmp_path, tamper):
    live = json.loads(EQ_LIVE.read_text())
    tamper(live)
    copy = tmp_path / "experiments" / EQ_LIVE.name
    copy.parent.mkdir()
    copy.write_text(json.dumps(live, indent=1))
    shutil.copy(EQ_LIVE.parent / live.get("pricing_file", "../pricing.gpt6-luna.json"),
                tmp_path / "pricing.gpt6-luna.json")
    assert binding_problems(EQ, copy, EQ_APPROVED_SHA)


def test_experiment_1_gives_old_and_dynamic_agents_exactly_the_same_budgets():
    eq = load_manifest(EQ)
    assert eq.enabled is False and eq.campaign_id != load_manifest(REF).campaign_id
    assert eq.metrics_dynamic_budget == eq.metrics_budget and eq.logs_dynamic_budget == eq.logs_budget
    for f in (*LIMIT_FIELDS, "max_policy_violations", "max_output_repairs", "max_consecutive_tool_errors"):
        assert getattr(eq.metrics_dynamic_budget, f) == getattr(eq.metrics_budget, f)
        assert getattr(eq.logs_dynamic_budget, f) == getattr(eq.logs_budget, f)


def test_experiment_1_changes_nothing_else_than_the_dynamic_budgets():
    ref, eq = json.loads(REF.read_text()), json.loads(EQ.read_text())
    differing = sorted(k for k in ref if ref[k] != eq[k])
    assert differing == ["campaign_id", "logs_dynamic_budget", "metrics_dynamic_budget", "pricing_file", "purpose"]
    assert (EQ_LIVE.parent / eq["pricing_file"]).resolve() == (REF.parent / ref["pricing_file"]).resolve()
    assert ref["metrics_budget"] == eq["metrics_budget"] and ref["logs_budget"] == eq["logs_budget"]  # A, B as before


def test_both_experiments_fit_their_own_budget_and_never_share_a_ledger():
    ref, eq = load_manifest(REF), load_manifest(EQ)
    pricing, _ = load_pricing(REF.parent / ref.pricing_file)
    p_ref, p_eq = plan(ref, pricing), plan(eq, pricing)
    assert p_ref["total"]["worst_case_eur"] == pytest.approx(3.927693)
    assert p_eq["total"]["worst_case_eur"] == pytest.approx(2.855886) and p_eq["fits_internal_budget"]
    assert p_eq["per_mode"]["D"] == p_eq["per_mode"]["A"] and p_eq["per_mode"]["E"] == p_eq["per_mode"]["B"]
    assert paths(ref, REF, AGENTS / "eval-data")["ledger"] != paths(eq, EQ, AGENTS / "eval-data")["ledger"]
    assert paths(ref, REF, AGENTS / "eval-data")["dataset"] == paths(eq, EQ, AGENTS / "eval-data")["dataset"]


def test_the_registry_matches_the_files_it_describes():
    reg = json.loads((EXP / "experiments.json").read_text())
    e1, e2 = reg["experiments"]["exp1-equal-budget"], reg["experiments"]["exp2-native-budgets"]
    assert e1["approval_sha256"] == load_manifest(EQ).sha256()
    assert e1["file_sha256"] == hashlib.sha256(EQ.read_bytes()).hexdigest()
    assert e2["approval_sha256"] == REFERENCE_APPROVAL_SHA
    assert e2["file_sha256"] == hashlib.sha256(REF.read_bytes()).hexdigest()
    assert "NOTHING" in e2["isolates"] and reg["status"].startswith("PROPOSED")


# --- the paired analysis --------------------------------------------------------------------------------------------
def _record(window: str, key: str, *, status: str = "completed", control: bool = False, calls: int = 4,
            checks_done: int = 0, cost: int = 1000) -> dict:
    journal = [{"type": "check_ledger", "checks": [{"status": "done"}] * checks_done, "commitment_rejections": 0}]
    run = {"agent": key, "status": status, "usage": {"llm_calls": calls, "input_tokens": 1000 * calls,
                                                    "output_tokens": 100 * calls, "duration_ms": 5000},
           "transcript": [{"role": "user", "content": "go"}], "journal": journal}
    return {"investigation_id": f"{window}-{key}", "window_id": window, "scenario_id": "control" if control else "s",
            "mode": "A", "repetition": 1, "timed_out": False, "agents": {key: {"runs": [run]}},
            "billing": [{"agent": "metrics_analysis", "status": "settled", "actual_micro_eur": cost}]}


def _score(outcome: str, *, positive: bool, status: str = "anomaly_found") -> dict:
    return {"outcome": outcome, "positive": positive, "status": status,
            "claims": {"validated": 2, "unsupported": 1, "evidence_precision": 0.67}}


def _units(key: str, spec: list[tuple]) -> dict:
    out = {}
    for window, outcome, positive, kw in spec:
        kw = dict(kw)
        diag = kw.pop("diag", "anomaly_found" if positive else "no_anomaly")
        rec = _record(window, key, **kw)
        out[window] = unit(key, rec, _score(outcome, positive=positive, status=diag), kw.get("control", False))
    return out


def test_inconclusive_and_incomplete_investigations_are_never_successes():
    u = _units("metrics_dynamic", [
        ("W01", "NO_HYPOTHESIS", False, {"diag": "inconclusive"}),
        ("W02", "TECHNICAL_FAILURE", True, {"status": "budget_exhausted"}),
        ("W03", "CORRECT", True, {}),
        ("W04", "TN", False, {"control": True}),
    ])
    assert [u[w]["conclusion"] for w in ("W01", "W02", "W03", "W04")] == ["inconclusive", "incomplete", "success",
                                                                          "TN"]
    assert not u["W02"]["detected"] and u["W02"]["incomplete"]           # a cut-short run detects nothing
    s = summarise(u)
    assert s["incidents"]["success"]["k"] == 1 and s["incidents"]["n"] == 3 and s["controls"]["n"] == 1
    assert s["robustness"]["incomplete"] == 1 and "TN" in s["controls"]["conclusions"]
    assert s["incidents"]["conclusions"] == {"inconclusive": 1, "incomplete": 1, "success": 1}


def test_controls_are_analysed_separately_and_false_positives_hurt_precision():
    u = _units("metrics", [("W01", "CORRECT", True, {}), ("W02", "FP", True, {"control": True}),
                           ("W03", "TN", False, {"control": True})])
    s = summarise(u)
    assert s["controls"]["false_positive"]["k"] == 1 and s["incidents"]["precision"] == 0.5
    assert s["incidents"]["recall"] == 1.0 and s["incidents"]["n"] == 1


def test_paired_analysis_reports_discordant_pairs_without_inventing_significance():
    spec_a = [(f"W{i:02d}", "WRONG", True, {}) for i in range(1, 9)]
    spec_b = [(f"W{i:02d}", "CORRECT", True, {"calls": 8, "checks_done": 3, "cost": 2500}) for i in range(1, 9)]
    spec_b[0] = ("W01", "WRONG", True, {"calls": 8})
    res = paired(_units("metrics", spec_a), _units("metrics_dynamic", spec_b))
    s = res["binary"]["success"]
    assert (s["only_candidate"], s["only_reference"], s["n_pairs"]) == (7, 0, 8)
    assert s["mcnemar_exact_p"] == pytest.approx(2 / 128) and s["discordant_needed_for_p05"] == 6
    assert res["numeric"]["llm_calls"]["candidate_higher"] == 8 and res["numeric"]["cost_eur"]["median_delta"] > 0
    assert len(res["disagreements"]) == 7 and any("exploratory" in c for c in res["caveats"])


def test_small_sample_statistics_are_exact():
    assert binom_two_sided(0, 6) == pytest.approx(0.03125) and binom_two_sided(0, 5) == pytest.approx(0.0625)
    assert binom_two_sided(3, 6) == 1.0 and binom_two_sided(0, 0) == 1.0
    assert min_discordant_for(0.05) == 6 and min_discordant_for(0.05, n_max=3) is None
    lo, hi = wilson(4, 8)
    assert lo == pytest.approx(0.2152, abs=1e-3) and hi == pytest.approx(0.7848, abs=1e-3)
    assert wilson(0, 0) is None


def test_compare_includes_run_to_run_pairs_when_a_second_campaign_is_given():
    a = {"metrics": _units("metrics", [("W01", "CORRECT", True, {})])}
    b = {"metrics": _units("metrics", [("W01", "WRONG", True, {})])}
    out = compare(a, [("metrics", "metrics_dynamic")], against=b)
    assert "metrics_run_to_run" in out["pairs"] and "metrics_vs_metrics_dynamic" not in out["pairs"]


async def test_experiment_1_runs_the_dynamic_agents_under_the_old_budgets(tmp_path):
    """Mechanics only (scripted LLMs, fake Prometheus / Loki): D and E really run with A's and B's limits."""
    from sre_agents.contracts.incident import IncidentInput
    from sre_agents.llm.budget import CampaignBudget, ModelPrice, PricingTable
    from sre_agents.llm.scripted import ScriptedLLM
    from sre_agents.tools.loki.client import LokiReadClient
    from sre_campaign.plan import CampaignManifest
    from sre_campaign.runner import Deps, run_campaign
    from tests.unit.test_dynamic_agents import END, START, FakeLoki, honest_corpus, logs_policy, metrics_policy, world
    data = json.loads(EQ.read_text())
    data.update(enabled=True, provider={"model": "scripted", "temperature": 0.0})
    for s in data["scenarios"]:
        s["repetitions"] = {"D": 1, "E": 1}
    m = CampaignManifest.model_validate(data)
    ds = tmp_path / "ds"
    (ds / "inputs").mkdir(parents=True)
    inc = IncidentInput(title="Investigate platform behaviour in this window", detected_at=END,
                        window={"start": START, "end": END})
    (ds / "inputs" / "W01.json").write_text(inc.model_dump_json())
    (ds / "inputs" / "W01.scenario").write_text("db_pool_exhaustion")
    budget = CampaignBudget(tmp_path / "l.sqlite3", campaign_id="t", budget_eur=1.0, eur_per_usd=1.0,
                            pricing=PricingTable([ModelPrice("scripted", 0.25, 0.5)]))
    deps = Deps(llm_factory=lambda a: ScriptedLLM(metrics_policy([]) if a == "metrics_analysis" else logs_policy([])),
                provider_name="scripted", prometheus=lambda: world("pool").client(),
                loki=lambda: LokiReadClient("http://loki:3100", transport=FakeLoki(honest_corpus()).transport()),
                budget=budget)
    result = await run_campaign(m, ds, tmp_path / "out", deps, execute=True, gate_reasons=[])
    assert result["stopped"] is None
    for mode, key, ref in (("D", "metrics_dynamic", m.metrics_budget), ("E", "logs_dynamic", m.logs_budget)):
        rec = json.loads((tmp_path / "out" / "records" / f"W01-{mode}-r1.json").read_text())
        assert rec["agent_budgets"] == {key: ref.model_dump()}             # the record says which budget ran
        for run in rec["agents"][key]["runs"]:
            assert run["usage"]["llm_calls"] <= ref.max_llm_calls
            assert run["usage"]["tool_calls"] <= ref.max_tool_calls


def test_a_refused_run_never_creates_the_ledger(tmp_path, monkeypatch):
    """Preflight 2026-12-03: a refused ``run`` used to create the ledger, bound to the DISABLED manifest's hash, so
    the approved (enabled) manifest would then have been refused by its own campaign ledger."""
    import shutil

    from sre_campaign.cli import main
    ds = tmp_path / "campaigns" / "dynamic-compare-2026-12"
    shutil.copytree(AGENTS / "eval-data" / "campaigns" / "dynamic-compare-2026-12" / "inputs", ds / "inputs")
    for var in ("LLM_API_KEY", "LLM_PROVIDER", "SRE_CAMPAIGN_APPROVED"):
        monkeypatch.delenv(var, raising=False)
    # the DISABLED (as-built) manifest, laid out like the campaign directory (its pricing file is relative)
    man = tmp_path / "campaign" / "experiments" / EQ_LIVE.name
    man.parent.mkdir(parents=True)
    shutil.copy(EQ, man)
    shutil.copy(EQ_LIVE.parent / json.loads(EQ.read_text())["pricing_file"], man.parent / ".." / "pricing.gpt6-luna.json")
    assert main(["run", "--manifest", str(man), "--eval-data", str(tmp_path)]) == 2
    assert not list(tmp_path.rglob("*.sqlite3")) and not (ds / "llm").exists()
