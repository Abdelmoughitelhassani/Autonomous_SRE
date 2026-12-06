"""The real-LLM campaign preparation (``sre_campaign``): manifest, cost plan, gates, dry-run, runner, scoring.

No provider is ever called: the end-to-end runs use the deterministic offline LLMs (priced here for the test
only), a fake Prometheus, a fake Loki and the real budget guard.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.budget import CampaignBudget, ModelPrice, PricingTable
from sre_agents.llm.offline import OfflineHeuristicLLM
from sre_agents.llm.offline_logs import OfflineLogsLLM
from sre_agents.tools.loki.client import LokiReadClient
from sre_campaign.cli import dry_run
from sre_campaign.plan import CampaignManifest, load_manifest, plan
from sre_campaign.runner import CampaignRefused, Deps, gates, run_campaign
from sre_campaign.scoring import aggregate, score_record
from sre_eval.ground_truth import EXPECTATIONS
from tests.loki_fakes import END, START, FakeLoki
from tests.unit.test_workflow import POOL_INCIDENT, platform

AGENTS = Path(__file__).resolve().parents[2]
MANIFEST = AGENTS / "campaign" / "manifest.openai-2026-12.json"
CATALOG_DIRS = [AGENTS.parent / "sandbox" / "simulator", Path("/sim")]
TEST_PRICING = PricingTable([ModelPrice("gpt-4.1-mini", 0.40, 1.60), ModelPrice("offline-heuristic-v1", 0.40, 1.60),
                             ModelPrice("rules-logs-1", 0.40, 1.60)])


def manifest(**over) -> CampaignManifest:
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    data.update(over)
    return CampaignManifest.model_validate(data)


# --- manifest ---------------------------------------------------------------------------------------------------------
def test_the_committed_manifest_is_disabled_and_covers_the_evaluator_expectations():
    m = load_manifest(MANIFEST)
    assert m.enabled is False and m.provider.base_url == "https://api.openai.com/v1"
    incidents = [s for s in m.scenarios if s.kind == "incident"]
    assert len(incidents) == 8 and {s.root_cause for s in incidents} == set(EXPECTATIONS)
    assert [s.windows for s in m.scenarios if s.kind == "control"] == [2]
    assert m.budget.cap_eur == 10.0 and m.budget.reserve_eur >= 2.0


def test_the_manifest_is_exactly_what_the_simulator_catalogue_says():
    sim = next((d for d in CATALOG_DIRS if (d / "app" / "catalog.py").is_file()), None)
    if sim is None:
        pytest.skip("simulator catalogue not available here (not in the test image)")
    import hashlib
    import importlib.util
    spec = importlib.util.spec_from_file_location("build_manifest", AGENTS / "scripts" / "build_campaign_manifest.py")
    if spec is None or not (AGENTS / "scripts").is_dir():
        pytest.skip("manifest builder not available here")
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)                                    # type: ignore[union-attr]
    catalog = builder.load_catalog(sim)
    m = load_manifest(MANIFEST)
    assert m.catalog_sha256 == hashlib.sha256((sim / "app" / "catalog.py").read_bytes()).hexdigest()
    by_id = {s.scenario_id: s for s in m.scenarios}
    assert set(by_id) - {"control"} == {s.scenario_id for s in catalog}
    for s in catalog:
        e = by_id[s.scenario_id]
        assert (e.name, e.description, e.root_cause) == (s.name, s.description, s.ground_truth.root_cause)
        assert [(x.signal, x.description) for x in e.expected_signals] == \
            [(x.signal, x.description) for x in s.expected_symptoms]


@pytest.mark.parametrize("over,msg", [
    ({"budget": {"cap_eur": 12.0, "internal_eur": 7.0, "eur_per_usd": 1.0}}, "less than or equal to 10"),
    ({"budget": {"cap_eur": 10.0, "internal_eur": 9.0, "eur_per_usd": 1.0}}, "safety reserve"),
    ({"provider": {"model": "gpt-4.1-mini", "base_url": "https://evil.example/v1"}}, "base_url"),
    ({"remediation": True}, "Extra inputs"),
])
def test_the_manifest_rejects_unsafe_settings(over, msg):
    with pytest.raises(ValidationError, match=msg):
        manifest(**over)


@pytest.mark.parametrize("agent,field,value", [("metrics_budget", "max_llm_calls", 20),
                                               ("logs_budget", "max_input_tokens", 400_000),
                                               ("metrics_budget", "wall_clock_s", 600.0)])
def test_the_manifest_cannot_loosen_the_runtime_budgets(agent, field, value):
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    data[agent][field] = value
    with pytest.raises(ValidationError, match="loosens"):
        CampaignManifest.model_validate(data)


def test_the_plan_counts_every_investigation_and_fits_the_internal_budget():
    m = load_manifest(MANIFEST)
    p = plan(m, TEST_PRICING)
    assert p["total"]["investigations"] == 8 * (1 + 1 + 2) + 2 * (1 + 1 + 1)
    assert p["per_mode"]["C"]["worst_case_eur"] == pytest.approx(
        p["per_mode"]["A"]["worst_case_eur"] + p["per_mode"]["B"]["worst_case_eur"], abs=2e-6)
    assert p["fits_internal_budget"] and p["total"]["worst_case_eur"] < m.budget.internal_eur < m.budget.cap_eur


# --- gates and dry-run ------------------------------------------------------------------------------------------------
def test_the_dry_run_reads_files_only_and_says_not_eligible(tmp_path, monkeypatch):
    for var in ("LLM_PROVIDER", "LLM_API_KEY", "SRE_CAMPAIGN_APPROVED"):
        monkeypatch.delenv(var, raising=False)
    out = dry_run(MANIFEST, tmp_path)
    assert out["eligible_to_start"] is False and out["enabled"] is False
    why = " ".join(out["not_eligible_because"])
    for reason in ("manifest.enabled is false", "SRE_CAMPAIGN_APPROVED", "never offline", "LLM_API_KEY",
                   "not marked verified", "no windows yet"):
        assert reason in why
    assert out["budget"]["safety_reserve_eur"] == 2.5 and out["existing_ledger"] is None
    assert not any(tmp_path.rglob("*"))                                  # nothing written, no ledger created


async def test_run_campaign_refuses_without_every_gate(tmp_path):
    deps = Deps(llm_factory=lambda a: OfflineHeuristicLLM(), provider_name="offline", prometheus=lambda: None,
                loki=lambda: None, budget=_budget(tmp_path))
    with pytest.raises(CampaignRefused, match="dry-run"):
        await run_campaign(manifest(), tmp_path, tmp_path / "out", deps, execute=False, gate_reasons=[])
    with pytest.raises(CampaignRefused, match="not eligible"):
        await run_campaign(manifest(), tmp_path, tmp_path / "out", deps, execute=True, gate_reasons=["x"])
    with pytest.raises(CampaignRefused, match="enabled is false"):
        await run_campaign(manifest(), tmp_path, tmp_path / "out", deps, execute=True, gate_reasons=[])
    reasons = gates(manifest(enabled=True), provider_name="offline", api_key_present=True, budget=None,
                    dataset_dir=tmp_path, pricing_verified=True)
    assert any("never offline" in r for r in reasons)


# --- end to end with deterministic LLMs and fakes ---------------------------------------------------------------------
def _budget(tmp_path, eur: float = 7.5) -> CampaignBudget:
    return CampaignBudget(tmp_path / "ledger" / "budget.sqlite3", campaign_id="test", budget_eur=eur, eur_per_usd=1.0,
                          pricing=TEST_PRICING)


def _dataset(tmp_path) -> Path:
    ds = tmp_path / "dataset"
    (ds / "inputs").mkdir(parents=True)
    neutral = IncidentInput(title="Investigate platform behaviour in this window", detected_at=END,
                            window={"start": START, "end": END})
    for wid, label in (("W01", "db_pool_exhaustion"), ("W02", "control")):
        (ds / "inputs" / f"{wid}.json").write_text(neutral.model_dump_json(), encoding="utf-8")
        (ds / "inputs" / f"{wid}.scenario").write_text(label, encoding="utf-8")
    return ds


def _deps(tmp_path) -> Deps:
    return Deps(llm_factory=lambda agent: OfflineHeuristicLLM() if agent == "metrics_analysis" else OfflineLogsLLM(),
                provider_name="offline-test", prometheus=lambda: platform(POOL_INCIDENT).client(),
                loki=lambda: LokiReadClient("http://loki:3100", transport=FakeLoki().transport()),
                budget=_budget(tmp_path))


async def test_every_mode_runs_behind_the_shared_guard_and_records_everything(tmp_path):
    m = manifest(enabled=True)
    deps = _deps(tmp_path)
    out = tmp_path / "out"
    result = await run_campaign(m, _dataset(tmp_path), out, deps, execute=True, gate_reasons=[])
    assert result["stopped"] is None and sorted(result["done"]) == sorted(
        ["W01-A-r1.json", "W01-B-r1.json", "W01-C-r1.json", "W01-C-r2.json",
         "W02-A-r1.json", "W02-B-r1.json", "W02-C-r1.json"])
    rec = json.loads((out / "records" / "W01-C-r1.json").read_text())
    assert set(rec["agents"]) == {"metrics", "logs"}
    assert "db_pool" not in json.dumps(rec["incident_input"]) and rec["leak_hits"] == []
    for key, name in (("metrics", "metrics_analysis"), ("logs", "logs_analysis")):
        a = rec["agents"][key]
        assert a["claims"]["source_agent"] == name and a["runs"] and a["validation"] is not None
    agents_billed = {r["agent"] for r in rec["billing"]}
    assert agents_billed == {"metrics_analysis", "logs_analysis"}
    assert all(r["status"] == "settled" for r in rec["billing"]) and rec["cost_eur"] > 0
    assert rec["provider_proof"]["settled_requests"] == len(rec["billing"])
    assert {p["agent"] for e in rec["evidence"] for p in e.get("provenance", [])} == agents_billed
    assert set(rec["comparison"]) >= {"components_both", "metrics_only", "logs_only", "direction_conflicts"}
    # one campaign-wide ledger: the sum of every record's cost is what the guard committed
    total = sum(json.loads(p.read_text())["cost_eur"] for p in (out / "records").glob("*.json"))
    assert deps.budget.summary()["settled_eur"] == pytest.approx(total)
    # resumable: a second run finds every record and spends nothing
    again = await run_campaign(m, _dataset(tmp_path / "x"), out, deps, execute=True, gate_reasons=[])
    assert again["done"] == [] and deps.budget.summary()["settled_eur"] == pytest.approx(total)


async def test_an_exhausted_budget_stops_the_whole_campaign(tmp_path):
    deps = _deps(tmp_path)
    deps.budget = _budget(tmp_path / "small", eur=0.02)               # a separate campaign: a few requests only
    result = await run_campaign(manifest(enabled=True), _dataset(tmp_path), tmp_path / "out", deps, execute=True,
                                gate_reasons=[])
    # hardening 2026-12-03: an investigation whose planned worst case no longer fits is not started (it used to start
    # and be cut by the guard); either way the campaign stops and never commits more than its budget
    assert result["stopped"] == "budget blocked or exhausted" and result["budget"]["halted"] \
        or result["stopped"].startswith("remaining budget below the worst case")
    assert result["budget"]["committed_eur"] <= 0.02


async def test_scoring_uses_the_ground_truth_expectation_not_the_schema(tmp_path):
    out = tmp_path / "out"
    await run_campaign(manifest(enabled=True), _dataset(tmp_path), out, _deps(tmp_path), execute=True,
                       gate_reasons=[])
    exp = EXPECTATIONS["database_connection_pool_exhaustion"]
    scores = []
    for p in sorted((out / "records").glob("*.json")):
        rec = json.loads(p.read_text())
        control = rec["scenario_id"] == "control"
        scores.append(score_record(rec, control=control, exp=None if control else exp))
    inc_a = next(s for s in scores if s["window_id"] == "W01" and s["mode"] == "A")
    assert inc_a["metrics"]["outcome"] == "CORRECT"                   # order-service / db_pool / database
    ctl_a = next(s for s in scores if s["window_id"] == "W02" and s["mode"] == "A")
    assert ctl_a["metrics"]["outcome"] == "FP"      # the fake "control" still shows the pool incident: flagged
    agg = aggregate(scores)
    assert agg["investigations"] == 7 and agg["detection"]["metrics_analysis"]["fp"] >= 1
    assert agg["cost_eur"]["total"] > 0 and set(agg["cost_eur"]["per_scenario"]) == {"db_pool_exhaustion", "control"}
    assert agg["claims"]["mean_hallucination_rate"] is not None and agg["leak_hits"] == []
