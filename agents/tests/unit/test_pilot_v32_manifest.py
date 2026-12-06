"""Metrics v3.2 pilot manifest (2026-12-05): prepared DISABLED, same cap / windows / model as r2, its own ledger, and a
run is refused while it is disabled or not approved - without creating any ledger.  No network, no key, no provider."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from sre_campaign.cli import dry_run, main, paths
from sre_campaign.plan import MIN_RESERVE_SHARE, load_manifest, load_pricing, plan

AGENTS = Path(__file__).resolve().parents[2]
EXP = AGENTS / "campaign" / "experiments"
R2 = EXP / "manifest.metrics-v31-pilot-2026-12-r2.json"
V32 = EXP / "manifest.metrics-v32-pilot-2026-12.json"
V32_FILE_SHA = "46c94923e3ff40c58682157275f93f118c95f0b02237f1541c6c51e6869cedb5"
V32_APPROVAL_DISABLED = "4492fc210ad04e7be9ee3ec84068cb5c55efed477d5d07a69003b027f7a83889"
V32_APPROVAL_IF_ENABLED = "231144c29ca3ae84063c9e93dffed2281fa8fbb64f7781773740995dd8ec5541"
CANDIDATE = "autonomous-sre/agent-orchestrator-pilot@sha256:64eaca9520d2596a661c50ac20cdd194fa00e7094243e0049bd26ca53df51f3c"
RUNTIME_FINGERPRINT = "07b371401f4f969cca5d9b36c06cf89256d559d3b201b01e3a6ab9719e87443f"
ABSOLUTE_CAP_EUR = 0.5225
ALLOWED_CHANGES = {"campaign_id", "enabled", "purpose", "metrics_dynamic_profile", "image_digest", "runtime_fingerprint"}


def test_v32_manifest_is_disabled_with_its_recorded_hashes():
    assert hashlib.sha256(V32.read_bytes()).hexdigest() == V32_FILE_SHA
    m = load_manifest(V32)
    assert m.enabled is False
    assert m.sha256() == V32_APPROVAL_DISABLED
    assert m.model_copy(update={"enabled": True}).sha256() == V32_APPROVAL_IF_ENABLED
    assert V32_APPROVAL_IF_ENABLED not in (load_manifest(R2).sha256(),
                                           load_manifest(R2).model_copy(update={"enabled": True}).sha256())


def test_v32_manifest_keeps_the_absolute_cap_and_the_reserve():
    m = load_manifest(V32)
    pricing, _ = load_pricing((V32.parent / m.pricing_file).resolve())
    p = plan(m, pricing)
    assert m.budget.cap_eur == ABSOLUTE_CAP_EUR
    assert m.budget.internal_eur == pytest.approx(ABSOLUTE_CAP_EUR * (1 - MIN_RESERVE_SHARE))
    assert p["total"]["worst_case_eur"] <= m.budget.internal_eur < m.budget.cap_eur and p["fits_internal_budget"]
    assert p["total"]["investigations"] == 11 and m.metrics_dynamic_profile == "v3.2"
    assert CANDIDATE in m.purpose                       # the purpose is inside the approval hash: it binds the image
    assert CANDIDATE.endswith("@" + m.image_digest) and m.runtime_fingerprint == RUNTIME_FINGERPRINT   # and fields


def test_v32_manifest_differs_from_r2_only_where_allowed_and_has_its_own_ledger():
    r2, v32 = json.loads(R2.read_text()), json.loads(V32.read_text())
    assert {k for k in r2.keys() | v32.keys() if r2.get(k) != v32.get(k)} <= ALLOWED_CHANGES
    assert v32["provider"] == r2["provider"] and v32["budget"] == r2["budget"]
    assert v32["metrics_dynamic_budget"] == r2["metrics_dynamic_budget"] and v32["scenarios"] == r2["scenarios"]
    lv32 = paths(load_manifest(V32), V32, AGENTS / "eval-data")["ledger"]
    lr2 = paths(load_manifest(R2), R2, AGENTS / "eval-data")["ledger"]
    assert lv32 != lr2 and "metrics-v32-pilot-2026-12" in str(lv32)


def _eval_data(tmp_path: Path) -> Path:
    m = load_manifest(V32)
    (tmp_path / m.dataset / "inputs").mkdir(parents=True)
    return tmp_path


def test_a_run_of_the_disabled_manifest_is_refused_even_with_approval_and_key(tmp_path, monkeypatch, capsys):
    ev = _eval_data(tmp_path)
    monkeypatch.setenv("LLM_PROVIDER", "openai_compat")
    monkeypatch.setenv("LLM_API_KEY", "placeholder-not-a-key")
    monkeypatch.setenv("SRE_CAMPAIGN_APPROVED", V32_APPROVAL_DISABLED)
    assert main(["run", "--manifest", str(V32), "--eval-data", str(ev)]) == 2
    assert "manifest.enabled is false" in capsys.readouterr().err
    assert not list(tmp_path.rglob("*.sqlite3"))       # no ledger created


def test_an_enabled_copy_without_the_approval_hash_is_refused_without_a_ledger(tmp_path, monkeypatch, capsys):
    ev = _eval_data(tmp_path)
    d = json.loads(V32.read_text())
    d["enabled"] = True
    copy = tmp_path / "experiments" / V32.name
    copy.parent.mkdir()
    copy.write_text(json.dumps(d))
    (tmp_path / "pricing.gpt6-luna.json").write_bytes((V32.parent / d["pricing_file"]).resolve().read_bytes())
    monkeypatch.setenv("LLM_PROVIDER", "openai_compat")
    monkeypatch.setenv("LLM_API_KEY", "placeholder-not-a-key")
    monkeypatch.delenv("SRE_CAMPAIGN_APPROVED", raising=False)
    assert main(["run", "--manifest", str(copy), "--eval-data", str(ev)]) == 2
    assert "SRE_CAMPAIGN_APPROVED does not hold the sha256" in capsys.readouterr().err
    assert not list(tmp_path.rglob("*.sqlite3"))


def test_the_v32_dry_run_creates_nothing(tmp_path):
    d = dry_run(V32, tmp_path)
    assert d["enabled"] is False and not d["eligible_to_start"] and d["existing_ledger"] is None
    assert d["margin_to_internal_budget_eur"] >= 0 and d["budget"]["authorised_cap_eur"] == ABSOLUTE_CAP_EUR
    assert not list(tmp_path.rglob("*"))
