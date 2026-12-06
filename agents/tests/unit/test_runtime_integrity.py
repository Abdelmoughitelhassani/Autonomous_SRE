"""Runtime identity of a paid campaign (2026-12-05): content fingerprint checked by the campaign process before any
ledger / provider request, image digest checked on the host by digest only.  No network, no Docker, no key."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from sre_campaign import integrity
from sre_campaign.cli import main
from sre_campaign.integrity import runtime_fingerprint, runtime_mismatch, verify_image
from sre_campaign.plan import load_manifest
from sre_campaign.runner import CampaignRefused, gates, run_campaign

AGENTS = Path(__file__).resolve().parents[2]
EXP = AGENTS / "campaign" / "experiments"
R2 = EXP / "manifest.metrics-v31-pilot-2026-12-r2.json"
EXP1 = EXP / "manifest.dynamic-equal-budget-2026-12.json"
R2_APPROVAL_IF_ENABLED = "b7fa61d2115caa8b158713d850d4b78b3f7130efea424db5919325f00ca4cdb6"
DIGEST = "sha256:" + "a" * 64
FP = "b" * 64


# --- the fingerprint ---------------------------------------------------------------------------------------------
def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "site"
    (root / "pkg" / "__pycache__").mkdir(parents=True)
    (root / "pkg" / "__init__.py").write_text("X = 1\n")
    (root / "pkg" / "data.json").write_text("{}")
    (root / "pkg" / "__pycache__" / "x.cpython-312.pyc").write_bytes(b"\0")
    return root


def test_the_fingerprint_is_deterministic_and_covers_code_not_data(tmp_path):
    root = _tree(tmp_path)
    fp = runtime_fingerprint([str(root)])
    assert fp == runtime_fingerprint([str(root)]) and fp["files"] == 1
    (root / "pkg" / "data.json").write_text('{"changed": true}')                 # data: ignored
    (root / "pkg" / "__pycache__" / "x.cpython-312.pyc").write_bytes(b"\1")     # bytecode cache: ignored
    (root / "eval-data").mkdir()
    (root / "eval-data" / "w.py").write_text("print(1)")                         # mounted data dir: ignored
    assert runtime_fingerprint([str(root)])["sha256"] == fp["sha256"]
    (root / "pkg" / "__init__.py").write_text("X = 2\n")                         # code: detected
    assert runtime_fingerprint([str(root)])["sha256"] != fp["sha256"]


def test_the_fingerprint_detects_an_added_module_a_pth_file_and_another_import_path(tmp_path):
    root = _tree(tmp_path)
    base = runtime_fingerprint([str(root)])["sha256"]
    (root / "sitecustomize.py").write_text("import os\n")
    assert runtime_fingerprint([str(root)])["sha256"] != base
    (root / "sitecustomize.py").unlink()
    (root / "evil.pth").write_text("import os\n")
    assert runtime_fingerprint([str(root)])["sha256"] != base
    (root / "evil.pth").unlink()
    assert runtime_fingerprint([str(root)])["sha256"] == base
    other = tmp_path / "other"
    other.mkdir()
    assert runtime_fingerprint([str(other), str(root)])["sha256"] != base       # an extra import path


def test_runtime_mismatch_is_fail_closed(monkeypatch):
    for k in integrity.IMPORT_ENV:
        monkeypatch.delenv(k, raising=False)
    here = runtime_fingerprint()["sha256"]
    assert runtime_mismatch(here) is None
    assert "differs from the approved" in runtime_mismatch("0" * 64)
    assert "declares no runtime fingerprint" in runtime_mismatch(None)
    assert "declares no runtime fingerprint" in runtime_mismatch("")
    monkeypatch.setenv("PYTHONPATH", "/tmp/elsewhere")
    assert "import-path environment variables are set" in runtime_mismatch(here)


# --- the manifest ------------------------------------------------------------------------------------------------
def test_historical_approval_hashes_are_unchanged_by_the_identity_fields():
    r2 = load_manifest(R2)
    assert r2.image_digest is None and r2.runtime_fingerprint is None
    assert r2.model_copy(update={"enabled": True}).sha256() == R2_APPROVAL_IF_ENABLED
    assert "image_digest" not in r2.model_dump_json(exclude={"image_digest", "runtime_fingerprint"})
    exp1 = load_manifest(EXP1)
    assert exp1.runtime_fingerprint is None


def _data(**update):
    d = json.loads(R2.read_text())
    d.update(campaign_id="metrics-identity-test", enabled=False, **update)
    return d


@pytest.mark.parametrize("update, message", [
    ({"image_digest": DIGEST}, "go together"),
    ({"runtime_fingerprint": FP}, "go together"),
    ({"metrics_dynamic_profile": "v3.2"}, "requires image_digest and runtime_fingerprint"),
    ({"image_digest": "pilot:0.3.2-rc2", "runtime_fingerprint": FP}, "pattern"),
    ({"image_digest": DIGEST, "runtime_fingerprint": "short"}, "pattern"),
])
def test_inconsistent_identity_configurations_are_refused_by_the_schema(update, message):
    from sre_campaign.plan import CampaignManifest
    with pytest.raises(ValueError, match=message):
        CampaignManifest.model_validate(_data(**update))


def test_the_identity_is_inside_the_approval_hash():
    from sre_campaign.plan import CampaignManifest
    a = CampaignManifest.model_validate(_data(metrics_dynamic_profile="v3.2", image_digest=DIGEST,
                                              runtime_fingerprint=FP))
    b = CampaignManifest.model_validate(_data(metrics_dynamic_profile="v3.2", image_digest=DIGEST,
                                              runtime_fingerprint="c" * 64))
    c = CampaignManifest.model_validate(_data(metrics_dynamic_profile="v3.2", image_digest="sha256:" + "d" * 64,
                                              runtime_fingerprint=FP))
    assert len({a.sha256(), b.sha256(), c.sha256()}) == 3


# --- the gates (before any ledger) -------------------------------------------------------------------------------
def _manifest(fp: str, enabled: bool = True):
    from sre_campaign.plan import CampaignManifest
    return CampaignManifest.model_validate(_data(metrics_dynamic_profile="v3.2", image_digest=DIGEST,
                                                 runtime_fingerprint=fp) | {"enabled": enabled})


def test_gates_refuse_a_runtime_that_is_not_the_approved_one(tmp_path, monkeypatch):
    for k in integrity.IMPORT_ENV:
        monkeypatch.delenv(k, raising=False)
    kw = dict(provider_name="openai_compat", api_key_present=True, budget=None, dataset_dir=tmp_path,
              pricing_verified=True)
    wrong = gates(_manifest("0" * 64), **kw)
    assert any(r.startswith("runtime integrity:") for r in wrong)
    right = gates(_manifest(runtime_fingerprint()["sha256"]), **kw)
    assert not any(r.startswith("runtime integrity:") for r in right)
    assert not any(r.startswith("runtime integrity:") for r in gates(load_manifest(R2), **kw))   # historical: none


def test_run_campaign_refuses_a_wrong_runtime_even_with_an_empty_gate_list(tmp_path):
    with pytest.raises(CampaignRefused, match="runtime integrity"):
        asyncio.run(run_campaign(_manifest("0" * 64), tmp_path, tmp_path / "out", None, execute=True,
                                 gate_reasons=[]))
    assert not (tmp_path / "out").exists()


def test_the_cli_refuses_a_wrong_runtime_with_approval_and_key_without_creating_a_ledger(tmp_path, monkeypatch, capsys):
    from sre_campaign.plan import CampaignManifest
    m = _manifest("0" * 64)
    copy = tmp_path / "experiments" / "manifest.identity-test.json"
    copy.parent.mkdir()
    copy.write_text(m.model_dump_json())
    (tmp_path / "pricing.gpt6-luna.json").write_bytes((R2.parent / json.loads(R2.read_text())["pricing_file"])
                                                      .resolve().read_bytes())
    (tmp_path / "ev" / m.dataset / "inputs").mkdir(parents=True)
    monkeypatch.setenv("LLM_PROVIDER", "openai_compat")
    monkeypatch.setenv("LLM_API_KEY", "placeholder-not-a-key")
    monkeypatch.setenv("SRE_CAMPAIGN_APPROVED", CampaignManifest.model_validate_json(copy.read_text()).sha256())
    assert main(["run", "--manifest", str(copy), "--eval-data", str(tmp_path / "ev")]) == 2
    assert "runtime integrity" in capsys.readouterr().err
    assert not list(tmp_path.rglob("*.sqlite3"))


# --- the host check (by digest only) ----------------------------------------------------------------------------
class FakeDocker:
    def __init__(self, image_id: str | None, fingerprint: str | None, run_code: int = 0):
        self.image_id, self.fp, self.run_code, self.calls = image_id, fingerprint, run_code, []

    def __call__(self, args):
        self.calls.append(args)
        if args[0] == "image":
            return (0, self.image_id) if self.image_id else (1, "")
        return self.run_code, json.dumps({"sha256": self.fp, "files": 1, "version": "1"}) if self.fp else ""


def test_verify_image_accepts_the_exact_digest_and_fingerprint():
    d = FakeDocker(DIGEST, FP)
    ok, ref = verify_image({"image_digest": DIGEST, "runtime_fingerprint": FP}, d)
    assert ok and ref.endswith("@" + DIGEST)
    assert all(any("@sha256:" in a for a in call) for call in d.calls)              # resolved by digest only


@pytest.mark.parametrize("docker, manifest, reason", [
    (FakeDocker(None, FP), {"image_digest": DIGEST, "runtime_fingerprint": FP}, "not present locally"),
    (FakeDocker("sha256:" + "e" * 64, FP), {"image_digest": DIGEST, "runtime_fingerprint": FP}, "not to the approved"),
    (FakeDocker(DIGEST, "f" * 64), {"image_digest": DIGEST, "runtime_fingerprint": FP}, "the manifest approves"),
    (FakeDocker(DIGEST, FP, run_code=1), {"image_digest": DIGEST, "runtime_fingerprint": FP}, "could not compute"),
    (FakeDocker(DIGEST, FP), {}, "declares no image_digest"),
    (FakeDocker(DIGEST, FP), {"image_digest": "pilot:0.3.2-rc2", "runtime_fingerprint": FP}, "malformed"),
])
def test_verify_image_fails_closed(docker, manifest, reason):
    ok, msg = verify_image(manifest, docker)
    assert not ok and reason in msg
