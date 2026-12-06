"""The Metrics v3.1 pilot image ships ``sre_agents`` + ``sre_campaign/{cli,plan,runner,leak}`` only: the campaign
path must import and plan without ``sre_eval`` (scoring, ground truth, scenario -> cause expectations)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

AGENTS = Path(__file__).resolve().parents[2]
PILOT = AGENTS / "campaign" / "experiments" / "manifest.metrics-v31-pilot-2026-12-r2.json"

BLOCK_EVAL = r'''
import importlib.abc, sys
class Block(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path, target=None):
        if name == "sre_eval" or name.startswith("sre_eval.") or name in ("sre_campaign.scoring", "sre_campaign.compare"):
            raise ImportError(f"{name} is not in the pilot image")
sys.meta_path.insert(0, Block())
'''


def run(code: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", BLOCK_EVAL + code], cwd=AGENTS, capture_output=True, text=True, check=False,
                          env={"PYTHONPATH": str(AGENTS), "PATH": "/usr/bin:/bin"}, timeout=120)


def test_the_campaign_path_never_imports_the_evaluator():
    r = run("import sre_campaign.cli, sre_campaign.runner, sre_campaign.leak, sre_agents.agents.metrics_analysis\n"
            "assert not [m for m in sys.modules if m.startswith('sre_eval')], 'sre_eval imported'\n"
            "print('ok')")
    assert r.returncode == 0 and r.stdout.strip() == "ok", r.stderr[-800:]


def test_the_pilot_dry_run_works_without_the_evaluator(tmp_path):
    r = run("from pathlib import Path\nfrom sre_campaign.cli import dry_run\n"
            f"d = dry_run(Path({str(PILOT)!r}), Path({str(tmp_path)!r}))\n"
            "print(d['planned_worst_case_eur'], d['budget']['authorised_cap_eur'], d['enabled'])")
    assert r.returncode == 0, r.stderr[-800:]
    assert r.stdout.split() == ["0.397375", "0.5225", "False"]


def test_the_leak_check_has_one_definition():
    from sre_campaign.leak import leak_check, leak_markers
    from sre_eval.ground_truth import leak_markers as eval_markers
    from sre_eval.scoring import leak_check as eval_check
    gt = {"ground_truth": {"root_cause": "database_connection_pool_exhaustion", "component": "order-service"}}
    t = [{"role": "user", "content": "order-service pool"}]
    assert leak_markers("db_pool_exhaustion", gt) == eval_markers("db_pool_exhaustion", gt)
    assert leak_check("db_pool_exhaustion", gt, t) == eval_check("db_pool_exhaustion", gt, t) == ["order-service"]
