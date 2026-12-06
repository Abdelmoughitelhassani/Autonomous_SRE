"""Phase 0 / P4, AGENT side of the offline triage evaluation (2026-12-05): no LLM, no ground truth.

    PYTHONPATH=/app PROMETHEUS_URL=http://prometheus:9090 python scripts/phase0_scan_collect.py \
        --dataset <dataset dir> [--dataset ...] --out <rankings.json>

For every window input (``<dataset>/inputs/W*.json`` - the neutral incident inputs an agent receives; the
``*.scenario`` files next to them are NEVER opened here) it runs, on the real Prometheus, read-only:
* the v3.x ``scan_anomalies`` (ranking by deviation rules + change ratio) and
* the Phase 0 ``scan_anomalies_robust`` (ranking by robust severity),
and writes both rankings.  Scoring them against the expected discriminators is a separate evaluator step
(``sre_eval.phase0_scan_score``) that runs without network.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from sre_agents.agents.metrics_analysis.v31 import ScanAnomaliesTool
from sre_agents.contracts.incident import IncidentInput
from sre_agents.tools.base import ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import PrometheusEvidenceCollector
from sre_agents.tools.prometheus.p0 import ScanAnomaliesRobustTool
from sre_agents.tools.prometheus.tools import NoArgs

KEEP = ("service", "target", "query", "strength", "severity", "direction", "onset_offset_s", "status",
        "change_ratio", "evidence_id", "labels", "within_normal", "family", "baseline_median", "incident_median",
        "scale", "baseline_mad", "unit")


async def scan(inc: IncidentInput, url: str) -> dict:
    out = {}
    for name, tool in (("legacy", ScanAnomaliesTool()), ("robust", ScanAnomaliesRobustTool())):
        client = PrometheusReadClient(url)
        collector = PrometheusEvidenceCollector(client, max_series=50, max_points=240, min_step_s=15)
        ctx = ToolContext.for_prometheus(inc.effective_window(), EvidenceLedger(), client, collector)
        res = await tool.run(NoArgs(), ctx)
        c = res.content
        out[name] = {"anomalies": [{k: a[k] for k in KEEP if k in a} for a in c["anomalies"]],
                     "more_anomalies": c["more_anomalies"],
                     "appeared": [{k: a[k] for k in KEEP if k in a} for a in c.get("appeared_in_window", [])],
                     "within_normal_variability": c.get("within_normal_variability"),
                     "no_data": c["no_data"], "evidence": len(res.evidence_ids)}
        await client.aclose() if hasattr(client, "aclose") else None
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", type=Path, action="append", required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    url = os.environ.get("PROMETHEUS_URL", "http://prometheus:9090")
    result: dict = {"prometheus": url, "windows": {}}
    for ds in a.dataset:
        for f in sorted((ds / "inputs").glob("W*.json")):
            inc = IncidentInput.model_validate_json(f.read_text())
            key = f"{ds.name}/{f.stem}"
            result["windows"][key] = {"window": inc.effective_window().model_dump(mode="json"),
                                      **asyncio.run(scan(inc, url))}
            print(key, len(result["windows"][key]["robust"]["anomalies"]), file=sys.stderr)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(result, indent=1, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
