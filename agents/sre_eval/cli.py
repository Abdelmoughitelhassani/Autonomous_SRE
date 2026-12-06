"""Evaluator CLI (never calls a hosted LLM).

    python -m sre_eval.cli capture   --start ... --end ... --out capture.json.gz [--prometheus-url URL] [--source ...]
    python -m sre_eval.cli capture-loki --start ... --end ... --out loki_capture.json.gz [--loki-url URL] [--source ...]
    python -m sre_eval.cli import-window --dataset DIR --id ID --incident incident.json --scenario SCENARIO
                                         [--legacy r_*.json ...] [--capture] [--prometheus-url URL]
    python -m sre_eval.cli fetch-ground-truth --scenario SCENARIO          (needs SIM_TOKEN)
    python -m sre_eval.cli compare   --dataset DIR
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
from datetime import datetime
from pathlib import Path

from sre_agents.contracts.common import TimeWindow
from sre_agents.contracts.incident import IncidentInput

from .compare import compare_dataset
from .ground_truth import fetch_ground_truth
from .report import write_report
from .loki_sweep import capture_loki_window
from .sweep import capture_window

DEFAULT_DATA = Path(__file__).resolve().parents[1] / "eval-data"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sre_eval")
    ap.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("capture")
    c.add_argument("--start", required=True)
    c.add_argument("--end", required=True)
    c.add_argument("--out", type=Path, required=True)
    c.add_argument("--prometheus-url", default="http://localhost:9090")
    c.add_argument("--source", default="reconstructed_from_tsdb", choices=["live", "reconstructed_from_tsdb"])

    lk = sub.add_parser("capture-loki", help="record the Loki catalogue for a window (never overwrites --out)")
    lk.add_argument("--start", required=True)
    lk.add_argument("--end", required=True)
    lk.add_argument("--out", type=Path, required=True)
    lk.add_argument("--loki-url", default="http://localhost:3100")
    lk.add_argument("--source", default="reconstructed_from_tsdb", choices=["live", "reconstructed_from_tsdb"])

    w = sub.add_parser("import-window")
    w.add_argument("--dataset", type=Path, required=True)
    w.add_argument("--id", required=True)
    w.add_argument("--incident", type=Path, required=True)
    w.add_argument("--scenario", required=True)
    w.add_argument("--legacy", type=Path, nargs="*", default=[])
    w.add_argument("--capture", action="store_true", help="reconstruct the capture from Prometheus' TSDB")
    w.add_argument("--prometheus-url", default="http://localhost:9090")

    g = sub.add_parser("fetch-ground-truth")
    g.add_argument("--scenario", required=True)
    g.add_argument("--simulator-url", default=None)

    k = sub.add_parser("compare")
    k.add_argument("--dataset", type=Path, required=True)

    a = ap.parse_args(argv)
    if a.cmd == "capture":
        window = TimeWindow(start=datetime.fromisoformat(a.start), end=datetime.fromisoformat(a.end))
        cap = asyncio.run(capture_window(a.prometheus_url, window, source=a.source))
        cap.save(a.out)
        print(f"capture {cap.meta.capture_id}: {len(cap.interactions)} interactions -> {a.out}")
    elif a.cmd == "capture-loki":
        if a.out.exists():
            print(f"refusing to overwrite {a.out}", file=sys.stderr)
            return 2
        window = TimeWindow(start=datetime.fromisoformat(a.start), end=datetime.fromisoformat(a.end))
        cap = asyncio.run(capture_loki_window(a.loki_url, window, source=a.source))
        cap.save(a.out)
        print(f"loki capture {cap.meta.capture_id}: {len(cap.interactions)} interactions, "
              f"fingerprint {cap.meta.fingerprint} -> {a.out}")
    elif a.cmd == "import-window":
        wdir = a.dataset / "windows" / a.id
        wdir.mkdir(parents=True, exist_ok=True)
        incident = IncidentInput.model_validate(json.loads(a.incident.read_text(encoding="utf-8")))
        (wdir / "incident.json").write_text(incident.model_dump_json(indent=1, exclude_none=True), encoding="utf-8")
        (wdir / "scenario.txt").write_text(a.scenario, encoding="utf-8")
        if a.legacy:
            (wdir / "legacy").mkdir(exist_ok=True)
            for p in a.legacy:
                if p.is_file() and p.stat().st_size > 0:
                    shutil.copyfile(p, wdir / "legacy" / p.name)
        if a.capture:
            cap = asyncio.run(capture_window(a.prometheus_url, incident.effective_window(),
                                             source="reconstructed_from_tsdb"))
            cap.save(wdir / "capture.json.gz")
            print(f"{a.id}: capture {cap.meta.capture_id} ({len(cap.interactions)} interactions)")
        print(f"{a.id}: imported ({len(a.legacy)} legacy report(s))")
    elif a.cmd == "fetch-ground-truth":
        gt = fetch_ground_truth(a.data_dir, a.scenario, a.simulator_url)
        print(f"cached ground truth for {a.scenario} ({len(json.dumps(gt))} bytes) - evaluator only")
    elif a.cmd == "compare":
        res = asyncio.run(compare_dataset(a.dataset, a.data_dir))
        out = write_report(res, a.dataset / "results")
        print(json.dumps(res["summary"], indent=1))
        print(f"report: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
