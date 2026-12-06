"""Write comparison results (JSON + a readable Markdown summary)."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any


def write_report(res: dict[str, Any], results_dir: Path) -> Path:
    out = results_dir / datetime.now().strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(res, indent=1, default=str), encoding="utf-8")
    lines = ["# Metrics v1 vs v2 - evaluation", "", f"generated {res['generated_at']}", ""]
    lines += ["## Windows", "", "| window | scenario | capture | triage v1 discriminators | triage v2 discriminators | "
              "replay fidelity |", "|---|---|---|---|---|---|"]
    for wid, w in res["windows"].items():
        tri = w.get("triage", {})
        fid = w.get("fidelity") or []
        fid_s = ", ".join(f"{f['series_within_5pct']}/{f['series']}" for f in fid) or "-"
        lines.append(f"| {wid} | {w['scenario']} | {w.get('capture', {}).get('source', 'none')} | "
                     f"{tri.get('v1', {}).get('discriminating_deviations', '-')} | "
                     f"{tri.get('v2', {}).get('discriminating_deviations', '-')} | {fid_s} |")
    lines += ["", "## Trials", "", "| trial | kind | model / profile | technical | outcome | detail | "
              "recorded | v1 | v2 | disc. avail/shown/cited/triage | tools |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    for t in res["trials"]:
        e = t["evidence"]
        v = t["validation"]
        flags = "/".join("y" if e[k] else "n" for k in ("discriminating_available", "discriminating_consulted",
                                                         "discriminating_cited", "discriminating_in_triage"))
        lines.append(f"| {t['trial_id']} | {t['kind']} | {t['config'].get('model')} / {t['config'].get('profile')} | "
                     f"{t['technical']} | {t['outcome']} | {t['outcome_detail']} | {v.get('recorded', '-')} | "
                     f"{v['v1']['verdict']} {','.join(v['v1']['errors'])} | {v['v2']['verdict']} "
                     f"{','.join(v['v2']['errors'])} | {flags} | {len(t['tools_called'])} |")
    lines += ["", "## Summary", "", "```json", json.dumps(res["summary"], indent=1), "```", "",
              "## Not evaluable", ""] + [f"- {x}" for x in res.get("not_evaluable", [])]
    (out / "summary.md").write_text("\n".join(lines), encoding="utf-8")
    return out
