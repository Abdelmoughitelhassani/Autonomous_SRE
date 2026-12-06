"""Extract the Metrics v3 action sequences of Experiment 1 into a test fixture (read-only on the records).

    PYTHONPATH=agents python agents/scripts/extract_v3_replay_fixture.py \
        --records agents/eval-data/campaigns/dynamic-compare-2026-12/llm/dynamic-equal-budget-2026-12/records \
        --out agents/tests/fixtures/metrics_v3_exp1_actions.json

Kept per run: the calls of each assistant turn (names, journal arguments, evidence ids each data call returned),
the provider-billed input tokens are NOT needed here.  Nothing of the evaluator side is copied (no scenario id, no
score, no ground truth): only what the agent did.  An existing output file is never overwritten.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sre_eval.replay_v31 import turns_from_transcript

JOURNAL = "record_investigation_step"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.out.exists():
        print(f"refusing to overwrite {a.out}", file=sys.stderr)
        return 2
    runs = []
    for f in sorted(a.records.glob("W*-D-r1.json")):
        rec = json.loads(f.read_text(encoding="utf-8"))
        for i, r in enumerate(rec["agents"]["metrics_dynamic"]["runs"] or []):
            turns = turns_from_transcript(r["transcript"])
            slim = [[{k: v for k, v in c.items() if k != "arguments" or c["name"] == JOURNAL} for c in t] for t in turns]
            runs.append({"run": f"{rec['window_id']}-D-a{i + 1}", "turns": slim})
    a.out.write_text(json.dumps({"source": "Experiment 1 (dynamic-equal-budget-2026-12), mode D records",
                                 "runs": runs}, indent=0) + "\n", encoding="utf-8")
    print(json.dumps({"runs": len(runs), "turns": sum(len(r["turns"]) for r in runs)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
