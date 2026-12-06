"""Logs Analysis agent evaluation on the October log captures (offline Loki).

    python -m sre_eval.logs_cli --out DIR [--llm offline_logs] [--windows pass1 K1 ...] [--faults down empty ...]
    python -m sre_eval.logs_cli --out DIR --llm openai --allow-hosted-llm --model gpt-4.1-mini \\
                                --price-in 0.40 --price-out 1.60 --max-cost-usd 3

* ``offline_logs`` (default) is the deterministic reference - NOT an agentic evaluation.
* ``openai`` calls a hosted model: only with ``--allow-hosted-llm``, the key in the ``LLM_API_KEY``
  environment variable (never printed or written), and a total cost ceiling checked BEFORE every trial against
  the trial's worst case (its token budget at the given prices).
* Nothing is overwritten: ``--out`` must not exist.  Captures are only read.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from pydantic import SecretStr

from sre_agents.agents.logs_analysis.agent import DEFAULT_BUDGET
from sre_agents.agents.logs_analysis.prompts import PROMPT_VERSION
from sre_agents.agents.logs_analysis.runner import REPAIR_BUDGET_SHARE
from sre_agents.contracts.agent import Budget
from sre_agents.llm.offline_logs import OfflineLogsLLM
from sre_agents.llm.openai_compat import OpenAICompatProvider

from .logs_eval import SCENARIO, aggregate, load_unlabeled, load_windows, run_logs_trial

DEFAULT_DATA = Path(__file__).resolve().parents[1] / "eval-data"
FAULTS = ("down", "http500", "malformed", "json_error", "empty", "partial", "one_service", "flaky_once")


def worst_case_cost(b: Budget, price_in: float, price_out: float) -> float:
    one = (b.max_input_tokens * price_in + b.max_output_tokens * price_out) / 1e6
    return one * (1 + REPAIR_BUDGET_SHARE)


async def run(a: argparse.Namespace) -> int:
    pool = load_unlabeled(a.data_dir, a.unlabeled) if a.unlabeled else load_windows(a.data_dir)
    windows = [w for w in pool if not a.windows or w.id in a.windows]
    gt_path = a.data_dir / "ground_truth" / f"{SCENARIO}.json"
    ground_truth = json.loads(gt_path.read_text(encoding="utf-8")) if gt_path.is_file() else {}
    budget = DEFAULT_BUDGET
    if a.llm == "openai":
        if not a.allow_hosted_llm:
            print("refusing to call a hosted LLM without --allow-hosted-llm", file=sys.stderr)
            return 2
        key = os.environ.pop("LLM_API_KEY", "")
        if not key or not a.model:
            print("LLM_API_KEY (environment) and --model are required", file=sys.stderr)
            return 2
        llm = OpenAICompatProvider(a.base_url, SecretStr(key), a.model, temperature=a.temperature)
        del key
    else:
        llm = OfflineLogsLLM()
    plan = [(w, None) for w in windows for _ in range(a.repeat)]
    plan += [(w, f) for f in a.faults for w in windows if w.id in a.fault_windows]
    worst = worst_case_cost(budget, a.price_in, a.price_out)
    a.out.mkdir(parents=True)
    (a.out / "transcripts").mkdir()
    records, spent = [], 0.0
    try:
        for i, (w, fault) in enumerate(plan, 1):
            if a.llm == "openai" and spent + worst > a.max_cost_usd:
                print(f"stopping before trial {i}: spent {spent:.4f} + worst case {worst:.4f} > {a.max_cost_usd}")
                break
            rec, result, runs = await run_logs_trial(w, llm, budget=budget, fault=fault, price_in=a.price_in,
                                                     price_out=a.price_out, ground_truth=ground_truth)
            rec["trial"] = i
            spent += rec.get("cost_usd", 0.0) or 0.0
            records.append(rec)
            (a.out / "transcripts" / f"{i:02d}_{w.id}_{fault or 'nominal'}.json").write_text(json.dumps({
                "record": rec, "result": result.model_dump(mode="json") if result else None,
                "runs": [r.model_dump(mode="json") for r in runs]}, indent=1, default=str), encoding="utf-8")
            print(f"[{i}/{len(plan)}] {w.id:6s} {fault or 'nominal':10s} status={rec.get('status')} "
                  f"outcome={rec.get('outcome')} findings={rec.get('n_findings')} recall={rec.get('recall')} "
                  f"tools={rec.get('tool_calls')} tokens={rec.get('input_tokens')}/{rec.get('output_tokens')} "
                  f"cost={rec.get('cost_usd')} leaks={rec.get('leak_hits')}", flush=True)
    finally:
        await llm.aclose()
    summary = {"config": {"llm": a.llm, "model": getattr(llm, "model", None), "temperature": a.temperature,
                          "prompt_version": PROMPT_VERSION, "budget": budget.model_dump(),
                          "price_in_per_mtok": a.price_in, "price_out_per_mtok": a.price_out,
                          "cost_ceiling_usd": a.max_cost_usd, "worst_case_trial_usd": round(worst, 4),
                          "windows": [w.id for w in windows], "faults": a.faults, "repeat": a.repeat,
                          "unlabeled_dataset": a.unlabeled or None},
               "aggregate": aggregate(records)}
    (a.out / "trials.json").write_text(json.dumps(records, indent=1, default=str), encoding="utf-8")
    (a.out / "summary.json").write_text(json.dumps(summary, indent=1, default=str), encoding="utf-8")
    print(json.dumps(summary["aggregate"], indent=1, default=str))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sre_eval.logs_cli")
    ap.add_argument("--data-dir", type=Path, default=DEFAULT_DATA)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--llm", choices=["offline_logs", "openai"], default="offline_logs")
    ap.add_argument("--allow-hosted-llm", action="store_true")
    ap.add_argument("--base-url", default="https://api.openai.com/v1")
    ap.add_argument("--model", default="")
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--price-in", type=float, default=0.0, help="USD per million input tokens")
    ap.add_argument("--price-out", type=float, default=0.0, help="USD per million output tokens")
    ap.add_argument("--max-cost-usd", type=float, default=1.0)
    ap.add_argument("--windows", nargs="*", default=[])
    ap.add_argument("--faults", nargs="*", default=[], choices=FAULTS)
    ap.add_argument("--fault-windows", nargs="*", default=["pass1"])
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--unlabeled", default="", help="evaluate the windows of this UNLABELED capture dataset only "
                                                   "(robustness / false positives; no recall)")
    a = ap.parse_args(argv)
    if a.out.exists():
        print(f"refusing to overwrite {a.out}", file=sys.stderr)
        return 2
    return asyncio.run(run(a))


if __name__ == "__main__":
    sys.exit(main())
