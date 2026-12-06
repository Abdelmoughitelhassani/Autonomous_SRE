"""Offline replay of the 18 Metrics v3 runs of Experiment 1 through the v3.1 harness (no LLM, no network).

    PYTHONPATH=agents python agents/scripts/replay_metrics_v3.py --records <records dir> \
        [--billed <per-call billed input tokens JSON>] --out <report.json>

For every recorded run (the model's actions unchanged):
* journal: rejections, checks done / open / impossible, under the v3 and the v3.1 rules (``sre_eval.replay_v31``);
* context: for every LLM call, the estimated size of the request as SENT by v3 (recorded conversation, v3 prompt and
  tool schemas) and as the v3.1 working view would send it - (a) same prompt and schemas, view only; (b) view +
  v3.1 prompt, concise tool descriptions, delta-journal and v3.1 output schemas.  When the provider-billed input
  tokens of the recorded calls are given, each estimate is also converted with that run's billed / estimated ratio.
* preservation: every evidence id returned before a call is still present in that call's v3.1 view; every open
  check and every refuted hypothesis is in its STATE block; no rejection or error result is digested away.

A deterministic counterfactual on recorded actions - not a prediction of what a model would do under v3.1.
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from pathlib import Path

import structlog

from sre_agents.agents.metrics_analysis.agent import DYNAMIC_ALLOWED_TOOLS, V31_ALLOWED_TOOLS, build_spec
from sre_agents.agents.metrics_analysis.prompts import SYSTEM_PROMPT_V31
from sre_agents.contracts.agent import Budget, Permission
from sre_agents.contracts.findings import MetricsAnalysisOutput
from sre_agents.contracts.findings_v31 import MetricsAnalysisOutputV31
from sre_agents.contracts.investigation import JOURNAL_TOOL, JOURNAL_TOOL_DESCRIPTION, InvestigationStep
from sre_agents.contracts.investigation_v31 import JOURNAL_TOOL_DESCRIPTION_V31, InvestigationStepV31
from sre_agents.llm.base import ChatMessage, ToolCall, ToolSpec, estimate_tokens
from sre_agents.runtime.context import STATE_HEADER, working_view
from sre_agents.runtime.runtime import AgentRuntime, compact_schema
from sre_agents.tools.base import inline_schema
from sre_agents.tools.registry import build_registry
from sre_eval.replay_v31 import replay_journal, turns_from_transcript

_EV = re.compile(r"ev-[0-9a-f]{6,}")


def tool_specs(version: str) -> list[ToolSpec]:
    reg = build_registry()
    perms = frozenset({Permission.METRICS_READ})
    if version == "v3":
        tools = [t.spec() for t in reg.resolve(DYNAMIC_ALLOWED_TOOLS, perms).values()]
        return [*tools, ToolSpec(JOURNAL_TOOL, JOURNAL_TOOL_DESCRIPTION, inline_schema(InvestigationStep)),
                ToolSpec("submit_findings", "Submit the final structured findings. Ends the investigation.",
                         inline_schema(MetricsAnalysisOutput))]
    spec = build_spec(Budget(), "v3.1")
    tools = [AgentRuntime._spec_of(spec, t) for t in reg.resolve(V31_ALLOWED_TOOLS, perms).values()]
    return [*tools, ToolSpec(JOURNAL_TOOL, JOURNAL_TOOL_DESCRIPTION_V31, compact_schema(inline_schema(InvestigationStepV31))),
            ToolSpec("submit_findings", "Submit the final structured findings. Ends the investigation.",
                     compact_schema(inline_schema(MetricsAnalysisOutputV31)))]


def to_messages(transcript: list[dict]) -> list[ChatMessage]:
    out = []
    for m in transcript:
        calls = tuple(ToolCall(c["id"], c["function"]["name"], c["function"]["arguments"])
                      for c in m.get("tool_calls") or [])
        out.append(ChatMessage(m["role"], m.get("content"), calls, m.get("tool_call_id")))
    return out


def replay_run(transcript: list[dict], billed: list[int] | None, specs: dict[str, list[ToolSpec]]) -> dict:
    msgs = to_messages(transcript)
    turns = turns_from_transcript(transcript)
    starts = [i for i, m in enumerate(msgs) if m.role == "assistant" and m.tool_calls]
    calls: list[dict] = []
    problems: list[str] = []

    def on_turn(k: int, state) -> None:
        if k >= len(starts):
            return
        before = msgs[:starts[k]]
        jstate = AgentRuntime._journal_state(state)
        view = working_view(before, jstate, JOURNAL_TOOL, None)
        v31_view = [ChatMessage("system", SYSTEM_PROMPT_V31), *view[1:]]
        full = estimate_tokens(before, specs["v3"])
        row = {"call": k + 1, "v3_est": full, "view_est": estimate_tokens(view, specs["v3"]),
               "v31_est": estimate_tokens(v31_view, specs["v31"])}
        if billed and k < len(billed):
            row["v3_billed"] = billed[k]
        # preservation checks
        seen = set(_EV.findall(json.dumps([m.content for m in before if m.role == "tool"])))
        sent = set(_EV.findall(json.dumps([m.content for m in view] + [[c.arguments for c in m.tool_calls]
                                                                        for m in view])))
        lost = sorted(seen - sent)
        if lost:
            problems.append(f"call {k + 1}: evidence ids not in the view: {lost[:5]}")
        state_msg = view[-1].content if view and (view[-1].content or "").startswith(STATE_HEADER) else ""
        for c in jstate["checks"].values():
            if c["status"] == "open" and f"- {c['id']} OPEN" not in state_msg:
                problems.append(f"call {k + 1}: open check {c['id']} missing from STATE")
        for h in jstate["hypotheses"].values():
            if h["status"] == "refuted" and f"- {h['id']} [refuted]" not in state_msg:
                problems.append(f"call {k + 1}: refuted hypothesis {h['id']} missing from STATE")
        for orig, new in zip(before, view):
            if orig.role == "tool" and orig.content and ('"status":"error"' in orig.content
                                                         or '"rejected"' in orig.content):
                for key in ("error", "rejected"):
                    if f'"{key}"' in orig.content and f'"{key}"' not in (new.content or ""):
                        problems.append(f"call {k + 1}: a {key} result lost its {key}")
        calls.append(row)

    journal = {m: replay_journal(turns, m, on_turn if m == "v31" else None) for m in ("v3", "v31")}
    for j in journal.values():
        j.pop("state", None)
    if billed and calls:
        ratio = sum(billed[:len(calls)]) / max(sum(c["v3_est"] for c in calls[:len(billed)]), 1)
        for c in calls:
            c["view_billed_equiv"] = round(c["view_est"] * ratio)
            c["v31_billed_equiv"] = round(c["v31_est"] * ratio)
    return {"calls": calls, "journal": journal, "preservation_problems": problems}


def main(argv: list[str] | None = None) -> int:
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=Path, required=True)
    ap.add_argument("--billed", type=Path, help="JSON {run: [billed input tokens per call]} (optional)")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    billed = json.loads(a.billed.read_text()) if a.billed else {}
    specs = {"v3": tool_specs("v3"), "v31": tool_specs("v3.1")}
    runs = {}
    for f in sorted(a.records.glob("W*-D-r1.json")):
        rec = json.loads(f.read_text(encoding="utf-8"))
        for i, r in enumerate(rec["agents"]["metrics_dynamic"]["runs"] or []):
            name = f"{rec['window_id']}-D-a{i + 1}"
            runs[name] = replay_run(r["transcript"], billed.get(name), specs)
    a.out.write_text(json.dumps({"kind": "deterministic replay of recorded actions (no LLM)", "runs": runs},
                                indent=1) + "\n", encoding="utf-8")
    print(json.dumps({"runs": len(runs), "out": str(a.out)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
