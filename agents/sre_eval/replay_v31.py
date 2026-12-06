"""Deterministic offline replay of recorded Metrics v3 runs through the v3 and v3.1 journal / context rules.

NOT an LLM experiment: the model's recorded actions (tool calls, journal steps, in their recorded order) are fed
unchanged to the harness rules.  It answers "what would the v3.1 HARNESS have done with exactly these actions":

* ``replay_journal``: every journal step is processed by the real ``AgentRuntime`` journal method of the chosen mode
  (``_journal_step`` for v3, ``_journal_step_v31`` for v3.1), with the data tools of each turn returning the evidence
  ids they returned in the recording, in the order the mode prescribes (v3: as listed by the model; v3.1: the
  journal first).  v3 steps (full state) are translated to v3.1 deltas without changing their content; their checks
  declared no ``targets`` (v3 had none), so relevance is NOT replayable: the v3.1 replay uses a permissive relevance
  function and isolates the anchoring rule (relevance has its own unit tests).
* ``context_tokens`` (script only): the request size per call, sent as recorded (v3) and as the v3.1 working view.

A model running under v3.1 would take other actions (other prompt, STATE block, budget visibility): what follows
from these replays is a property of the harness on recorded behaviour, not a prediction of a new run's outcome.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from sre_agents.agents.metrics_analysis.agent import build_spec
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.investigation import JOURNAL_TOOL
from sre_agents.runtime.runtime import AgentRuntime, _RunState
from sre_agents.tools.ledger import EvidenceLedger

FAMILY_PLACEHOLDER = "http_server"       # v3 checks declared no targets: any valid family (relevance not replayed)


def turns_from_transcript(transcript: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Each assistant turn: its calls in the model's order, with the evidence ids each data call returned."""
    results: dict[str, list[str]] = {}
    for m in transcript:
        if m.get("role") == "tool":
            try:
                body = json.loads(m.get("content") or "{}")
            except ValueError:
                body = {}
            ids = [e.get("evidence_id") for e in body.get("evidence", []) if isinstance(e, dict)] \
                if isinstance(body, dict) else []
            if isinstance(body, dict) and not ids and isinstance(body.get("evidence_ids"), list):
                ids = body["evidence_ids"]                          # a refused repeated call names its evidence
            results[m.get("tool_call_id")] = [i for i in ids if i]
    turns = []
    for m in transcript:
        if m.get("role") == "assistant" and m.get("tool_calls"):
            turns.append([{"id": c["id"], "name": c["function"]["name"], "arguments": c["function"]["arguments"],
                           "evidence_ids": results.get(c["id"], [])} for c in m["tool_calls"]])
    return turns


def to_v31_step(arguments: str, known_hyps: set[str]) -> str:
    """A v3 full-state step as a v3.1 delta with the same content (statements, statuses, checks, resolutions)."""
    try:
        a = json.loads(arguments)
    except ValueError:
        return arguments
    hyps = [{"id": h["id"], "statement": h.get("statement"), "status": h["status"],
             "evidence_ids": h.get("evidence_ids", [])} for h in a.get("hypotheses", []) if "id" in h]
    for h in hyps:
        if h["id"] in known_hyps and not h["statement"]:
            h.pop("statement")
    planned = [{"id": c["id"], "hypothesis_ids": c.get("hypothesis_ids") or ["h1"], "kind": c.get("kind", "other"),
                "goal": (c.get("goal") or "check")[:160], "targets": [FAMILY_PLACEHOLDER]}
               for c in a.get("planned_checks", [])]
    note = (a.get("next_action") or a.get("rationale") or "continue")[:200]
    return json.dumps({"hypotheses": hyps, "planned_checks": planned, "resolved_checks": a.get("resolved_checks", []),
                       "contradictions": [t[:160] for t in a.get("contradictions", [])][:3],
                       "decision": a.get("decision", "continue"), "note": note if len(note) >= 3 else "continue"})


def replay_journal(turns: list[list[dict[str, Any]]], mode: str, on_turn=None) -> dict[str, Any]:
    """Process the recorded turns with the v3 (``mode="v3"``) or v3.1 (``"v31"``) journal rules.

    ``on_turn(k, state)`` (optional) is called before turn ``k`` (0-based) is processed: the harness state the
    k-th request would have been built from."""
    profile = "v3" if mode == "v3" else "v3.1"
    spec = build_spec(Budget(max_llm_calls=50, max_tool_calls=100, max_input_tokens=1_000_000), profile)
    if mode == "v31":     # isolate anchoring: relevance is not replayable (v3 checks have no targets), no open cap
        spec = spec.model_copy(update={"check_relevance": lambda *_: True, "max_open_checks": 10})
    rt = AgentRuntime.__new__(AgentRuntime)
    state = _RunState()
    ctx = type("Ctx", (), {"ledger": EvidenceLedger()})()
    reasons: Counter[str] = Counter()
    steps = 0
    for k, calls in enumerate(turns):
        if on_turn is not None:
            on_turn(k, state)
        state.llm_calls += 1
        order = calls
        if mode == "v31":
            order = ([c for c in calls if c["name"] == JOURNAL_TOOL]
                     + [c for c in calls if c["name"] not in (JOURNAL_TOOL, "submit_findings")])
        for c in order:
            if c["name"] == JOURNAL_TOOL:
                steps += 1
                if mode == "v31":
                    out = rt._journal_step_v31(spec, to_v31_step(c["arguments"], set(state.hypotheses)), state, ctx)
                else:
                    out = rt._journal_step(spec, c["arguments"], state)
                for r in out.get("rejected", []):
                    reasons[_reason_key(r["reason"])] += 1
            elif c["name"] != "submit_findings":
                state.tool_calls += 1
                for eid in c["evidence_ids"]:
                    state.evidence_first.setdefault(eid, len(state.evidence_first))
    statuses = Counter(c["status"] for c in state.checks.values())
    if on_turn is not None:
        on_turn(len(turns), state)
    return {"steps": steps, "rejections": dict(reasons), "checks": dict(statuses), "state": state,
            "journal_only_turns": sum(1 for t in turns if t and all(c["name"] == JOURNAL_TOOL for c in t))}


def _reason_key(reason: str) -> str:
    if reason.startswith("none of the cited evidence was obtained after"):
        return "evidence_not_after_plan"
    if reason.startswith("no open check"):
        return "no_open_check"
    if "never returned" in reason:
        return "unknown_evidence"
    if "already" in reason:
        return "already_resolved_or_exists"
    if "measures the check" in reason:
        return "irrelevant_evidence"
    if "needs a statement" in reason:
        return "new_hypothesis_without_statement"
    if "unknown hypotheses" in reason:
        return "unknown_hypothesis"
    return reason[:40]
