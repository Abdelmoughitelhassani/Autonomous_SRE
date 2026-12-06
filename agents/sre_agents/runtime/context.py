"""Working-memory view of a conversation (Metrics v3.1, ``AgentSpec.context_policy == "working_memory"``).

The provider bills the WHOLE request on every call, so a run of k turns costs ~k x its context.  Metrics v3 resent
every raw tool result and every full journal restatement until the end (post-mortem: 49 % of its input tokens were
resent tool data, 10 % journal).  The view keeps the request small WITHOUT changing what is recorded: the runtime's
``messages`` (the transcript), the evidence ledger and the journal stay complete; only what is SENT is reduced:

* the latest turn (last assistant message and its tool results) is sent verbatim;
* an older tool result is replaced by a digest: every evidence id, its query, unit and status are kept; the two
  series that moved most are kept as rows with their exact statistics (the values the validator requires to be
  copied); flat or empty records are listed by id + query; evidence cited by a hypothesis or a check keeps ALL its
  rows (decisive evidence); errors and rejections are never digested;
* an older journal call keeps its id but its arguments are replaced by a pointer to the STATE block, and its
  result keeps any rejection / warning (validation errors are never dropped);
* a STATE block (a user message, rebuilt for each request, never accumulated) carries the merged hypotheses -
  refuted ones included -, every check with its status (open checks first), and the budget.

Pure functions: no I/O, deterministic, tested on the 18 Experiment 1 transcripts (``scripts/replay_metrics_v3.py``).
"""

from __future__ import annotations

import json
from typing import Any

from ..llm.base import ChatMessage, ToolCall

MOVED_RATIO = 0.2          # |change_ratio| at or above which a series is kept in a digest
DIGEST_SERIES = 2          # series kept per digested record (decisive records are kept whole)
ROW_COLUMNS = ["labels", "baseline_mean", "incident_mean", "incident_max", "change_ratio"]
STATE_HEADER = "STATE (kept by the harness, current; it replaces every earlier step):"


def _moved(row: dict[str, Any]) -> bool:
    ch = row.get("change_ratio")
    if ch is None:
        return bool(row.get("incident_max") or row.get("incident_mean"))
    return abs(ch) >= MOVED_RATIO


def digest_tool_result(content: str, keep_ids: set[str]) -> str:
    """Digest of one tool result (JSON text).  Anything unexpected is returned unchanged."""
    try:
        body = json.loads(content)
    except (TypeError, ValueError):
        return content
    if not isinstance(body, dict) or body.get("status") != "ok" or body.get("digest"):
        return content                       # errors, refusals and already-digested results stay verbatim
    tool = body.get("tool")
    if isinstance(body.get("anomalies"), list) and "evidence" not in body:     # scan_anomalies: keep the hints
        return json.dumps({"digest": True, "tool": tool, "note": body.get("note"),
                           "anomalies": body["anomalies"][:8],
                           "more_anomalies": len(body["anomalies"][8:]) + int(body.get("more_anomalies") or 0),
                           "flat_queries": len(body.get("flat") or []), "no_data": body.get("no_data") or []},
                          separators=(",", ":"))
    if isinstance(body.get("evidence"), list):
        out: dict[str, Any] = {"digest": True, "tool": tool}
        if body.get("service"):
            out["service"] = body["service"]
        kept, flat = [], []
        for e in body["evidence"]:
            eid = e.get("evidence_id")
            rows = e.get("series") or []
            decisive = eid in keep_ids                            # cited by a hypothesis or a check: every row
            moved = rows if decisive else [r for r in rows if _moved(r)]
            if not moved or e.get("status") != "ok":
                flat.append(f"{eid} {e.get('query')}" + ("" if e.get("status") == "ok" else f" [{e.get('status')}]")
                            + (f" [all {e['series_all_zero']} series zero]" if e.get("series_all_zero") else ""))
                continue
            limit = len(moved) if decisive else DIGEST_SERIES
            d = {"evidence_id": eid, "query": e.get("query"), "unit": e.get("unit"),
                 "rows": [[",".join(f"{k}={v}" for k, v in (r.get("labels") or {}).items()),
                           r.get("baseline_mean"), r.get("incident_mean"), r.get("incident_max"), r.get("change_ratio")]
                          for r in moved[:limit]]}
            if len(moved) > limit or e.get("more_series_not_shown"):
                d["more_series"] = True
            if e.get("series_all_zero"):
                d["series_all_zero"] = e["series_all_zero"]
            if e.get("promql"):
                d["promql"] = e["promql"]
            kept.append(d)
        if kept:
            out["evidence"] = kept
            if any("rows" in k for k in kept):
                out["row_columns"] = ROW_COLUMNS
        if flat:
            out["flat_or_empty"] = flat
        if isinstance(body.get("anomalies"), list):             # scan_anomalies: hints stay visible
            out["anomalies"] = body["anomalies"]
        return json.dumps(out, separators=(",", ":"))
    if tool == "list_metrics" and isinstance(body.get("metrics"), list):
        return json.dumps({"digest": True, "tool": tool,
                           "metrics": [f"{m.get('name')} ({m.get('family')}; {','.join(m.get('labels') or [])})"
                                       for m in body["metrics"]]}, separators=(",", ":"))
    return content


def _journal_result_digest(content: str) -> str:
    try:
        body = json.loads(content)
    except (TypeError, ValueError):
        return content
    if not isinstance(body, dict) or body.get("status") != "recorded":
        return content                        # an error is kept verbatim
    keep = {k: body[k] for k in ("status", "step", "rejected", "warnings") if k in body}
    return json.dumps(keep, separators=(",", ":"))


def decisive_ids(journal_state: dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    for h in journal_state.get("hypotheses", {}).values():
        ids.update(h.get("evidence_ids") or [])
    for c in journal_state.get("checks", {}).values():
        ids.update(c.get("evidence_ids") or [])
    return ids


def state_block(journal_state: dict[str, Any], budget: dict[str, int] | None) -> str:
    lines = [STATE_HEADER]
    hyps = list(journal_state.get("hypotheses", {}).values())
    if hyps:
        lines.append("hypotheses:")
        for h in hyps:
            ev = ",".join(h.get("evidence_ids") or [])
            lines.append(f"- {h['id']} [{h['status']}] {h['statement']}" + (f" | evidence: {ev}" if ev else ""))
    else:
        lines.append("hypotheses: none recorded yet")
    checks = sorted(journal_state.get("checks", {}).values(),
                    key=lambda c: (c["status"] != "open", c.get("priority", 2), c["id"]))
    if checks:
        lines.append("checks:")
        for c in checks:
            head = (f"- {c['id']} {c['status'].upper()} p{c.get('priority', 2)} {c['kind']} for "
                    f"{','.join(c['hypothesis_ids'])}; targets {','.join(c.get('targets') or [])}"
                    + (f" on {c['service']}" if c.get("service") else ""))
            tail = c["goal"] if c["status"] == "open" else f"{c.get('effect') or ''}: {c.get('result') or ''}"
            if c.get("evidence_ids") and c["status"] == "done":
                tail += f" (evidence {','.join(c['evidence_ids'])})"
            lines.append(f"{head} | {tail}")
    if budget:
        lines.append(f"budget: {budget['input_tokens_used']} input tokens used; "
                     f"{budget['input_tokens_before_forced_submit']} left before the forced submission; one more turn "
                     f"costs ~{budget['est_tokens_per_turn']}; about {budget['turns_left_estimate']} exploration "
                     "turn(s) left. Prioritise the open checks that discriminate most.")
    return "\n".join(lines)


def working_view(messages: list[ChatMessage], journal_state: dict[str, Any], journal_tool: str | None,
                 budget: dict[str, int] | None) -> list[ChatMessage]:
    """The request to send (see the module docstring).  ``messages`` is not modified."""
    last_assistant = max((i for i, m in enumerate(messages) if m.role == "assistant"), default=-1)
    keep_ids = decisive_ids(journal_state)
    journal_calls: set[str] = set()
    for m in messages:
        for c in m.tool_calls:
            if c.name == journal_tool:
                journal_calls.add(c.id)
    view: list[ChatMessage] = []
    for i, m in enumerate(messages):
        old = i < last_assistant
        if m.role == "assistant" and m.tool_calls and old:
            calls = tuple(ToolCall(c.id, c.name, '{"recorded":"see STATE"}') if c.id in journal_calls else c
                          for c in m.tool_calls)
            view.append(ChatMessage("assistant", m.content, calls))
        elif m.role == "tool" and old and m.tool_call_id in journal_calls:
            view.append(ChatMessage("tool", _journal_result_digest(m.content or ""), tool_call_id=m.tool_call_id))
        elif m.role == "tool" and old:
            view.append(ChatMessage("tool", digest_tool_result(m.content or "", keep_ids),
                                    tool_call_id=m.tool_call_id))
        else:
            view.append(m)
    if journal_tool is not None:
        view.append(ChatMessage("user", state_block(journal_state, budget)))
    return view
