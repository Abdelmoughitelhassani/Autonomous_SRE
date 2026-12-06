"""Autonomy measures of recorded investigations (EVALUATOR SIDE, from the records only).

What is measured, per agent run (``AgentResult`` in a campaign record):

* ``data_tool_calls`` / ``llm_turns`` / ``journal_steps``;
* ``tool_sequence``: the data tools in call order (distinct sequences across investigations = variety of strategy);
* ``authored_queries``: calls where the model wrote the query content itself - PromQL (``query_metrics``) or a
  filter / keyword / grouping / period combination (``count_logs``, ``log_timeline``, ``search_logs``).  A
  catalogue bundle called with a service name is NOT an authored query, even though it has a variable;
* ``observation_driven_calls``: calls with at least one argument token (service, event, metric, label value,
  request/trace id...) that the model had first seen in an EARLIER TOOL RESULT of the run and that was not in its
  first user message.  Tokens given by the harness up front (e.g. the Metrics v2 triage, which is part of the first
  user message) do not count: a call driven by pre-computed analysis is not an adaptation;
* ``precomputed_driven_calls``: calls whose argument tokens all come from the first user message (harness triage)
  or that copy a ``suggested_calls`` entry returned by a tool (Logs v1 overview);
* ``harness_precomputation``: whether the first user message carried pre-computed analysis (TRIAGE) and whether a
  tool returned deterministic hints (``suggested_calls`` / ``changes_to_report``);
* journal (dynamic agents): hypotheses created / refuted, checks planned / done / not_possible / unresolved,
  commitment rejections.

Limits: token matching is a proxy for "this decision used that observation" - it cannot see intent.  A service name
also appears in the platform topology of the system prompt; only the FIRST USER message (per-incident data) is
treated as "given".  Nothing here judges whether a decision was GOOD: that is the scorer's job.

    python -m sre_eval.autonomy RECORDS_DIR [RECORDS_DIR ...]     (prints JSON)
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path
from statistics import mean
from typing import Any

JOURNAL = "record_investigation_step"
SUBMIT = "submit_findings"
AUTHORED = {"query_metrics", "count_logs", "log_timeline", "search_logs"}
_TOKEN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:\-]{2,}")
_QUOTED = re.compile(r'"([^"]{2,})"')
_METRIC = re.compile(r"\b([a-zA-Z_:][a-zA-Z0-9_:]{3,})\b")
_IGNORE = {"purpose", "true", "false", "none", "null", "all", "incident", "baseline", "rate", "sum", "max", "min", "avg",
           "by", "histogram_quantile", "increase", "count", "le", "newest", "oldest", "event", "level", "service",
           "status", "code", "target", "error_type", "contains", "excludes"}


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return [str(value)] if isinstance(value, str) else []


def _tokens(text: str) -> set[str]:
    return {t for t in _TOKEN.findall(text) if t.lower() not in _IGNORE and not t.replace(".", "").isdigit()}


def _arg_tokens(name: str, args: dict[str, Any]) -> set[str]:
    """The decision-bearing tokens of a call's arguments (never its free-text purpose)."""
    out: set[str] = set()
    for k, v in args.items():
        if k in ("purpose",) or v is None:
            continue
        if k == "promql" and isinstance(v, str):
            out |= set(_QUOTED.findall(v)) | {m for m in _METRIC.findall(v) if m.lower() not in _IGNORE}
        elif isinstance(v, str):
            out |= {v} if len(v) >= 3 and v.lower() not in _IGNORE else set()
        elif isinstance(v, list):
            out |= {x for x in v if isinstance(x, str) and len(x) >= 3 and x.lower() not in _IGNORE}
    return out


def _calls(transcript: list[dict[str, Any]]):
    """Yield (assistant index, call name, arguments dict) and tool results in order."""
    results: dict[str, Any] = {}
    for i, m in enumerate(transcript):
        if m.get("role") == "assistant":
            for c in m.get("tool_calls") or []:
                fn = c.get("function") or {}
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except ValueError:
                    args = {}
                yield ("call", i, fn.get("name"), args, c.get("id"))
        elif m.get("role") == "tool":
            try:
                body = json.loads(m.get("content") or "{}")
            except ValueError:
                body = {}
            results[str(m.get("tool_call_id"))] = body
            yield ("result", i, None, body, m.get("tool_call_id"))


def analyse_run(run: dict[str, Any]) -> dict[str, Any]:
    tr = run.get("transcript") or []
    first_user = next((m.get("content") or "" for m in tr if m.get("role") == "user"), "")
    given = _tokens(first_user)
    observed: set[str] = set()
    suggested: list[dict[str, Any]] = []
    seq, authored, driven, precomputed, data_calls = [], 0, 0, 0, 0
    hints = False
    for kind, _, name, payload, _ in _calls(tr):
        if kind == "result":
            observed |= {t for s in _strings(payload) for t in _tokens(s)}
            if isinstance(payload, dict) and ("suggested_calls" in payload or "changes_to_report" in payload):
                hints = True
                suggested += [c for c in payload.get("suggested_calls", []) if isinstance(c, dict)]
            continue
        if name in (JOURNAL, SUBMIT) or name is None:
            continue
        data_calls += 1
        seq.append(name)
        if name in AUTHORED:
            authored += 1
        toks = _arg_tokens(name, payload)
        if any(t in observed and t not in given for t in toks):
            driven += 1
        elif (toks and toks <= given) or any(s.get("tool") == name and s.get("arguments") == payload
                                             for s in suggested):
            precomputed += 1
    journal = run.get("journal") or []
    steps = [e for e in journal if e.get("type") == "step"]
    ledger: dict[str, Any] = next((e for e in journal if e.get("type") == "check_ledger"),
                                  {"checks": [], "commitment_rejections": 0})
    statuses = Counter(c.get("status") for c in ledger.get("checks") or [])
    hyp_ids = {h["id"] for s in steps for h in s.get("hypotheses", [])}
    refuted = {h["id"] for s in steps for h in s.get("hypotheses", []) if h.get("status") == "refuted"}
    usage = run.get("usage") or {}
    return {
        "agent": run.get("agent"), "agent_version": run.get("agent_version"), "status": run.get("status"),
        "llm_turns": usage.get("llm_calls"), "data_tool_calls": data_calls, "journal_steps": len(steps),
        "tool_sequence": seq, "distinct_tools": len(set(seq)), "authored_queries": authored,
        "observation_driven_calls": driven, "precomputed_driven_calls": precomputed,
        "harness_precomputation": {"triage_in_prompt": "TRIAGE" in first_user, "tool_hints_returned": hints},
        "hypotheses": len(hyp_ids), "hypotheses_refuted": len(refuted),
        "checks": {"planned": sum(statuses.values()), "done": statuses.get("done", 0),
                   "not_possible": statuses.get("not_possible", 0),
                   "unresolved": statuses.get("unresolved", 0) + statuses.get("open", 0)},
        "commitment_rejections": ledger.get("commitment_rejections", 0),
    }


def analyse_records(paths: list[Path]) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    for d in paths:
        for p in sorted(d.glob("*.json")):
            rec = json.loads(p.read_text(encoding="utf-8"))
            for key, agent in (rec.get("agents") or {}).items():
                for k, run in enumerate(agent.get("runs") or [], 1):
                    a = analyse_run(run)
                    a.update(record=p.name, agent_key=key, attempt=k, window=rec.get("window_id"),
                             scenario=rec.get("scenario_id"))
                    runs.append(a)
    by: dict[str, list[dict[str, Any]]] = {}
    for r in runs:
        by.setdefault(f"{r['agent_key']}@{r['agent_version']}", []).append(r)
    summary = {}
    for key, rs in by.items():
        calls = sum(r["data_tool_calls"] for r in rs)
        summary[key] = {
            "runs": len(rs),
            "distinct_tool_sequences": len({tuple(r["tool_sequence"]) for r in rs}),
            "mean_data_tool_calls": round(mean(r["data_tool_calls"] for r in rs), 2),
            "mean_llm_turns": round(mean(r["llm_turns"] or 0 for r in rs), 2),
            "authored_query_share": round(sum(r["authored_queries"] for r in rs) / calls, 3) if calls else None,
            "observation_driven_share": round(sum(r["observation_driven_calls"] for r in rs) / calls, 3) if calls else None,
            "precomputed_driven_share": round(sum(r["precomputed_driven_calls"] for r in rs) / calls, 3) if calls else None,
            "runs_with_triage_in_prompt": sum(r["harness_precomputation"]["triage_in_prompt"] for r in rs),
            "runs_with_tool_hints": sum(r["harness_precomputation"]["tool_hints_returned"] for r in rs),
            "hypotheses_refuted": sum(r["hypotheses_refuted"] for r in rs),
            "checks_planned": sum(r["checks"]["planned"] for r in rs),
            "checks_done": sum(r["checks"]["done"] for r in rs),
            "checks_unresolved": sum(r["checks"]["unresolved"] for r in rs),
        }
    return {"summary": summary, "runs": runs}


if __name__ == "__main__":
    print(json.dumps(analyse_records([Path(a) for a in sys.argv[1:]]), indent=1))
