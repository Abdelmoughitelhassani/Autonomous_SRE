"""Reactive, rule-based TEST POLICY for the Traces Analysis agent (no network, no key, no cost).

WHAT IT IS: a test double standing in for the LLM so the whole harness (runtime, tools, guard, ledger, journal,
commitments, validator, runner, claims) can run end to end on REAL Tempo data without a paid call.  WHAT IT IS
NOT: the agent's intelligence, nor an evaluation of it.  In production the LLM chooses every call.

It is reactive - every decision is derived from the tool results already in the conversation, never from the
incident title, a scenario name or a ground truth:

1. overview: ``trace_stats`` on all services grouped by service and status;
2. picks the row with the strongest change the TOOL reported (errors NEW/UP, avg or p95 latency x1.5, counts
   NEW/UP/GONE/DOWN) - none: ``no_anomaly``;
3. drills into that service grouped by span name / kind / status, picks its most changed operation;
4. searches traces of that operation (failing ones for an error change, slow ones for a latency change);
5. opens the first trace returned and reads which call is slow / failing;
6. rebuilds that service's dependencies over sampled traces, focus vs reference;
7. submits findings whose numbers are copied from the rows it read, a hypothesis (never a conclusion) and its
   limitations.  Journal steps record hypotheses and checks it commits to and then runs.

Each step depends on what the previous one returned (another service, another operation, another trace id,
another callee); with no change at step 2 it stops there.
"""

from __future__ import annotations

import json
from typing import Any

from .base import ChatMessage, LLMResponse, LLMUsage, ToolCall, ToolChoice, ToolSpec

MODEL = "offline-traces-policy"
COMPONENTS = {"api-gateway", "order-service", "payment-service", "inventory-service", "postgres", "redis",
              "payment-provider"}
NUMERIC = ("spans", "error_spans", "avg_ms", "max_ms", "p95_le_ms", "ref_spans", "ref_error_spans", "ref_avg_ms",
           "ref_max_ms", "ref_p95_le_ms")


def _results(messages: list[ChatMessage]) -> list[dict[str, Any]]:
    out = []
    for m in messages:
        if m.role == "tool" and m.content:
            try:
                body = json.loads(m.content)
            except ValueError:
                continue
            if isinstance(body, dict) and "tool" in body:
                out.append(body)
    return out


def _journal(messages: list[ChatMessage]) -> list[dict[str, Any]]:
    """The harness's answers to record_investigation_step (they carry ``open_checks``)."""
    out = []
    for m in messages:
        if m.role == "tool" and m.content:
            try:
                body = json.loads(m.content)
            except ValueError:
                continue
            if isinstance(body, dict) and body.get("status") == "recorded":
                out.append(body)
    return out


def _evidence(r: dict[str, Any]) -> dict[str, Any] | None:
    ev = (r.get("evidence") or [None])[0]
    return ev if isinstance(ev, dict) else None


def _ratio(cur: Any, ref: Any) -> float:
    return cur / ref if isinstance(cur, (int, float)) and isinstance(ref, (int, float)) and ref > 0 else 0.0


def change_of(row: dict[str, Any]) -> tuple[str, float] | None:
    """(kind, strength) of the strongest change of a trace_stats row, as the tool reported it."""
    best: tuple[str, float] | None = None
    if row.get("errors_change") in ("NEW", "UP"):
        best = ("error_increase", 100.0 + row.get("error_spans", 0) - (row.get("ref_error_spans") or 0))
    lat = max(_ratio(row.get("avg_ms"), row.get("ref_avg_ms")), _ratio(row.get("p95_le_ms"), row.get("ref_p95_le_ms")))
    if lat >= 1.5 and (best is None or 50 + lat > best[1]) and row.get("spans", 0) >= 5:
        best = best or ("latency_increase", 50.0 + lat)
    if best is None and row.get("spans_change") in ("NEW", "UP", "GONE", "DOWN"):
        best = ("traffic_change", 10.0 + abs(row.get("spans", 0) - (row.get("ref_spans") or 0)) / 100)
    return best


def _row_obs(ev: dict[str, Any], row: dict[str, Any], kind: str) -> dict[str, Any]:
    labels = {k: str(row[k]) for k in ev.get("group_by", []) if k in row}
    values = {k: row[k] for k in NUMERIC if isinstance(row.get(k), (int, float))}
    obs: dict[str, Any] = {"evidence_id": ev["evidence_id"], "labels": labels, "values": values}
    ch = row.get("errors_change") if kind == "error_increase" else row.get("spans_change")
    if ch:
        obs["change"] = ch
    return obs


class ReactiveTracesPolicy:
    name = "offline"
    model = MODEL

    def __init__(self) -> None:
        self.decisions: list[str] = []          # what it chose and why (for tests and reports)
        self._jr: list[dict[str, Any]] = []

    async def aclose(self) -> None:
        return None

    @staticmethod
    def _resp(*calls: tuple[str, dict[str, Any]]) -> LLMResponse:
        return LLMResponse(content=None, tool_calls=tuple(ToolCall(id=f"p{i}_{n}_{abs(hash(json.dumps(a, sort_keys=True))) % 10**8}",
                                                                   name=n, arguments=json.dumps(a))
                                                          for i, (n, a) in enumerate(calls)),
                           usage=LLMUsage(0, 0), model=MODEL)

    async def chat(self, messages: list[ChatMessage], tools: list[ToolSpec], *, tool_choice: ToolChoice,
                   max_tokens: int, timeout_s: float, response_schema: dict | None = None) -> LLMResponse:
        res = _results(messages)
        self._jr = _journal(messages)
        made_list = [c.name for m in messages if m.role == "assistant" for c in m.tool_calls]
        made = set(made_list)                   # never repeat a call
        by_tool: dict[str, list[dict[str, Any]]] = {}
        for r in res:
            by_tool.setdefault(r["tool"], []).append(r)
        offered = {t.name for t in tools}
        forced = tool_choice not in ("auto", "required") or offered == {"submit_findings"}
        stats = [e for r in by_tool.get("trace_stats", []) if (e := _evidence(r))]
        overview = stats[0] if stats else None
        if overview is None and "trace_stats" not in made and not forced:
            self.decisions.append("overview: all services by service and status")
            return self._resp(
                ("record_investigation_step", {
                    "hypotheses": [{"id": "h1", "statement": "no change in the traces between the periods",
                                    "status": "open"},
                                   {"id": "h2", "statement": "some component's spans fail or slow down",
                                    "status": "open"}],
                    "planned_checks": [{"id": "c1", "hypothesis_ids": ["h1", "h2"], "kind": "discriminate",
                                        "goal": "overview of every service: errors, latency, volume vs reference"}],
                    "next_action": "trace_stats over all services", "decision": "continue",
                    "rationale": "nothing is known yet"}),
                ("trace_stats", {"service": "all", "group_by": ["service", "status"], "purpose": "overview"}))
        cand = None
        if overview and overview.get("status") == "ok":
            scored = [(c, row) for row in overview.get("rows", []) if (c := change_of(row))]
            if scored:
                cand = max(scored, key=lambda x: x[0][1])
        if cand is None:
            self.decisions.append("no change reported by the overview -> no_anomaly / insufficient_data")
            return self._submit_none(overview, res)
        (kind, _), orow = cand
        svc = orow.get("service")
        drill = stats[1] if len(stats) > 1 else None
        if made_list.count("trace_stats") < 2 and not forced:
            self.decisions.append(f"drill into {svc} ({kind})")
            return self._resp(
                ("record_investigation_step", {
                    "hypotheses": [{"id": "h1", "statement": "no change in the traces between the periods",
                                    "status": "weakened", "evidence_ids": [overview["evidence_id"]]},
                                   {"id": "h2", "statement": f"{svc} spans show a {kind.replace('_', ' ')}",
                                    "status": "supported", "evidence_ids": [overview["evidence_id"]]}],
                    "resolved_checks": [{"id": "c1", "outcome": "done", "evidence_ids": [overview["evidence_id"]],
                                         "result": f"strongest change: {svc} {kind}", "effect": "supports"}],
                    "planned_checks": [{"id": "c2", "hypothesis_ids": ["h2"], "kind": "scope",
                                        "goal": f"which operation of {svc} carries the change"}],
                    "next_action": f"trace_stats on {svc} by name, kind, status", "decision": "continue",
                    "rationale": "localise the change"}),
                ("trace_stats", {"service": svc, "group_by": ["name", "kind", "status"],
                                 "purpose": f"operations of {svc}"}))
        drow = None
        if drill and drill.get("status") == "ok":
            sc = [(c, r) for r in drill.get("rows", []) if (c := change_of(r)) and c[0] == kind]
            sc = sc or [(c, r) for r in drill.get("rows", []) if (c := change_of(r))]
            if sc:
                drow = max(sc, key=lambda x: x[0][1])[1]
        searches = [e for r in by_tool.get("search_traces", []) if (e := _evidence(r))]
        if "search_traces" not in made and drow is not None and not forced:
            args: dict[str, Any] = {"service": svc, "name": drow.get("name"), "limit": 5,
                                    "purpose": "representative traces of the changed operation"}
            if kind == "error_increase":
                args["status"] = "error"
            elif kind == "latency_increase" and isinstance(drow.get("ref_max_ms"), (int, float)):
                args["min_duration_ms"] = max(1, int(drow["ref_max_ms"]))
            self.decisions.append(f"search traces of {svc} / {drow.get('name')}")
            return self._resp(
                ("record_investigation_step", {
                    "hypotheses": [{"id": "h2", "statement": f"{svc} spans show a {kind.replace('_', ' ')}",
                                    "status": "supported", "evidence_ids": [drill["evidence_id"]]}],
                    "resolved_checks": [{"id": "c2", "outcome": "done", "evidence_ids": [drill["evidence_id"]],
                                         "result": f"operation {drow.get('name')}", "effect": "supports"}],
                    "planned_checks": [{"id": "c3", "hypothesis_ids": ["h2"], "kind": "discriminate",
                                        "goal": "open a trace: time / failure in the service or in a call it makes"}],
                    "next_action": "search then open a trace", "decision": "continue",
                    "rationale": "see the mechanism in a real request"}),
                ("search_traces", {k: v for k, v in args.items() if v is not None}))
        trace_ids = [t["trace_id"] for s in searches for t in s.get("traces", [])]
        opened = [e for r in by_tool.get("get_trace", []) if (e := _evidence(r))]
        if trace_ids and "get_trace" not in made and not forced:
            self.decisions.append(f"open trace {trace_ids[0]}")
            return self._resp(("get_trace", {"trace_id": trace_ids[0], "max_spans": 60,
                                             "purpose": "where the time / failure is"}))
        deps = [e for r in by_tool.get("trace_dependencies", []) if (e := _evidence(r))]
        if "trace_dependencies" not in made and not forced:
            resolved = ([{"id": "c3", "outcome": "done", "evidence_ids": [opened[0]["evidence_id"]],
                          "result": "trace opened", "effect": "neutral"}] if opened else
                        [{"id": "c3", "outcome": "not_possible", "result": "no matching trace to open",
                          "effect": "not_applicable"}])
            self.decisions.append(f"dependencies of {svc}")
            return self._resp(
                ("record_investigation_step", {
                    "resolved_checks": resolved if drow is not None else [],
                    "planned_checks": [{"id": "c4", "hypothesis_ids": ["h2"], "kind": "independent_signal",
                                        "goal": f"calls made by {svc}: which callee fails / slows vs reference"}],
                    "next_action": "trace_dependencies", "decision": "continue",
                    "rationale": "is the change in the service or in a dependency"}),
                ("trace_dependencies", {"service": svc, "sample": 10, "purpose": f"calls of {svc}"}))
        return self._submit(kind, overview, orow, drill, drow, searches, opened, deps, res, svc)

    # --- submission -------------------------------------------------------------------------------------------
    def _failed(self, res: list[dict[str, Any]]) -> list[str]:
        return sorted({e["evidence_id"] for r in res for e in r.get("evidence", []) if isinstance(e, dict)
                       and e.get("status") == "error"})

    def _journal_close(self, res: list[dict[str, Any]], ev_ids: list[str]) -> tuple[str, dict[str, Any]] | None:
        open_ids: list[str] = self._jr[-1].get("open_checks", []) if self._jr else []
        if not open_ids:
            return None
        return ("record_investigation_step", {
            "resolved_checks": [{"id": c, "outcome": "done", "evidence_ids": ev_ids[-1:],
                                 "result": "run", "effect": "neutral"} if ev_ids else
                                {"id": c, "outcome": "not_possible", "result": "no data", "effect": "not_applicable"}
                                for c in open_ids],
            "next_action": "submit", "decision": "conclude", "rationale": "checks run"})

    def _submit_none(self, overview: dict[str, Any] | None, res: list[dict[str, Any]]) -> LLMResponse:
        failed = self._failed(res)
        ok = overview is not None and overview.get("status") in ("ok", "empty")
        status = "no_anomaly" if ok and overview.get("status") == "ok" else "insufficient_data"
        out = {"status": status, "summary": "The traces show no change between the reference and the focus period."
               if status == "no_anomaly" else "The trace overview could not be obtained.",
               "limitations": {"failed_queries": failed,
                               "missing_data": ["postgres and redis are seen only through client spans"]}}
        calls = []
        if not self._jr:
            calls.append(("record_investigation_step", {
                "hypotheses": [{"id": "h1", "statement": "no change in the traces between the periods",
                                "status": "supported" if status == "no_anomaly" else "open"}],
                "resolved_checks": [{"id": "c1", "outcome": "done", "evidence_ids": [overview["evidence_id"]],
                                     "result": "no change reported", "effect": "supports"}] if ok else [],
                "next_action": "submit", "decision": "conclude", "rationale": "overview shows no change"}))
        elif not ok and "c1" in self._jr[-1].get("open_checks", []):
            calls.append(("record_investigation_step", {
                "resolved_checks": [{"id": "c1", "outcome": "not_possible", "result": "the overview query failed",
                                     "effect": "not_applicable"}],
                "missing_information": ["trace statistics (Tempo query failed)"],
                "next_action": "submit", "decision": "conclude", "rationale": "no data"}))
        elif ok and "c1" in self._jr[-1].get("open_checks", []):
            calls.append(("record_investigation_step", {
                "resolved_checks": [{"id": "c1", "outcome": "done", "evidence_ids": [overview["evidence_id"]],
                                     "result": "no change reported", "effect": "supports"}],
                "next_action": "submit", "decision": "conclude", "rationale": "overview shows no change"}))
        return self._resp(*calls, ("submit_findings", out))

    def _submit(self, kind, overview, orow, drill, drow, searches, opened, deps, res, svc) -> LLMResponse:
        findings = []
        obs = [_row_obs(overview, orow, kind)]
        if drill and drow:
            obs.append(_row_obs(drill, drow, kind))
        ev_ids = list(dict.fromkeys([o["evidence_id"] for o in obs] + [s["evidence_id"] for s in searches
                                                                      if s.get("status") == "ok"][:1]
                                    + [o["evidence_id"] for o in opened if o.get("status") == "ok"][:1]))
        examples = [t["trace_id"] for s in searches for t in s.get("traces", [])][:3]
        what = f"{kind.replace('_', ' ')} on {svc}" + (f" ({drow.get('name')})" if drow else "")
        findings.append({"id": "f1", "title": what[:160], "description": f"Trace statistics show a {what} in the "
                         f"focus period compared with the reference period."[:1200], "service": svc,
                         "anomaly_type": kind, "observations": obs, "evidence_ids": ev_ids,
                         "example_trace_ids": examples, "confidence": 0.6,
                         "justification": "numbers copied from the trace_stats rows cited"})
        dep_note = None
        for d in deps:
            if d.get("status") != "ok" or d.get("reference") is None:
                continue
            best = None
            # follow a failure / slowdown down the call chain: prefer an edge whose callee makes no changed call
            # itself (generic propagation rule: a caller failing because its callee fails is not the origin)
            def changed(e: dict[str, Any]) -> bool:
                fs = e["error_calls"] / e["calls"] if e.get("calls") else 0
                rs = e.get("baseline_error_calls", 0) / e["baseline_calls"] if e.get("baseline_calls") else 0
                return (fs - rs >= 0.02 and fs > 0) or _ratio(e.get("duration_avg_ms"),
                                                              e.get("baseline_duration_avg_ms")) >= 1.5
            callers_changed = {e["caller"] for e in d.get("edges", []) if "baseline_calls" in e and changed(e)}
            edges_sorted = sorted(d.get("edges", []), key=lambda e: e.get("callee") in callers_changed)
            for e in edges_sorted:
                if e.get("callee") in callers_changed and best is not None:
                    continue
                if e.get("callee") not in COMPONENTS or "baseline_calls" not in e:
                    continue
                fs = e["error_calls"] / e["calls"] if e.get("calls") else 0
                rs = e.get("baseline_error_calls", 0) / e["baseline_calls"] if e.get("baseline_calls") else 0
                lat = _ratio(e.get("duration_avg_ms"), e.get("baseline_duration_avg_ms"))
                score = (fs - rs) * 100 if fs - rs >= 0.02 and fs > 0 else (lat if lat >= 1.5 else 0)
                if score and (best is None or score > best[0]):
                    best = (score, e, "dependency_failure" if fs - rs >= 0.02 and fs > 0 else "dependency_latency")
            if best:
                _, e, dk = best
                vals = {k: e[k] for k in ("calls", "error_calls", "duration_avg_ms", "baseline_calls",
                                          "baseline_error_calls", "baseline_duration_avg_ms") if k in e}
                findings.append({"id": "f2", "title": f"calls {e['caller']} -> {e['callee']} changed"[:160],
                                 "description": f"In sampled traces, calls from {e['caller']} to {e['callee']} show a "
                                                f"{dk.replace('_', ' ')} compared with the reference period.",
                                 "service": e["caller"], "dependency": e["callee"], "anomaly_type": dk,
                                 "observations": [{"evidence_id": d["evidence_id"],
                                                   "edge": {"caller": e["caller"], "callee": e["callee"]},
                                                   "values": vals}],
                                 "evidence_ids": [d["evidence_id"]], "confidence": 0.5,
                                 "justification": "sampled traces: shares compared, not totals"})
                dep_note = e["callee"]
                break
        hyp = {"statement": (f"the change seen on {svc} may come from its calls to {dep_note}" if dep_note else
                             f"the change may originate in {svc} itself")[:400],
               "supporting_finding_ids": [f["id"] for f in findings],
               "to_verify": ["metrics of the components involved", "logs of the failing operation"]}
        all_ev = ev_ids + [d["evidence_id"] for d in deps]
        out = {"status": "anomaly_found", "summary": f"Traces show a {what}."[:1200], "findings": findings,
               "limitations": {"failed_queries": self._failed(res),
                               "missing_data": ["postgres and redis are seen only through client spans",
                                                "dependency edges come from sampled traces"]},
               "conclusion": {"most_significant": [f["id"] for f in findings], "hypotheses": [hyp],
                              "further_investigation": ["correlate with metrics and logs"]}}
        calls = []
        close = self._journal_close(res, all_ev)
        if close:
            calls.append(close)
        return self._resp(*calls, ("submit_findings", out))
