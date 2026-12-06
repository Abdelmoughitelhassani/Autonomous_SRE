"""Offline provider: a deterministic, rule-based stand-in for an LLM.

It speaks exactly the same protocol as a real model (messages in, tool calls
out) and only uses what the conversation contains (triage + tool results), so
the whole pipeline - harness, guard, workflow, validator, API - runs without a
network or an API key.  It is a test/demo mode and a naive baseline, not an
intelligent diagnosis: the rules below are generic SRE heuristics on the
catalogue's query ids, with no knowledge of the simulator's scenarios.
"""

from __future__ import annotations

import json
from typing import Any

from ..tools.prometheus.families import family_of_query
from ..topology import APP_SERVICES, DEPENDENCIES, series_subject
from .base import ChatMessage, LLMResponse, LLMUsage, ToolCall, ToolChoice, ToolSpec

MAX_SUSPECTS = 2
MAX_CALLS_PER_TURN = 8


def _estimate_tokens(messages: list[ChatMessage]) -> int:
    return sum(len(m.content or "") + sum(len(c.arguments) for c in m.tool_calls) for m in messages) // 4


class OfflineHeuristicLLM:
    name = "offline"
    model = "offline-heuristic-v1"

    async def aclose(self) -> None:
        return None

    async def chat(self, messages: list[ChatMessage], tools: list[ToolSpec], *, tool_choice: ToolChoice,
                   max_tokens: int, timeout_s: float, response_schema: dict[str, Any] | None = None) -> LLMResponse:
        offered = {t.name for t in tools}
        triage = _triage(messages)
        done = {(c.name, c.arguments) for m in messages if m.role == "assistant" for c in m.tool_calls}
        evidence = list(triage.get("evidence", [])) + _anomaly_evidence(triage) + _tool_evidence(messages)

        plan = [] if tool_choice not in ("auto", "required") else _plan(triage, offered, done)
        if plan:
            calls = tuple(ToolCall(id=f"off_{len(done) + i}", name=n, arguments=a)
                          for i, (n, a) in enumerate(plan[:MAX_CALLS_PER_TURN]))
            return self._resp(None, calls, messages)
        findings = _findings(triage, evidence)
        if response_schema is not None:          # structured-output finalisation
            return self._resp(json.dumps(findings), (), messages)
        return self._resp(None, (ToolCall(id=f"off_submit_{len(done)}", name="submit_findings",
                                          arguments=json.dumps(findings)),), messages)

    def _resp(self, content: str | None, calls: tuple[ToolCall, ...], messages: list[ChatMessage]) -> LLMResponse:
        out = sum(len(c.arguments) for c in calls) // 4
        return LLMResponse(content=content, tool_calls=calls, usage=LLMUsage(_estimate_tokens(messages), out),
                           model=self.model, finish_reason="tool_calls")


# --- reading the conversation -----------------------------------------------------------------

def _triage(messages: list[ChatMessage]) -> dict[str, Any]:
    for m in messages:
        if m.role == "user" and m.content and "TRIAGE_JSON: " in m.content:
            line = next(ln for ln in m.content.splitlines() if ln.startswith("TRIAGE_JSON: "))
            return json.loads(line[len("TRIAGE_JSON: "):])
    return {}


def _anomaly_evidence(triage: dict[str, Any]) -> list[dict[str, Any]]:
    """Metrics v2 triage has no evidence block: each anomaly row carries its evidence id and statistics."""
    if triage.get("evidence"):
        return []
    grouped: dict[str, dict[str, Any]] = {}
    for a in triage.get("anomalies", []):
        ev = grouped.setdefault(a["evidence_id"], {"evidence_id": a["evidence_id"], "query": a["query"],
                                                    "unit": None, "series": []})
        labels = {k: a[k] for k in ("service", "target") if a.get(k)}
        ev["series"].append({"labels": labels, **{k: a.get(k) for k in ("baseline_mean", "incident_mean",
                                                                         "incident_max", "change_ratio")}})
    return list(grouped.values())


def _tool_evidence(messages: list[ChatMessage]) -> list[dict[str, Any]]:
    out = []
    for m in messages:
        if m.role != "tool" or not m.content:
            continue
        try:
            body = json.loads(m.content)
        except ValueError:
            continue
        if isinstance(body, dict):
            out.extend({**e, "service": body.get("service")} for e in body.get("evidence", []))
    return out


def _plan(triage: dict[str, Any], offered: set[str], done: set[tuple[str, str]]) -> list[tuple[str, str]]:
    suspects: list[str] = []
    for a in triage.get("anomalies", []):
        s = a.get("service")
        if s in APP_SERVICES and s not in suspects:
            suspects.append(s)
    # Deepest affected service first: a callee explains its callers' symptoms more often than the reverse.
    suspects.sort(key=lambda s: len(DEPENDENCIES.get(s, ())))
    wanted: list[tuple[str, dict[str, Any]]] = []
    for s in suspects[:MAX_SUSPECTS]:
        wanted += [("get_dependency_signals", {"service": s}), ("get_database_signals", {"service": s}),
                   ("get_runtime_signals", {"service": s})]
        wanted += [("get_golden_signals", {"service": t}) for t in DEPENDENCIES.get(s, ())]
    if suspects:
        wanted.append(("get_business_signals", {}))
    calls = [(n, json.dumps(a, sort_keys=True)) for n, a in wanted if n in offered]
    already = {n for n, _ in done}
    if already & {n for n, _ in calls}:      # second turn: the plan was already issued -> submit
        return []
    return [c for c in dict.fromkeys(calls) if c not in done]


# --- building findings ----------------------------------------------------------------------

class _Builder:
    def __init__(self) -> None:
        self.observations: list[dict[str, Any]] = []
        self._by_key: dict[tuple, str] = {}

    def observe(self, ev: dict[str, Any], s: dict[str, Any], signal: str, statement: str,
                service: str | None) -> str:
        key = (ev["evidence_id"], json.dumps(s.get("labels", {}), sort_keys=True))
        if key in self._by_key:
            return self._by_key[key]
        oid = f"o{len(self.observations) + 1}"
        base, inc = s.get("baseline_mean"), s.get("incident_mean")
        direction = "flat"
        if inc is None:
            direction = "absent"
        elif base is None or inc > base * 1.1 + 1e-9:
            direction = "increase"
        elif inc < base * 0.9 - 1e-9:
            direction = "decrease"
        self.observations.append({
            "id": oid, "statement": statement[:300], "service": service if service in APP_SERVICES else None,
            "signal": signal, "direction": direction, "baseline_value": base, "incident_value": inc,
            "unit": (ev.get("unit") or "")[:20] or None, "evidence_ids": [ev["evidence_id"]]})
        self._by_key[key] = oid
        return oid


def _series(evidence: list[dict[str, Any]], query: str) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    return [(ev, s) for ev in evidence if ev.get("query") == query for s in ev.get("series", [])]


def _up(s: dict[str, Any], factor: float = 1.0, floor: float = 0.0) -> bool:
    inc, base = s.get("incident_mean"), s.get("baseline_mean")
    if inc is None or inc <= floor:
        return False
    return base is None or inc > base * (1 + factor) + 1e-9


def _findings(triage: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    b = _Builder()
    hyps: list[dict[str, Any]] = []

    def hyp(summary: str, kind: str, name: str, category: str, conf: float, support: list[str],
            subsystem: str | None = None, peer: str | None = None, refute: str = "") -> None:
        comp = {"kind": kind, "name": name, "subsystem": subsystem, "peer": peer}
        hyps.append({"summary": summary[:400], "component": {k: v for k, v in comp.items() if v is not None},
                     "category": category, "confidence": conf, "supporting_observation_ids": support,
                     "refutation_checks": [refute] if refute else []})

    for ev, s in _series(evidence, "db.acquire_timeouts"):
        svc = s["labels"].get("service")
        if (s.get("incident_max") or 0) > 0 and _up(s):
            o = b.observe(ev, s, "database", f"{svc}: connection pool acquire timeouts appear", svc)
            sup = [o] + [b.observe(e2, s2, "saturation", f"{svc}: pool utilisation rises", svc)
                         for e2, s2 in _series(evidence, "db.pool_utilization")
                         if s2["labels"].get("service") == svc and (s2.get("incident_max") or 0) >= 0.9]
            # an independent symptom on the same service (its own 5xx) makes the claim stronger
            sup += [b.observe(e2, s2, "errors", f"{svc}: 5xx ratio above baseline", svc)
                    for q in ("golden.error_ratio", "triage.error_ratio") for e2, s2 in _series(evidence, q)
                    if s2["labels"].get("service") == svc and _up(s2, 0.5, 0.02)][:1]
            hyp(f"{svc} cannot get database connections from its pool", "service", svc, "database",
                0.75 if len(sup) > 2 else 0.6, sup, "db_pool",
                refute="pool in_use well below max during the window")
    for ev, s in _series(evidence, "db.query_latency_p95_by_operation"):
        svc = s["labels"].get("service") or ev.get("service")
        if _up(s, 1.0, 0.05):
            op = s["labels"].get("operation", "?")
            o = b.observe(ev, s, "database", f"DB p95 latency of operation {op} increased", None)
            hyp(f"slow database queries (operation {op})", "database", "postgres", "database", 0.55, [o],
                "db_queries", refute="query latency flat for every operation")
            break
    for ev, s in _series(evidence, "dep.client_errors_by_type"):
        tgt, etype = s["labels"].get("target"), s["labels"].get("error_type")
        if tgt not in APP_SERVICES or not _up(s):
            continue
        o = b.observe(ev, s, "dependency", f"outbound {etype} errors towards {tgt}", None)
        callee = [(e2, s2) for e2, s2 in _series(evidence, "golden.latency_p95") if s2["labels"].get("service") == tgt]
        if etype == "timeout" and callee:
            e2, s2 = callee[0]
            o2 = b.observe(e2, s2, "latency", f"{tgt} own p95 latency", tgt)
            if _up(s2, 1.0, 0.2):
                hyp(f"{tgt} is slow to answer, its callers time out", "service", tgt, "compute", 0.6, [o, o2],
                    "request_handling", refute=f"{tgt} server-side latency normal")
            else:
                caller = ev.get("service")
                hyp(f"calls from {caller} to {tgt} time out while {tgt} itself looks normal: network path",
                    "network_path", tgt, "network", 0.55, [o, o2],
                    peer=caller if caller in APP_SERVICES else None, refute=f"{tgt} server-side latency also elevated")
        elif etype == "connection_error":
            hyp(f"{tgt} refuses or drops connections", "service", tgt, "process", 0.5, [o], "process",
                refute=f"{tgt} scrape target continuously up")
        else:
            hyp(f"calls to {tgt} fail ({etype})", "service", tgt, "dependency", 0.4, [o])
        break
    for q, label in (("rt.process_restarts", "process restarted"), ("rt.container_restarts", "container restarted")):
        for ev, s in _series(evidence, q):
            svc = s["labels"].get("service") or s["labels"].get("container_name")
            if (s.get("incident_max") or 0) >= 1:      # at least one restart in the window
                o = b.observe(ev, s, "runtime", f"{svc}: {label}", svc)
                hyp(f"{svc} process keeps restarting", "service", svc, "process", 0.6, [o], "process",
                    refute="no restart in the window")
                break
    for ev, s in _series(evidence, "rt.container_cpu"):
        svc = s["labels"].get("container_name")
        if _up(s, 1.0, 0.3):
            o = b.observe(ev, s, "saturation", f"{svc}: container CPU utilisation increased", svc)
            hyp(f"{svc} is CPU-saturated", "service", svc, "compute", 0.55, [o], "cpu",
                refute="CPU utilisation flat")
    for ev, s in _series(evidence, "biz.provider_outcomes"):
        outcome = s["labels"].get("outcome")
        if outcome in ("timeout", "error") and _up(s):
            o = b.observe(ev, s, "dependency", f"payment provider calls ending in {outcome}", "payment-service")
            hyp("the external payment provider is failing", "external_dependency", "payment-provider",
                "dependency", 0.6, [o], refute="provider outcomes all 'approved'")
            break
    for ev, s in _series(evidence, "triage.request_rate"):
        if s["labels"].get("service") == "api-gateway" and _up(s, 1.0, 0.2):
            o = b.observe(ev, s, "traffic", "api-gateway inbound request rate increased", "api-gateway")
            hyp("more incoming traffic than usual", "ingress", "ingress", "traffic", 0.45, [o],
                refute="request rate flat")

    for a in triage.get("anomalies", []):          # keep the triage deviations as observations
        ev = next((e for e in evidence if e["evidence_id"] == a["evidence_id"]), None)
        s = next((x for x in (ev or {}).get("series", [])
                  if series_subject(x["labels"]) == a.get("service")), None)
        if ev and s:
            b.observe(ev, s, _signal(a["query"]), f"{a.get('service')}: {a['reason']}", a.get("service"))

    # Contract (v2): no confidence above 0.7 without two independent signal families.
    by_id = {o["id"]: o for o in b.observations}
    ev_query = {e["evidence_id"]: e.get("query", "") for e in evidence}
    for h in hyps:
        fams = {f for oid in h["supporting_observation_ids"] for eid in by_id[oid]["evidence_ids"]
                for f in family_of_query(ev_query.get(eid, ""))} - {"alerts"}
        if len(fams) < 2:
            h["confidence"] = min(h["confidence"], 0.7)
    hyps.sort(key=lambda h: -h["confidence"])
    hyps = hyps[:3]
    for i, h in enumerate(hyps):
        h["id"] = f"h{i + 1}"
    affected = sorted({o["service"] for o in b.observations if o["service"]})
    status = "anomaly_found" if hyps else ("inconclusive" if b.observations else "no_anomaly")
    summary = (f"Offline heuristic analysis: {len(b.observations)} deviating signals, top hypothesis: "
               f"{hyps[0]['summary']}" if hyps else
               "Offline heuristic analysis: no rule matched the deviations." if b.observations else
               "Offline heuristic analysis: no metric deviates from the baseline.")
    return {"status": status, "summary": summary[:800], "observations": b.observations[:25], "hypotheses": hyps,
            "affected_services": affected,
            "uncertainties": ["offline rule-based mode: no reasoning model was used",
                              "metrics only: logs and traces were not examined"]}


def _signal(query: str) -> str:
    return {"triage.error_ratio": "errors", "triage.latency_p95": "latency", "triage.request_rate": "traffic"}.get(
        query, "availability")
