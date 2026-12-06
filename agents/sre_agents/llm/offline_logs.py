"""Deterministic, rule-based stand-in for an LLM in the Logs Analysis agent (no network, no key).

Used when ``LLM_PROVIDER=offline`` and as a fixed reference in the evaluator.  It is NOT an agentic
evaluation: it always runs the same plan (overview, then the database summary when errors point at the
database), reports every NEW/UP error or warning signature as a finding, copying the tool's numbers, and
selects every persistent candidate computed by the system (one persistent issue per service).
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from .base import ChatMessage, LLMResponse, LLMUsage, ToolCall, ToolChoice, ToolSpec

ROW_NUMBERS = {"incident", "baseline", "change", "log2_ratio", "p"}
SEVERE = {"ERROR", "WARN", "WARNING", "CRITICAL", "FATAL"}
DB_HINTS = ("db_", "database", "pool", "postgres", "sql", "lock", "connection")
MAX_FINDINGS = 12            # = LogsAnalysisOutput.findings max_length (was 6: < 7 severe changes only)
MAX_OBSERVATIONS = 10        # = LogFinding.observations max_length
MAX_PERSISTENT = 6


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


def _anomaly_type(row: dict[str, Any]) -> str:
    text = " ".join(str(v) for v in row.values()).lower()
    if "pool" in text or "exhaust" in text or "saturat" in text:
        return "resource_saturation"
    if "dependency" in text or "upstream" in text or "target" in row:
        return "dependency_failure"
    if any(h in text for h in DB_HINTS):
        return "database"
    if "timeout" in text:
        return "latency"
    return "new_error" if row["change"] == "NEW" else "error_increase"


def plan(results: list[dict[str, Any]]) -> tuple[str, dict[str, Any]] | None:
    """The next tool call, or None to submit."""
    done = {r["tool"] for r in results}
    if "get_log_signatures" not in done:
        return "get_log_signatures", {}
    rows = _severe_rows(results)
    if "get_database_logs" not in done and any(any(h in json.dumps(r).lower() for h in DB_HINTS) for _, r in rows):
        return "get_database_logs", {}
    return None


def _overview_rows(results: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    return [(ev["evidence_id"], row) for r in results
            if r.get("tool") == "get_log_signatures" and r.get("status") == "ok"
            for ev in r.get("evidence", []) if ev.get("status") == "ok" for row in ev.get("signatures", [])]


def _severe_rows(results: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    rows = [(e, row) for e, row in _overview_rows(results)
            if row.get("change") in ("NEW", "UP") and str(row.get("level", "")).upper() in SEVERE]
    rows.sort(key=lambda x: (-x[1]["incident"], x[0]))
    return rows


def _groups(rows: list[tuple[str, dict[str, Any]]]) -> list[list[tuple[str, dict[str, Any]]]]:
    """One finding per row while they fit (up to MAX_FINDINGS); beyond that, rows of the same service and
    anomaly type share a finding (up to MAX_OBSERVATIONS each), so that every severe change is covered."""
    if len(rows) <= MAX_FINDINGS:
        return [[r] for r in rows]
    groups: dict[tuple[str, str], list[list[tuple[str, dict[str, Any]]]]] = {}
    order: list[list[tuple[str, dict[str, Any]]]] = []
    for eid, row in rows:
        key = (str(row.get("service")), _anomaly_type(row))
        chunks = groups.setdefault(key, [])
        if not chunks or len(chunks[-1]) >= MAX_OBSERVATIONS:
            chunks.append([])
            order.append(chunks[-1])
        chunks[-1].append((eid, row))
    return order


def _minutes(results: list[dict[str, Any]]) -> float | None:
    for r in results:
        w = r.get("window")
        if w:
            return (datetime.fromisoformat(w["end"]) - datetime.fromisoformat(w["start"])).total_seconds() / 60
    return None


def _candidates(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The persistent candidates the overview returned (computed by the system, never by this reference)."""
    seen: dict[str, dict[str, Any]] = {}
    for r in results:
        if r.get("tool") == "get_log_signatures" and r.get("status") == "ok":
            for c in (r.get("persistent_candidates") or {}).get("candidates", []):
                seen.setdefault(c["candidate_id"], c)
    return list(seen.values())


def _persistent_issues(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One issue per service, selecting all its candidates (must_report first)."""
    by_service: dict[str, list[dict[str, Any]]] = {}
    for c in sorted(_candidates(results), key=lambda c: (not c["must_report"], -c["incident"], c["candidate_id"])):
        by_service.setdefault(c["service"], []).append(c)
    out = []
    for i, (service, cs) in enumerate(list(by_service.items())[:MAX_PERSISTENT], 1):
        cs = cs[:6]
        names = ", ".join(f"{c['event']}" for c in cs)
        out.append({"id": f"p{i}", "title": f"{service}: errors present in both windows"[:160],
                    "description": f"{service} logs {names} at a similar rate before and during the window: a "
                                   f"problem older than the baseline."[:800],
                    "service": service, "candidate_ids": [c["candidate_id"] for c in cs],
                    "evidence_ids": sorted({c["evidence_id"] for c in cs}), "confidence": 0.7})
    return out


def _sick_baseline(results: list[dict[str, Any]]) -> bool:
    from ..agents.logs_analysis.validation import DEFAULT_THRESHOLDS
    minutes = _minutes(results)
    need = DEFAULT_THRESHOLDS.eligible_lines(minutes) if minutes else 0
    return any(row.get("level") == "ERROR" and (row["baseline"] or 0) >= need for _, row in _overview_rows(results))


def _labels(row: dict[str, Any]) -> dict[str, str]:
    return {k: str(v) for k, v in row.items() if k not in ROW_NUMBERS}


def findings(results: list[dict[str, Any]]) -> dict[str, Any]:
    failed = sorted({ev["evidence_id"] for r in results for ev in r.get("evidence", [])
                     if ev.get("status") == "error"})
    overview = [ev for r in results if r.get("tool") == "get_log_signatures" for ev in r.get("evidence", [])]
    overview_ok = any(ev.get("status") == "ok" for ev in overview)
    complete = bool(overview) and all(ev.get("status") in ("ok", "empty") for ev in overview)
    limitations: dict[str, Any] = {"failed_queries": failed,
                                   "unverified": ["deterministic reference: no causal analysis"]}
    if not overview_ok:
        return {"status": "insufficient_data", "summary": "The log signature overview could not be obtained.",
                "limitations": {**limitations, "missing_data": ["log signatures of the application services"]}}
    if failed:
        limitations["missing_data"] = ["the results of the failed queries"]
    persistent = _persistent_issues(results)
    assessment = "degraded" if persistent else ("healthy" if complete and not _sick_baseline(results) else "unknown")
    extra = {"persistent_issues": persistent, "baseline_assessment": assessment}
    out = []
    for i, group in enumerate(_groups(_severe_rows(results))[:MAX_FINDINGS], 1):
        eid, row = group[0]
        labels = _labels(row)
        name = "|".join(f"{v}" for k, v in labels.items() if k != "service")
        more = f" (+{len(group) - 1} more signature(s) of the same kind)" if len(group) > 1 else ""
        out.append({
            "id": f"f{i}", "title": f"{row['change']} {name} on {labels['service']}{more}"[:160],
            "description": f"{labels['service']} logs {row['incident']} lines of {name} in the incident window "
                           f"vs {row['baseline']} in the baseline{more}.",
            "service": labels["service"], "anomaly_type": _anomaly_type(row),
            "observations": [{"evidence_id": e, "labels": _labels(r), "incident_count": r["incident"],
                              "baseline_count": r["baseline"], "change": r["change"]} for e, r in group],
            "evidence_ids": list(dict.fromkeys(e for e, _ in group)),
            "confidence": 0.8 if row["change"] == "NEW" else 0.6,
            "justification": f"contrast class {row['change']} (log2 ratio {row['log2_ratio']}, p {row['p']})"
                             + (" for the first signature; each observation carries its own class." if more else ".")})
    if not out:
        if not complete:
            return {"status": "inconclusive", "summary": "No new error/warning signature in the services that could "
                    "be read; the overview of some services failed.", "limitations": limitations, **extra}
        return {"status": "no_anomaly", "summary": "No new or increased error/warning log signature"
                + (" (problems present in both windows are listed)." if persistent else "."),
                "limitations": limitations, **extra}
    return {"status": "anomaly_found", "summary": f"{len(out)} error/warning log signature(s) new or increased.",
            "findings": out, "limitations": limitations, **extra,
            "conclusion": {"most_significant": [f["id"] for f in out[:3]]}}


class OfflineLogsLLM:
    name = "offline_logs"
    model = "rules-logs-1"

    async def chat(self, messages: list[ChatMessage], tools: list[ToolSpec], *, tool_choice: ToolChoice,
                   max_tokens: int, timeout_s: float, response_schema: dict | None = None) -> LLMResponse:
        results = _results(messages)
        offered = {t.name for t in tools}
        nxt = plan(results)
        if response_schema is not None:
            return LLMResponse(content=json.dumps(findings(results)), usage=LLMUsage(0, 0), model=self.model)
        if nxt is not None and nxt[0] in offered:
            call = ToolCall(id=f"o{len(results)}", name=nxt[0], arguments=json.dumps(nxt[1]))
        else:
            call = ToolCall(id=f"o{len(results)}", name="submit_findings", arguments=json.dumps(findings(results)))
        return LLMResponse(content=None, tool_calls=(call,), usage=LLMUsage(0, 0), model=self.model)

    async def aclose(self) -> None:
        return None
