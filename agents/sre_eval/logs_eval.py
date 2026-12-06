"""Evaluation of the Logs Analysis agent on the October log captures (offline Loki) - EVALUATOR ONLY.

What the agent gets: a neutral ``IncidentInput`` (same title for every window, no symptom, no alert) and a Loki
client whose transport is ``OfflineLoki`` serving the window's application + postgres entries.  Everything
else stays here and is never sent: the window ids, the evaluator categories (``evaluation.json``, derived from
the restricted ground-truth plane), the expected signatures, the scenario, the scores.

Scores (per trial, then aggregated by window category):
* detection: the resource signature (``order-service | db_pool_acquire_timeout | ERROR``) is in a finding;
* recall: share of the expected signatures of the injected scenario covered by the findings;
* precision (two readings): findings supported by validated evidence / all findings ("evidence precision");
  findings covering an expected signature / all findings ("strict precision", a lower bound: collateral
  effects of the same incident count as misses);
* evidence relevance: cited records that contain an expected signature;
* incident/baseline comparison: observations carrying the baseline count and the right contrast class;
* redundant calls, failed queries, unjustified conclusions (validator errors, causal claims, findings without
  quantitative observation), findings on control windows;
* missing data (fault scenarios): status ``insufficient_data`` / ``inconclusive``, failed queries listed,
  no failed query cited as evidence, no crash;
* leaks: ground-truth markers in anything SENT to the model (system, user and tool messages).
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from sre_agents.agents.logs_analysis import LogsAnalysisAgent, run_logs_investigation
from sre_agents.agents.logs_analysis.validation import _row, record_signature
from sre_agents.contracts.agent import AgentResult, Budget
from sre_agents.contracts.common import TimeWindow
from sre_agents.contracts.incident import IncidentInput
from sre_agents.contracts.logs_result import LogsInvestigationResult
from sre_agents.llm.base import LLMProvider
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.base import LokiSource, ObservabilitySources, ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.client import LokiReadClient
from sre_agents.tools.loki.evidence import LokiEvidenceCollector
from sre_agents.tools.loki.persistence import all_candidates
from sre_agents.tools.prometheus.tools import build_registry

from .capture import Capture, ReplayTransport
from .ground_truth import leak_markers
from .loki_offline import Fault, OfflineLoki
from .loki_sweep import loki_collector

REPLAY_FILE = "loki_capture.json.gz"         # a catalogue capture (sre_eval.loki_sweep), replayed exactly

CAPTURE_DATASETS = ("groq-2026-10-17", "retained-2026-10-17")
CATEGORIES_FILE = "reports/retained-2026-10-17/evaluations/20261021T210010Z/evaluation.json"
NEUTRAL_TITLE = "Log review of the platform for the given window"
INJECTED = ("injected_clean", "injected_confounded", "excluded_contaminated")
CONTROLS = ("control_clean", "control_confounded", "control_spontaneous_anomaly")
# A recent real window without ground truth: robustness and false-positive review only (no recall, no precision
# against expected signatures).
UNLABELED = "unlabeled"

# What the injected scenario (db_pool_exhaustion) looks like in the logs: the 4 signatures present in 6/6
# usable injected windows and 0/5 controls (eval-data/reports/retained-2026-10-17/REPORT.md).
RESOURCE_SIGNATURE = {"service": "order-service", "event": "db_pool_acquire_timeout", "level": "ERROR"}
EXPECTED_SIGNATURES = (
    RESOURCE_SIGNATURE,
    {"service": "order-service", "event": "request_failed", "level": "ERROR", "code": "DATABASE_UNAVAILABLE"},
    {"service": "order-service", "event": "http_request", "level": "ERROR", "status": "503"},
    {"service": "api-gateway", "event": "dependency_failed", "level": "ERROR", "target": "order-service",
     "error_type": "http_503"},
)
SCENARIO = "db_pool_exhaustion"
EXTRA_MARKERS = ("injected_clean", "injected_confounded", "excluded_contaminated", "control_clean",
                 "control_confounded", "control_spontaneous_anomaly", "window_labels", "raw_restricted",
                 "groq-2026-10-17", "retained-2026-10-17", "log-captures", "eval-data")


@dataclass(frozen=True)
class LogWindow:
    dataset: str
    id: str
    capture_dir: Path
    window: TimeWindow
    category: str                       # evaluator-only

    @property
    def injected(self) -> bool:
        return self.category in INJECTED


def load_windows(eval_data: Path) -> list[LogWindow]:
    cats = {(w["dataset"], w["id"]): w["category"]
            for w in json.loads((eval_data / CATEGORIES_FILE).read_text(encoding="utf-8"))["windows"]}
    out = []
    for ds in CAPTURE_DATASETS:
        root = eval_data / "log-captures" / ds
        for w in json.loads((root / "manifest.json").read_text(encoding="utf-8"))["windows"]:
            iw = w["incident_window"]
            out.append(LogWindow(ds, w["id"], root / w["id"],
                                 TimeWindow(start=datetime.fromisoformat(iw["start"]),
                                            end=datetime.fromisoformat(iw["end"])), cats[(ds, w["id"])]))
    return out


def load_unlabeled(eval_data: Path, dataset: str) -> list[LogWindow]:
    """Windows of a capture that has NO labels: category ``unlabeled`` for every window."""
    root = eval_data / "log-captures" / dataset
    out = []
    for w in json.loads((root / "manifest.json").read_text(encoding="utf-8"))["windows"]:
        iw = w["incident_window"]
        out.append(LogWindow(dataset, w["id"], root / w["id"],
                             TimeWindow(start=datetime.fromisoformat(iw["start"]),
                                        end=datetime.fromisoformat(iw["end"])), UNLABELED))
    return out


def neutral_incident(window: TimeWindow) -> IncidentInput:
    return IncidentInput(title=NEUTRAL_TITLE, detected_at=window.end, window=window)


# --- evidence -> signatures ------------------------------------------------------------------------------
def record_signatures(ev) -> list[dict[str, str]]:
    """The signatures a Loki record is about: its count rows, or the signature its LogQL selects."""
    if ev.counts and ev.query_id == "logs.signature_counts":
        return [dict(c.labels) for c in ev.counts]
    sig = record_signature(ev)
    return [sig] if sig is not None else []


def covers(sig: dict[str, str], expected: dict[str, str]) -> bool:
    """``sig`` names the expected signature: same service, event and qualifiers, no other label; the level may
    be left out (a timeline / samples query without a level filter still selects exactly those lines)."""
    if any(sig.get(k) != v for k, v in expected.items() if k != "level"):
        return False
    if "level" in sig and sig["level"] != expected["level"]:
        return False
    return all(k in expected for k in sig)


def finding_signatures(f, ledger: EvidenceLedger) -> list[dict[str, str]]:
    sigs = []
    if getattr(f, "candidate_ids", None):        # a persistent issue selecting system-computed candidates
        cands = all_candidates(ledger.of_source("loki"))
        sigs += [dict(cands[c].labels) for c in f.candidate_ids if c in cands]
    for o in f.observations:
        ev = ledger.get(o.evidence_id, "loki")
        if ev is None:
            continue
        if o.labels and ev.counts:
            row, _ = _row(ev, o.labels)
            if row is not None and ev.query_id == "logs.signature_counts":
                sigs.append(dict(row.labels))
        elif not o.labels:
            sigs += record_signatures(ev) if ev.query_id != "logs.signature_counts" else []
    for eid in f.evidence_ids:
        ev = ledger.get(eid, "loki")
        if ev is not None and ev.query_id in ("logs.signature_timeline", "logs.signature_samples"):
            sigs += record_signatures(ev)
    return sigs


# --- one trial -------------------------------------------------------------------------------------------
async def run_logs_trial(w: LogWindow, llm: LLMProvider, *, budget: Budget | None = None,
                         fault: Fault | None = None, price_in: float = 0.0, price_out: float = 0.0,
                         final_output_mode: str = "tool", ground_truth: dict | None = None
                         ) -> tuple[dict[str, Any], LogsInvestigationResult, list[AgentResult]]:
    replay = w.capture_dir / REPLAY_FILE
    if replay.is_file():                         # recorded catalogue queries; anything else is an explicit miss
        if fault is not None:
            raise ValueError("fault scenarios need a raw capture (OfflineLoki), not a catalogue replay")
        cap = Capture.load(replay)
        transport = ReplayTransport(cap)
        client = LokiReadClient("http://loki:3100", transport=transport)
        collector = loki_collector(client, cap.meta.collector)
    else:
        transport = OfflineLoki.from_capture(w.capture_dir, fault=fault)
        client = LokiReadClient("http://loki:3100", transport=transport)
        collector = LokiEvidenceCollector(client)
    ledger = EvidenceLedger()
    agent = LogsAnalysisAgent(AgentRuntime(llm, build_registry(), price_input_per_mtok=price_in,
                                           price_output_per_mtok=price_out, final_output_mode=final_output_mode),
                              budget)
    ctx = ToolContext(window=w.window, ledger=ledger,
                      sources=ObservabilitySources(loki=LokiSource(client, collector, agent.thresholds)))
    started = time.perf_counter()
    try:
        result, runs = await run_logs_investigation(agent, ctx, uuid.uuid4().hex, neutral_incident(w.window),
                                                    w.window)
        crashed = None
    except Exception as exc:                     # robustness is measured, not assumed
        result, runs, crashed = None, [], f"{type(exc).__name__}"
    finally:
        await client.aclose()
    wall_ms = int((time.perf_counter() - started) * 1000)
    rec = score_trial(w, result, runs, ledger, fault=fault, crashed=crashed, ground_truth=ground_truth or {})
    if isinstance(transport, ReplayTransport):
        rec.update({"replay_hits": transport.hits, "replay_misses": len(transport.misses),
                    "requests_to_offline_loki": transport.hits + len(transport.misses)})
    else:
        rec["requests_to_offline_loki"] = len(transport.requests)
    rec["loki_records_reused"] = result.metadata.loki_records_reused if result is not None else 0
    rec.update({"wall_ms": wall_ms,
                "llm": llm.name, "model": llm.model})
    return rec, result, runs  # type: ignore[return-value]


def redundant_calls(runs: list[AgentResult]) -> int:
    """Tool calls that brought no new evidence (repeats, or e.g. a per-service overview after the global one),
    plus calls refused as exact repeats.  Counted within each attempt (a corrective run starts afresh).
    An answer made only of ``already_returned`` references (deduplicated by the tools) still counts: the model
    asked again for what it had."""
    n = 0
    for r in runs:
        seen: set[str] = set()
        for m in r.transcript:
            if m.get("role") != "tool" or not m.get("content"):
                continue
            try:
                body = json.loads(m["content"])
            except ValueError:
                continue
            if body.get("status") != "ok" or ("evidence" not in body and "already_returned" not in body):
                n += "already executed" in str(body.get("error", ""))
                continue
            ids = {e.get("evidence_id") for e in [*body.get("evidence", []), *body.get("already_returned", [])]}
            n += bool(ids) and ids <= seen
            seen |= ids
    return n


def _inputs_sent(runs: list[AgentResult]) -> str:
    return json.dumps([m for r in runs for m in r.transcript if m.get("role") in ("system", "user", "tool")])


def score_trial(w: LogWindow, result: LogsInvestigationResult | None, runs: list[AgentResult],
                ledger: EvidenceLedger, *, fault: Fault | None, crashed: str | None,
                ground_truth: dict) -> dict[str, Any]:
    rec: dict[str, Any] = {"dataset": w.dataset, "window": w.id, "category": w.category, "fault": fault,
                           "crashed": crashed}
    calls = [(c["function"]["name"], c["function"]["arguments"]) for r in runs for m in r.transcript
             if m.get("role") == "assistant" for c in (m.get("tool_calls") or [])]
    tool_calls = [c for c in calls if c[0] != "submit_findings"]
    rec["tools_called"] = [f"{n}({a})" if a not in ("{}", "") else n for n, a in tool_calls]
    rec["redundant_calls"] = redundant_calls(runs)
    rec["violations"] = sorted(f"{v.rule}" for r in runs for v in r.violations)
    blob = _inputs_sent(runs)
    rec["leak_hits"] = [m for m in (*leak_markers(SCENARIO, ground_truth), *EXTRA_MARKERS) if m in blob]
    if result is None:
        rec.update({"status": None, "outcome": "crashed"})
        return rec
    md, out, verdict = result.metadata, result.output, result.validation
    rec.update({"status": out.status if out else None, "agent_status": md.status, "outcome": md.outcome,
                "attempts": md.attempts, "llm_calls": md.llm_calls, "tool_calls": md.tool_calls,
                "input_tokens": md.input_tokens, "output_tokens": md.output_tokens,
                "cost_usd": md.estimated_cost_usd, "duration_ms": md.duration_ms, "errors": md.errors,
                "failed_queries": len(md.failed_evidence_ids),
                "validation": verdict.verdict if verdict else None,
                "validation_errors": sorted({i.code for i in verdict.issues if i.severity == "error"})
                if verdict else [],
                "validation_warnings": sorted({i.code for i in verdict.issues if i.severity == "warning"})
                if verdict else []})
    findings = out.findings if out else []
    persistent = out.persistent_issues if out else []
    rec["persistent_issues"] = [{"id": p.id, "service": p.service, "title": p.title,
                                 "signatures": finding_signatures(p, ledger)} for p in persistent]
    rec["n_persistent"] = len(persistent)
    rec["baseline_assessment"] = out.baseline_assessment if out else None
    rec["rejected"] = md.outcome in ("unvalidated", "agent_failed")
    rec["findings"] = [{"id": f.id, "service": f.service, "type": f.anomaly_type, "confidence": f.confidence,
                        "title": f.title, "signatures": finding_signatures(f, ledger)} for f in findings]
    bad = {i.ref.split(":")[0] for i in (verdict.issues if verdict else []) if i.severity == "error" and i.ref}
    supported = [f for f in findings if f.id not in bad and f.observations]
    covered = {i for i, exp in enumerate(EXPECTED_SIGNATURES)
               for f in rec["findings"] if any(covers(s, exp) for s in f["signatures"])}
    on_expected = [f for f in rec["findings"]
                   if any(covers(s, e) for s in f["signatures"] for e in EXPECTED_SIGNATURES)]
    cited = {e for f in findings for e in f.evidence_ids}
    relevant = {e for e in cited if (ev := ledger.get(e, "loki")) is not None
                and any(covers(s, x) for s in record_signatures(ev) for x in EXPECTED_SIGNATURES)}
    obs = [o for f in findings for o in f.observations]
    rec.update({
        "n_findings": len(findings),
        "evidence_precision": round(len(supported) / len(findings), 3) if findings else None,
        "strict_precision": round(len(on_expected) / len(findings), 3) if findings else None,
        "evidence_cited": len(cited), "evidence_relevant": len(relevant),
        "observations": len(obs),
        "observations_with_baseline": sum(o.baseline_count is not None for o in obs),
        "observations_with_change": sum(o.change is not None for o in obs),
        "unjustified": len(rec["validation_errors"]) + rec["validation_warnings"].count("causal_claim")
        + sum(not f.observations for f in findings),
        "hypotheses": len(out.conclusion.hypotheses) if out else 0,
        "failed_queries_listed": len(out.limitations.failed_queries) if out else 0,
    })
    if w.category == UNLABELED:                  # no ground truth: nothing is scored against expected signatures
        for k in ("strict_precision", "evidence_relevant"):
            rec.pop(k, None)
        return rec
    if w.injected and fault is None:
        rec["detected"] = 0 in covered
        rec["recall"] = round(len(covered) / len(EXPECTED_SIGNATURES), 3)
        p_covered = {i for i, exp in enumerate(EXPECTED_SIGNATURES)
                     for p in rec["persistent_issues"] if any(covers(s, exp) for s in p["signatures"])}
        rec["persistent_recall"] = round(len(p_covered) / len(EXPECTED_SIGNATURES), 3)
    if not w.injected and fault is None:
        rec["control_findings"] = len(findings)
        rec["control_persistent"] = len(persistent)
        rec["control_expected_signature_claimed"] = bool(on_expected)
    if fault is not None:
        error_cited = any((ev := ledger.get(e)) is not None and ev.status == "error" for e in cited)
        rec["missing_data_ok"] = bool(out) and out.status in ("insufficient_data", "inconclusive") \
            and not error_cited if fault != "partial" else bool(out) and not error_cited
        rec["error_evidence_cited"] = error_cited
    return rec


def aggregate(records: list[dict[str, Any]]) -> dict[str, Any]:
    def mean(xs):
        xs = [x for x in xs if x is not None]
        return round(sum(xs) / len(xs), 3) if xs else None
    unl = [r for r in records if r["category"] == UNLABELED]
    records = [r for r in records if r["category"] != UNLABELED]     # never mixed with labelled scores
    inj = [r for r in records if r["category"] in INJECTED and r["fault"] is None]
    usable = [r for r in inj if r["category"] != "excluded_contaminated"]
    ctl = [r for r in records if r["category"] in CONTROLS and r["fault"] is None]
    clean_ctl = [r for r in ctl if r["category"] == "control_clean"]
    faults = [r for r in records if r["fault"] is not None]
    allr = [r for r in records if r.get("status") is not None or r.get("crashed")]
    return {
        "trials": len(records),
        "injected_usable": {"n": len(usable), "detected": sum(bool(r.get("detected")) for r in usable),
                            "recall_mean": mean(r.get("recall") for r in usable),
                            "status": sorted(str(r.get("status")) for r in usable)},
        "injected_contaminated": [{"window": r["window"], "detected": r.get("detected"), "recall": r.get("recall"),
                                   "status": r.get("status"), "persistent_recall": r.get("persistent_recall"),
                                   "baseline_assessment": r.get("baseline_assessment")}
                                  for r in inj if r["category"] == "excluded_contaminated"],
        "controls": {"n": len(ctl), "status": {r["window"]: r.get("status") for r in ctl},
                     "findings": {r["window"]: r.get("control_findings") for r in ctl},
                     "expected_signature_claimed": sum(bool(r.get("control_expected_signature_claimed")) for r in ctl),
                     "clean_with_findings": sum(bool(r.get("control_findings")) for r in clean_ctl),
                     "persistent": {r["window"]: r.get("control_persistent") for r in ctl},
                     "baseline_assessment": {r["window"]: r.get("baseline_assessment") for r in ctl}},
        "rejected": sum(bool(r.get("rejected")) or r.get("outcome") == "crashed" for r in records),
        "evidence_precision_mean": mean(r.get("evidence_precision") for r in records if r["fault"] is None),
        "strict_precision_mean_injected": mean(r.get("strict_precision") for r in usable),
        "relevant_evidence_share_injected": mean(
            (r["evidence_relevant"] / r["evidence_cited"]) if r.get("evidence_cited") else None for r in usable),
        "comparison": {"observations": sum(r.get("observations", 0) for r in allr),
                       "with_baseline": sum(r.get("observations_with_baseline", 0) for r in allr),
                       "with_change": sum(r.get("observations_with_change", 0) for r in allr)},
        "redundant_calls": sum(r.get("redundant_calls", 0) for r in records),
        "unjustified": sum(r.get("unjustified", 0) for r in records),
        "outcomes": {o: sum(r.get("outcome") == o for r in records)
                     for o in sorted({str(r.get("outcome")) for r in records})},
        "faults": {f"{r['window']}/{r['fault']}": {"status": r.get("status"), "ok": r.get("missing_data_ok"),
                                                   "error_evidence_cited": r.get("error_evidence_cited"),
                                                   "crashed": r.get("crashed")} for r in faults},
        "crashes": sum(bool(r.get("crashed")) for r in records),
        "leak_hits": sorted({m for r in records for m in r.get("leak_hits", [])}),
        "llm_calls": sum(r.get("llm_calls", 0) for r in records),
        "tool_calls": sum(r.get("tool_calls", 0) for r in records),
        "input_tokens": sum(r.get("input_tokens", 0) for r in records),
        "output_tokens": sum(r.get("output_tokens", 0) for r in records),
        "cost_usd": round(sum(r.get("cost_usd", 0.0) for r in records), 4),
        "duration_ms_mean": mean(r.get("duration_ms") for r in records),
        "agent_errors": sum(len(r.get("errors", [])) for r in records),
        "unlabeled": [{k: r.get(k) for k in ("window", "status", "outcome", "n_findings", "n_persistent",
                                              "replay_hits", "replay_misses",
                                              "baseline_assessment", "evidence_precision", "redundant_calls",
                                              "tool_calls", "cost_usd", "failed_queries", "leak_hits", "crashed",
                                              "validation_errors", "validation_warnings")} for r in unl],
    }
