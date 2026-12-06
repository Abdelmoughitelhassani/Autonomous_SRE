"""Tempo evidence: every query a Traces agent ran, exactly as executed, with what the guard let through.

One ``TraceEvidence`` per query execution, id ``tr-`` + sha256(query_id|traceql|window)[:10].  The raw blob kept
in the ledger is the GUARDED data the record was derived from plus the SHA-256 of each upstream Tempo response;
``raw_sha256`` fingerprints that blob.  ``assert_clean`` runs before anything is stored (fail closed).
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from ...contracts.common import TimeWindow, utcnow
from ...contracts.evidence import TraceEvidence, make_evidence_id
from ..ledger import EvidenceLedger
from ..loki.guard import scrub
from .client import TempoError, TempoReadClient
from .guard import assert_clean

QUERY_DESCRIPTIONS = {
    "traces.stats": "Span counts, errors and durations per group chosen by the agent, focus vs reference period",
    "traces.search": "Traces matching the agent's filters (matched spans, guarded)",
    "traces.trace": "One trace: guarded span tree, self times, critical path, cross-service calls",
    "traces.dependencies": "Caller -> callee calls in sampled traces, focus vs reference period",
    "traces.values": "Distinct values of one allowlisted attribute for the agent's filters",
}


class TempoEvidenceCollector:
    def __init__(self, client: TempoReadClient, *, max_search: int = 20, max_trace_spans: int = 150,
                 max_dependency_traces: int = 15) -> None:
        self.client = client
        self.max_search = max_search
        self.max_trace_spans = max_trace_spans
        self.max_dependency_traces = max_dependency_traces

    def reuse(self, ledger: EvidenceLedger, query_id: str, traceql: str, window: TimeWindow) -> TraceEvidence | None:
        """The record of the identical query over the identical period, if this investigation already holds a
        successful one (never re-queried; an error is retried)."""
        ev = ledger.get(make_evidence_id("tempo", query_id, traceql, window), source="tempo")
        return ev if isinstance(ev, TraceEvidence) and ev.status != "error" else None

    def record(self, ledger: EvidenceLedger, *, query_id: str, tool: str, traceql: str, window: TimeWindow,
               started: float, guarded: dict[str, Any], responses: list[bytes], **fields: Any) -> TraceEvidence:
        assert_clean(guarded)
        raw = json.dumps({"traceql": traceql, "response_sha256": [hashlib.sha256(r).hexdigest() for r in responses],
                          "guarded": guarded}, sort_keys=True, separators=(",", ":"), default=str).encode()
        ev = TraceEvidence(evidence_id=make_evidence_id("tempo", query_id, traceql, window), source="tempo", tool=tool,
                           query_id=query_id, description=QUERY_DESCRIPTIONS[query_id], window=window,
                           executed_at=utcnow(), traceql=traceql, raw_sha256=hashlib.sha256(raw).hexdigest(),
                           duration_ms=int((time.perf_counter() - started) * 1000), **fields)
        return ledger.add(ev, raw)

    def error(self, ledger: EvidenceLedger, *, query_id: str, tool: str, traceql: str, window: TimeWindow,
              started: float, exc: TempoError | Exception, **fields: Any) -> TraceEvidence:
        msg = scrub(exc, 300)
        assert_clean({"error": msg, "traceql": traceql})
        ev = TraceEvidence(evidence_id=make_evidence_id("tempo", query_id, traceql, window), source="tempo", tool=tool,
                           query_id=query_id, description=QUERY_DESCRIPTIONS[query_id], window=window,
                           executed_at=utcnow(), traceql=traceql, status="error", error=msg,
                           duration_ms=int((time.perf_counter() - started) * 1000), **fields)
        return ledger.add(ev)
