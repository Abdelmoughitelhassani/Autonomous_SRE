"""Build a Loki capture for a time window by running the Loki catalogue the way the tools will.

Everything goes through the agent's own Loki client and collector (same rendered LogQL, same limits, same
request keys), so a replay serves exactly the requests a Logs agent can make for this window:

* signature counts of every application service (incident + baseline);
* for each signature that the tools can address (identifier event, no ``_other`` qualifier), the timeline and
  the samples, both for the exact signature and for its event alone, up to ``max_signatures`` per service;
* the request_id / trace_id lookups of the request and trace ids that appear in those samples (bounded);
* the PostgreSQL log summary.

The capture stores the raw Loki responses of those allowlisted queries (the guard runs again on replay).
It never reads the simulator or the ground truth.  A replayed request outside this set is a ``replay_miss``.
"""

from __future__ import annotations

import uuid

import httpx

from sre_agents.contracts.common import TimeWindow
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.client import LokiReadClient
from sre_agents.tools.loki.evidence import LokiEvidenceCollector
from sre_agents.topology import APP_SERVICES

from .capture import Capture, CaptureMeta, CaptureSource, RecordingTransport

DEFAULT_COLLECTOR = {"max_entries": 200, "max_samples": 10, "max_points": 60, "min_step_s": 30}
QUALIFIERS = ("status", "code", "target", "error_type")


def loki_collector(client: LokiReadClient, settings: dict[str, int] | None = None) -> LokiEvidenceCollector:
    return LokiEvidenceCollector(client, **(settings or DEFAULT_COLLECTOR))


async def capture_loki_window(loki_url: str, window: TimeWindow, *, source: CaptureSource,
                              collector_settings: dict[str, int] | None = None, max_signatures: int = 15,
                              max_correlations: int = 10,
                              transport: httpx.AsyncBaseTransport | None = None) -> Capture:
    """``transport``: the real transport by default; tests inject a fake Loki."""
    cs = dict(collector_settings or DEFAULT_COLLECTOR)
    capture = Capture(meta=CaptureMeta(capture_id=uuid.uuid4().hex[:12], source=source, window=window,
                                       backend="loki", collector=cs))
    rec = RecordingTransport(transport or httpx.AsyncHTTPTransport(), capture)
    client = LokiReadClient(loki_url, timeout_s=30, transport=rec)
    collector = loki_collector(client, cs)
    ledger = EvidenceLedger()
    tool = "capture"
    try:
        for service in APP_SERVICES:
            counts = await collector.signature_counts(service=service, window=window, ledger=ledger, tool=tool)
            done: set[tuple] = set()
            for c in counts.counts[:max_signatures]:
                sig = c.labels
                if sig["event"] == "_stdlib_text" or "_other" in sig.values():
                    continue
                quals = {k: sig[k] for k in QUALIFIERS if k in sig}
                level = sig.get("level") if sig.get("level", "").isalpha() else None
                for lv, q in ((level, quals), (None, {})):
                    key = (sig["event"], lv, tuple(sorted(q.items())))
                    if key in done:
                        continue
                    done.add(key)
                    args = dict(service=service, event=sig["event"], level=lv, qualifiers=q, window=window,
                                ledger=ledger, tool=tool)
                    await collector.signature_timeline(**args)
                    await collector.signature_samples(**args)
        request_ids: list[str] = []
        trace_ids: list[str] = []
        for ev in ledger.of_source("loki"):
            for s in getattr(ev, "samples", []):
                for value, bucket in ((s.fields.get("request_id"), request_ids), (s.fields.get("trace_id"), trace_ids)):
                    if value and value not in bucket and len(bucket) < max_correlations:
                        bucket.append(value)
        for rid in request_ids:
            await collector.correlated(request_id=rid, window=window, ledger=ledger, tool=tool)
        for tid in trace_ids:
            await collector.correlated(trace_id=tid, window=window, ledger=ledger, tool=tool)
        await collector.database(window=window, ledger=ledger, tool=tool)
    finally:
        await client.aclose()
    errors = sum(e.status == "error" for e in ledger.all())
    capture.meta.notes.append(f"{len(capture.interactions)} interactions, {len(ledger)} evidence records, "
                              f"{errors} query errors, {len(request_ids)} request_ids, {len(trace_ids)} trace_ids")
    return capture
