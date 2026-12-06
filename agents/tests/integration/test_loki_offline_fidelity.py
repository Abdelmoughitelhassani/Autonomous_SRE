"""Fidelity of the evaluator's offline Loki (``sre_eval.loki_offline``) against the real Loki (read-only GETs).

A recent window with application traffic is exported from the real Loki (application + postgres streams only,
kept in memory), served by ``OfflineLoki``, and every Loki tool is run on both: the ledger records must be
identical (counts, buckets, samples, totals, filtered counts, truncation, ids).  This is what makes the
offline evaluation on the October captures a faithful stand-in for the real Loki.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from sre_agents.contracts.common import TimeWindow, utcnow
from sre_agents.tools.base import LokiSource, ObservabilitySources, ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.client import CATEGORIZE, LokiReadClient, normalise_streams, ns
from sre_agents.tools.loki.evidence import LokiEvidenceCollector
from sre_agents.tools.loki.tools import (
    EVENT_PATTERN, DatabaseLogsTool, LogSamplesTool, LogSignatureDetailTool, LogSignaturesTool, NoArgs, RequestArgs,
    RequestLogsTool,
    SignatureArgs, SignaturesArgs, TraceArgs, TraceLogsTool,
)
from sre_agents.topology import APP_SERVICES
from sre_eval.loki_offline import Entry, OfflineLoki

pytestmark = pytest.mark.integration
EXPORT_SELECTOR = '{service_name=~"' + "|".join((*APP_SERVICES, "postgres")) + '"}'
VOLATILE = {"executed_at", "duration_ms", "raw_sha256"}


def _get(loki_url: str, path: str, params: dict) -> dict:
    r = httpx.get(f"{loki_url}{path}", headers=CATEGORIZE, params=params, timeout=60)
    r.raise_for_status()
    return r.json()["data"]


def _busiest_window(loki_url: str) -> TimeWindow:
    """The 10 minutes of the last 7 days with the most api-gateway lines (the sandbox may be nearly idle)."""
    end = utcnow().replace(second=0, microsecond=0)
    data = _get(loki_url, "/loki/api/v1/query_range", {
        "query": 'sum(count_over_time({service_name="api-gateway"}[10m]))',
        "start": str(int((end - timedelta(days=7)).timestamp() * 1e9)), "end": str(int(end.timestamp() * 1e9)),
        "step": "600s"})
    points = [(float(v), t) for s in data["result"] for t, v in s["values"] if float(v) >= 5]
    if not points:
        pytest.skip("no application traffic in Loki over the last 7 days")
    t = datetime.fromtimestamp(max(points)[1], UTC)
    return TimeWindow(start=t - timedelta(minutes=10), end=t)


def _boundary_window(entries: list[Entry]) -> TimeWindow | None:
    """A window ENDING exactly on an application entry: counts at ``end`` include it, line queries do not."""
    for e in sorted(entries, key=lambda x: -x.ts_ns):
        if e.ts_ns % 1000 == 0 and e.stream.get("service_name") == "api-gateway":
            end = datetime.fromtimestamp(e.ts_ns // 10**9, UTC) + timedelta(microseconds=(e.ts_ns % 10**9) // 1000)
            return TimeWindow(start=end - timedelta(minutes=5), end=end)
    return None


def _export(loki_url: str, start: datetime, end: datetime) -> list[Entry]:
    """Every entry of the application + postgres streams in [start, end] (forward pages of 5000)."""
    out: dict[tuple, Entry] = {}
    lo, hi = ns(start), ns(end) + 1                 # exact integers (a float loses the nanoseconds)
    while True:
        lines = normalise_streams(_get(loki_url, "/loki/api/v1/query_range", {
            "query": EXPORT_SELECTOR, "start": str(lo), "end": str(hi), "limit": "5000", "direction": "forward"}))
        for e in lines:
            out[(e.ts_ns, tuple(sorted(e.stream.items())), e.line)] = Entry(e.ts_ns, e.stream, e.metadata, e.line)
        if len(lines) < 5000:
            return list(out.values())
        lo = max(e.ts_ns for e in lines)        # the last ns again: duplicates are merged above


def _ctx(window: TimeWindow, client: LokiReadClient) -> ToolContext:
    return ToolContext(window=window, ledger=EvidenceLedger(),
                       sources=ObservabilitySources(loki=LokiSource(client, LokiEvidenceCollector(client))))


async def _run_all(ctx: ToolContext, sig: SignatureArgs, request_id: str | None, trace_id: str | None) -> None:
    await LogSignaturesTool().run(SignaturesArgs(), ctx)
    await LogSignatureDetailTool().run(sig, ctx)
    await LogSamplesTool().run(sig, ctx)
    await DatabaseLogsTool().run(NoArgs(), ctx)
    if request_id:
        await RequestLogsTool().run(RequestArgs(request_id=request_id), ctx)
    if trace_id:
        await TraceLogsTool().run(TraceArgs(trace_id=trace_id), ctx)


def _records(ctx: ToolContext) -> dict[str, dict]:
    return {e.evidence_id: e.model_dump(mode="json", exclude=VOLATILE) for e in ctx.ledger.all()}


async def test_offline_loki_gives_the_same_evidence_as_the_real_loki(loki_url):
    window = _busiest_window(loki_url)
    await _compare(loki_url, window)


async def test_offline_loki_agrees_on_window_boundaries(loki_url):
    window = _busiest_window(loki_url)
    entries = _export(loki_url, window.baseline().start, window.end)
    bw = _boundary_window(entries)
    if bw is None:
        pytest.skip("no entry with a microsecond timestamp")
    await _compare(loki_url, bw)


async def _compare(loki_url: str, window: TimeWindow) -> None:
    entries = _export(loki_url, window.baseline().start, window.end)
    assert entries, "the export is empty"

    real = LokiReadClient(loki_url, timeout_s=60)
    real_ctx = _ctx(window, real)
    first = await LogSignaturesTool().run(SignaturesArgs(service="api-gateway"), real_ctx)
    rows = first.content["evidence"][0]["signatures"]
    named = [r for r in rows if re.fullmatch(EVENT_PATTERN, r["event"])]
    if not named:
        pytest.skip("no named api-gateway event in the window")
    top = max(named, key=lambda r: r["incident"])
    sig = SignatureArgs(service="api-gateway", event=top["event"], level=top["level"], status=top.get("status"))
    samples = await LogSamplesTool().run(sig, real_ctx)
    entry = next((e for e in samples.content["evidence"][0]["entries"] if "request_id" in e), {})
    request_id, trace_id = entry.get("request_id"), entry.get("trace_id")

    real_ctx = _ctx(window, real)
    await _run_all(real_ctx, sig, request_id, trace_id)
    await real.aclose()
    offline = LokiReadClient("http://loki:3100", transport=OfflineLoki(entries))
    off_ctx = _ctx(window, offline)
    await _run_all(off_ctx, sig, request_id, trace_id)
    await offline.aclose()

    real_records, off_records = _records(real_ctx), _records(off_ctx)
    assert all(r["status"] != "error" for r in real_records.values()), real_records
    assert sorted(real_records) == sorted(off_records)
    for eid, rec in real_records.items():
        assert off_records[eid] == rec, (eid, rec["query_id"])
    kinds = {r["query_id"] for r in real_records.values()}
    assert {"logs.signature_counts", "logs.signature_timeline", "logs.signature_samples", "logs.database"} <= kinds
