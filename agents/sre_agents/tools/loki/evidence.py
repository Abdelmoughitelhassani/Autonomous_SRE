"""Executes catalogue log queries through the guard and records them as ``LogEvidence`` in the common ledger.

Every record keeps its provenance: the catalogue template (``query_id``), the rendered LogQL, the window
(and baseline window), the execution time, counts of what the guard removed (``filtered_entries``) and
whether a limit was hit (``truncated``).  ``ledger.raw[evidence_id]`` holds the *guarded* data the record
was derived from plus the SHA-256 of each upstream Loki response; ``raw_sha256`` fingerprints that blob.
Unguarded Loki content is never stored with a report.  Error records go through the same final check
(``assert_clean``) as data records: nothing is stored if their text still carries a marker.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from ...contracts.common import TimeWindow, utcnow
from ...contracts.evidence import LogBucket, LogCount, LogEvidence, LogSample, make_evidence_id
from ..ledger import EvidenceLedger
from . import catalog
from .client import LogLine, LokiError, LokiReadClient
from .guard import LogQueryDenied, assert_clean, filter_counts, filter_lines, scrub

MAX_SIGNATURES = 200
MAX_SAMPLE_FIELDS = 40


def _iso(ts_ns: int) -> datetime:
    return datetime.fromtimestamp(ts_ns // 10**9, UTC) + timedelta(microseconds=(ts_ns % 10**9) // 1000)


def _sample(e: LogLine, view: dict[str, Any]) -> LogSample:
    fields = {k: str(v) for k, v in sorted(view.items()) if k != "service"}
    return LogSample(timestamp=_iso(e.ts_ns), labels={"service": view["service"]},
                     fields=dict(list(fields.items())[:MAX_SAMPLE_FIELDS]))


class LokiEvidenceCollector:
    def __init__(self, client: LokiReadClient, *, max_entries: int = 200, max_samples: int = 10,
                 max_points: int = 60, min_step_s: int = 30) -> None:
        self._client = client
        self.max_entries = max_entries
        self.max_samples = max_samples
        self._max_points = max_points
        self._min_step_s = min_step_s

    # --- reuse ----------------------------------------------------------------------------------------
    def _reuse(self, ledger: EvidenceLedger, t: catalog.LogQueryTemplate, logql: str,
               window: TimeWindow) -> LogEvidence | None:
        """The record of this EXACT query (same template, LogQL and window) already in this investigation's
        ledger, if it succeeded: it is returned as is (same id, tool, executed_at, raw data), Loki is not
        queried again.  A failed query is retried.  The ledger is per investigation: nothing crosses them."""
        ev = ledger.get(make_evidence_id("loki", t.id, logql, window), source="loki")
        if isinstance(ev, LogEvidence) and ev.status in ("ok", "empty"):
            return ev
        return None

    # --- recording ------------------------------------------------------------------------------------
    def _record(self, ledger: EvidenceLedger, *, t: catalog.LogQueryTemplate, tool: str, logql: str,
                window: TimeWindow, started: float, guarded: dict[str, Any], responses: list[bytes],
                **fields: Any) -> LogEvidence:
        assert_clean(guarded)                                   # fail closed before anything is stored
        raw = json.dumps({"logql": logql, "response_sha256": [hashlib.sha256(r).hexdigest() for r in responses],
                          "guarded": guarded}, sort_keys=True, separators=(",", ":"), default=str).encode()
        ev = LogEvidence(evidence_id=make_evidence_id("loki", t.id, logql, window), source="loki", tool=tool,
                         query_id=t.id, description=t.description, window=window, executed_at=utcnow(),
                         logql=logql, raw_sha256=hashlib.sha256(raw).hexdigest(),
                         duration_ms=int((time.perf_counter() - started) * 1000), **fields)
        return ledger.add(ev, raw)

    def _error(self, ledger: EvidenceLedger, *, t: catalog.LogQueryTemplate, tool: str, logql: str,
               window: TimeWindow, started: float, exc: LokiError) -> LogEvidence:
        error = scrub(exc, 300)
        assert_clean({"error": error, "logql": logql})          # fail closed, as for data records
        ev = LogEvidence(evidence_id=make_evidence_id("loki", t.id, logql, window), source="loki", tool=tool,
                         query_id=t.id, description=t.description, window=window, executed_at=utcnow(),
                         logql=logql, status="error", error=error,
                         duration_ms=int((time.perf_counter() - started) * 1000))
        return ledger.add(ev)

    # --- availability -------------------------------------------------------------------------------
    async def probe(self, at: datetime | None = None) -> tuple[bool, str]:
        """Is Loki answering queries?  ``/ready`` is not trusted (Loki 3.5 reports 503 "Pattern Ingester not
        ready" while queries work): one minimal catalogue query (signature counts of the gateway over 60 s) is
        run instead.  Nothing is recorded; the result says only "ok" or the scrubbed client error."""
        logql = catalog.render(catalog.SIGNATURE_COUNTS, service="api-gateway", range_s=60)
        try:
            await self._client.query_count(logql, at or utcnow())
        except LokiError as exc:
            return False, scrub(exc, 120)
        return True, "ok"

    # --- signatures -----------------------------------------------------------------------------------
    async def signature_counts(self, *, service: str, window: TimeWindow, ledger: EvidenceLedger,
                               tool: str) -> LogEvidence:
        """Lines per signature, incident window vs the equal-length baseline just before it."""
        t = catalog.SIGNATURE_COUNTS
        logql = catalog.render(t, service=service, range_s=int(window.duration_s))
        if (hit := self._reuse(ledger, t, logql, window)) is not None:
            return hit
        base = window.baseline()
        started = time.perf_counter()
        try:
            inc, raw_i = await self._client.query_count(logql, window.end)
            bas, raw_b = await self._client.query_count(logql, base.end)
        except LokiError as exc:
            return self._error(ledger, t=t, tool=tool, logql=logql, window=window, started=started, exc=exc)
        inc_sig, drop_i = filter_counts(inc)
        bas_sig, drop_b = filter_counts(bas)
        keys = sorted(set(inc_sig) | set(bas_sig),
                      key=lambda k: (-(inc_sig.get(k, (None, 0))[1] + bas_sig.get(k, (None, 0))[1]), k))
        counts = [LogCount(labels=(inc_sig.get(k) or bas_sig[k])[0],
                           incident_count=int(inc_sig.get(k, (None, 0.0))[1]),
                           baseline_count=int(bas_sig.get(k, (None, 0.0))[1])) for k in keys[:MAX_SIGNATURES]]
        guarded = {"counts": [c.model_dump() for c in counts]}
        return self._record(ledger, t=t, tool=tool, logql=logql, window=window, started=started, guarded=guarded,
                            responses=[raw_i, raw_b], baseline_window=base,
                            status="ok" if counts else "empty", counts=counts,
                            entries=sum(c.incident_count for c in counts),
                            baseline_entries=sum(c.baseline_count or 0 for c in counts),
                            filtered_entries=drop_i + drop_b, truncated=len(keys) > MAX_SIGNATURES)

    def _step(self, window: TimeWindow) -> int:
        return max(self._min_step_s, int(math.ceil(2 * window.duration_s / self._max_points)))

    async def signature_timeline(self, *, service: str, event: str, level: str | None,
                                 qualifiers: dict[str, str], window: TimeWindow, ledger: EvidenceLedger,
                                 tool: str) -> LogEvidence:
        t = catalog.SIGNATURE_TIMELINE
        step = self._step(window)
        logql = catalog.render(t, service=service, step_s=step,
                               filters=catalog.signature_filters(event, level, qualifiers))
        if (hit := self._reuse(ledger, t, logql, window)) is not None:
            return hit
        base = window.baseline()
        started = time.perf_counter()
        try:
            series, raw = await self._client.query_count_range(logql, base.start + timedelta(seconds=step),
                                                               window.end, step)
        except LokiError as exc:
            return self._error(ledger, t=t, tool=tool, logql=logql, window=window, started=started, exc=exc)
        per_bucket: dict[float, float] = defaultdict(float)
        for s in series:                     # grouped by level only: labels carry nothing else to filter
            for ts, v in s.values:
                per_bucket[ts] += v
        timeline = []
        for ts in sorted(per_bucket):
            start = datetime.fromtimestamp(ts - step, UTC)   # count_over_time at ts covers (ts - step, ts]
            seg = "incident" if start >= window.start else "baseline"
            timeline.append(LogBucket(start=start, segment=seg, count=int(per_bucket[ts])))
        timeline = timeline[-400:]
        inc_n = sum(b.count for b in timeline if b.segment == "incident")
        bas_n = sum(b.count for b in timeline if b.segment == "baseline")
        guarded = {"step_s": step, "timeline": [b.model_dump(mode="json") for b in timeline]}
        return self._record(ledger, t=t, tool=tool, logql=logql, window=window, started=started, guarded=guarded,
                            responses=[raw], baseline_window=base, status="ok" if inc_n + bas_n else "empty",
                            timeline=timeline, entries=inc_n, baseline_entries=bas_n)

    # --- entries --------------------------------------------------------------------------------------
    async def _lines(self, t: catalog.LogQueryTemplate, logql: str, *, start: datetime, end: datetime,
                     window: TimeWindow, ledger: EvidenceLedger, tool: str, keep: int,
                     direction: str = "backward") -> LogEvidence:
        if (hit := self._reuse(ledger, t, logql, window)) is not None:
            return hit
        started = time.perf_counter()
        try:
            lines, raw = await self._client.query_lines(logql, start, end, limit=self.max_entries,
                                                        direction=direction)  # type: ignore[arg-type]
        except LokiError as exc:
            return self._error(ledger, t=t, tool=tool, logql=logql, window=window, started=started, exc=exc)
        kept, dropped = filter_lines(lines)
        samples = [_sample(e, v) for e, v in (kept if direction == "forward" else reversed(kept))][:keep]
        guarded = {"samples": [s.model_dump(mode="json") for s in samples]}
        return self._record(ledger, t=t, tool=tool, logql=logql, window=window, started=started, guarded=guarded,
                            responses=[raw], status="ok" if samples else "empty", samples=samples,
                            entries=len(kept), filtered_entries=dropped,
                            truncated=len(lines) >= self.max_entries or len(kept) > keep)

    async def signature_samples(self, *, service: str, event: str, level: str | None, qualifiers: dict[str, str],
                                window: TimeWindow, ledger: EvidenceLedger, tool: str) -> LogEvidence:
        t = catalog.SIGNATURE_SAMPLES
        logql = catalog.render(t, service=service, filters=catalog.signature_filters(event, level, qualifiers))
        return await self._lines(t, logql, start=window.start, end=window.end, window=window, ledger=ledger,
                                 tool=tool, keep=self.max_samples)

    async def correlated(self, *, request_id: str | None = None, trace_id: str | None = None,
                         window: TimeWindow, ledger: EvidenceLedger, tool: str) -> LogEvidence:
        """Every entry of one request_id (or trace_id), in time order, over baseline + incident."""
        if (request_id is None) == (trace_id is None):
            raise LogQueryDenied("exactly one of request_id / trace_id")
        t = catalog.REQUEST_LOGS if request_id else catalog.TRACE_LOGS
        logql = catalog.render(t, request_id=request_id, trace_id=trace_id)
        return await self._lines(t, logql, start=window.baseline().start, end=window.end, window=window,
                                 ledger=ledger, tool=tool, keep=50, direction="forward")

    async def database(self, *, window: TimeWindow, ledger: EvidenceLedger, tool: str) -> LogEvidence:
        """PostgreSQL log summary, incident vs baseline: groups by app / kind / statement or message class."""
        t = catalog.DATABASE_LOGS
        logql = catalog.render(t)
        if (hit := self._reuse(ledger, t, logql, window)) is not None:
            return hit
        base = window.baseline()
        started = time.perf_counter()
        try:
            inc, raw_i = await self._client.query_lines(logql, window.start, window.end, limit=self.max_entries,
                                                        direction="backward")
            bas, raw_b = await self._client.query_lines(logql, base.start, base.end, limit=self.max_entries,
                                                        direction="backward")
        except LokiError as exc:
            return self._error(ledger, t=t, tool=tool, logql=logql, window=window, started=started, exc=exc)
        kept_i, drop_i = filter_lines(inc)
        kept_b, drop_b = filter_lines(bas)
        group_keys = ("app", "kind", "severity", "statement_kind", "statement_fingerprint", "message")

        def key(v: dict[str, Any]) -> tuple:
            return tuple((k, str(v[k])) for k in group_keys if k in v) + (("tables", ",".join(v.get("tables", []))),)

        groups: dict[tuple, dict[str, Any]] = {}
        for seg, kept in (("incident", kept_i), ("baseline", kept_b)):
            for _, v in kept:
                g = groups.setdefault(key(v), {"incident": 0, "baseline": 0, "durations": []})
                g[seg] += 1
                if seg == "incident" and "duration_ms" in v:
                    g["durations"].append(float(v["duration_ms"]))
        counts = []
        for k, g in sorted(groups.items(), key=lambda kv: (-kv[1]["incident"], -kv[1]["baseline"], kv[0])):
            d = sorted(g["durations"])
            stats = {"duration_ms_max": max(d), "duration_ms_median": d[len(d) // 2]} if d else {}
            counts.append(LogCount(labels={a: b for a, b in k if b != ""}, incident_count=g["incident"],
                                   baseline_count=g["baseline"], stats=stats))
        counts = counts[:MAX_SIGNATURES]
        guarded = {"counts": [c.model_dump() for c in counts]}
        return self._record(ledger, t=t, tool=tool, logql=logql, window=window, started=started, guarded=guarded,
                            responses=[raw_i, raw_b], baseline_window=base, status="ok" if counts else "empty",
                            counts=counts, entries=len(kept_i), baseline_entries=len(kept_b),
                            filtered_entries=drop_i + drop_b,
                            truncated=len(inc) >= self.max_entries or len(bas) >= self.max_entries
                            or len(groups) > MAX_SIGNATURES)
