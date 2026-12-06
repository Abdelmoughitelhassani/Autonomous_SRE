"""An offline Loki for the evaluator: serves raw captured log entries through Loki's HTTP API.

EVALUATOR ONLY.  The agent never sees this module: it gets a normal ``LokiReadClient`` whose transport is an
``OfflineLoki``, so every request still goes through the client (endpoint allowlist, response validation),
the catalogue and the guard exactly as in production.

* Input: the ``raw_application`` and ``raw_infrastructure`` files of a log capture
  (``eval-data/log-captures/<dataset>/<window>/``).  ``raw_restricted`` (simulator, traffic generator,
  orchestrator, tests: the ground-truth / load plane) is never loaded.  The capture's ``segment`` field
  (baseline / incident: an evaluator label) is dropped on load: only Loki's own fields are kept.
* Queries: only the shapes of the catalogue (``sre_agents.tools.loki.catalog``) are understood; anything else
  is answered as Loki answers a parse error (HTTP 400, plain text).
* Semantics (checked against the real Loki 3.5.1 by ``tests/integration/test_loki_offline_fidelity.py``):
  log queries select ``[start, end)``; ``count_over_time(...[R])`` evaluated at ``t`` counts ``(t - R, t]``;
  ``query_range`` metric points are the multiples of ``step`` from ``floor(start)`` to ``ceil(end)`` (Loki
  aligns them; measured on 3.5.1); series with no line are absent;
  label filters match stream labels and structured metadata; ``|=`` is a substring match on the line.
* Faults (robustness scenarios): ``down`` (connection refused), ``http500`` (plain-text 500), ``malformed``
  (200 with a non-JSON body), ``json_error`` (Loki error envelope), ``empty`` (no data at all),
  ``partial`` (log-line queries fail with 500, counts work), ``one_service`` (every query of
  inventory-service's stream fails with 500, the other services answer), ``flaky_once`` (the FIRST query of
  inventory-service's stream fails with 500, later identical queries succeed: a transient error to recover from).
"""

from __future__ import annotations

import gzip
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import httpx

Fault = Literal["down", "http500", "malformed", "json_error", "empty", "partial", "one_service", "flaky_once"]
FAULTY_SERVICE = 'service_name="inventory-service"'
LOADED_CATEGORIES = ("raw_application", "raw_infrastructure")
NEVER_LOADED = "raw_restricted"

_SEL = re.compile(r'^\{service_name(=~|=)"((?:[^"\\]|\\.)*)"\}')
_STAGE = re.compile(r'^\s*\|\s*([a-z_][a-z0-9_]*)="((?:[^"\\]|\\.)*)"')
_LINE = re.compile(r'^\s*\|=\s*"((?:[^"\\]|\\.)*)"')
_METRIC = re.compile(r"^sum by \(([a-z_, ]+)\) \(count_over_time\((.*)\[([0-9]+)s\]\)\)$", re.DOTALL)


@dataclass(frozen=True)
class Entry:
    ts_ns: int
    stream: dict[str, str]
    metadata: dict[str, str]
    line: str

    def labels(self) -> dict[str, str]:
        return {**self.stream, **self.metadata}


class ParseError(ValueError):
    pass


@dataclass(frozen=True)
class LogSelector:
    op: str
    value: str
    filters: tuple[tuple[str, str], ...]
    contains: tuple[str, ...]

    def matches(self, e: Entry) -> bool:
        svc = e.stream.get("service_name", "")
        if self.op == "=" and svc != self.value:
            return False
        if self.op == "=~" and not re.fullmatch(self.value, svc):
            return False
        labels = e.labels()
        return all(labels.get(k) == v for k, v in self.filters) and all(c in e.line for c in self.contains)


def _unescape(s: str) -> str:
    return s.replace('\\"', '"').replace("\\\\", "\\")


def parse_selector(q: str) -> LogSelector:
    m = _SEL.match(q.strip())
    if not m:
        raise ParseError("selector")
    rest = q.strip()[m.end():]
    filters, contains = [], []
    while rest.strip():
        if (s := _STAGE.match(rest)) is not None:
            filters.append((s.group(1), _unescape(s.group(2))))
        elif (s := _LINE.match(rest)) is not None:
            contains.append(_unescape(s.group(1)))
        else:
            raise ParseError("stage")
        rest = rest[s.end():]
    return LogSelector(m.group(1), _unescape(m.group(2)), tuple(filters), tuple(contains))


def parse_metric(q: str) -> tuple[tuple[str, ...], LogSelector, int]:
    m = _METRIC.match(q.strip())
    if not m:
        raise ParseError("metric")
    by = tuple(x.strip() for x in m.group(1).split(",") if x.strip())
    return by, parse_selector(m.group(2).rstrip()), int(m.group(3))


def load_entries(capture_dir: Path) -> list[Entry]:
    """Application + infrastructure entries of one captured window (never the restricted plane)."""
    out = []
    for cat in LOADED_CATEGORIES:
        path = capture_dir / f"{cat}.jsonl.gz"
        if not path.is_file():
            continue
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                md = (r.get("metadata") or {}).get("structuredMetadata") or {}
                out.append(Entry(ts_ns=int(r["ts_ns"]), stream=dict(r["stream"]), metadata=dict(md), line=r["line"]))
    out.sort(key=lambda e: (e.ts_ns, e.stream.get("service_name", ""), e.line))
    return out


class OfflineLoki(httpx.AsyncBaseTransport):
    def __init__(self, entries: list[Entry], *, fault: Fault | None = None) -> None:
        self._entries = [] if fault == "empty" else list(entries)
        self.fault = fault
        self.requests: list[tuple[str, dict[str, str]]] = []
        self._flaked = False

    @classmethod
    def from_capture(cls, capture_dir: Path, *, fault: Fault | None = None) -> OfflineLoki:
        return cls(load_entries(capture_dir), fault=fault)

    # --- HTTP ------------------------------------------------------------------------------------------
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        self.requests.append((request.url.path, params))
        if self.fault == "down":
            raise httpx.ConnectError("connection refused", request=request)
        if self.fault == "http500":
            return httpx.Response(500, text="internal server error\n", request=request)
        if self.fault == "malformed":
            return httpx.Response(200, content=b"<html>not loki</html>", request=request)
        if self.fault == "json_error":
            return httpx.Response(500, json={"status": "error", "errorType": "internal", "error": "boom"},
                                  request=request)
        if self.fault in ("one_service", "flaky_once") and FAULTY_SERVICE in params.get("query", ""):
            if self.fault == "one_service" or not self._flaked:
                self._flaked = True
                return httpx.Response(500, text="internal server error\n", request=request)
        path = request.url.path
        if path == "/ready":
            return httpx.Response(200, text="ready\n", request=request)
        if request.method != "GET" or path not in ("/loki/api/v1/query", "/loki/api/v1/query_range"):
            return httpx.Response(404, text="404 page not found\n", request=request)
        query = params.get("query", "")
        try:
            if query.startswith("sum by"):
                data = self._metric(path, params)
            else:
                if path != "/loki/api/v1/query_range":
                    raise ParseError("log query on the instant endpoint")
                if self.fault == "partial":
                    return httpx.Response(500, text="internal server error\n", request=request)
                data = self._lines(params)
        except (ParseError, KeyError, ValueError):
            return httpx.Response(400, text="parse error\n", request=request)
        return httpx.Response(200, json={"status": "success", "data": data}, request=request)

    # --- queries ---------------------------------------------------------------------------------------
    def _count(self, by: tuple[str, ...], sel: LogSelector, lo_ns: int, hi_ns: int) -> dict[tuple, int]:
        groups: dict[tuple, int] = defaultdict(int)
        for e in self._entries:
            if lo_ns < e.ts_ns <= hi_ns and sel.matches(e):
                labels = e.labels()
                groups[tuple((k, labels[k]) for k in by if labels.get(k))] += 1
        return groups

    def _metric(self, path: str, params: dict[str, str]) -> dict:
        by, sel, range_s = parse_metric(params["query"])
        r_ns = range_s * 10**9
        if path == "/loki/api/v1/query":
            t = int(params["time"])
            result = [{"metric": dict(k), "value": [t / 1e9, str(n)]}
                      for k, n in sorted(self._count(by, sel, t - r_ns, t).items())]
            return {"resultType": "vector", "result": result}
        start, end = int(params["start"]), int(params["end"])
        step = params["step"]
        if not step.endswith("s"):
            raise ParseError("step")
        step_ns = int(step[:-1]) * 10**9
        if step_ns <= 0:
            raise ParseError("step")
        series: dict[tuple, list] = defaultdict(list)
        t = start - start % step_ns                       # floor(start), then every multiple up to ceil(end)
        last = -(-end // step_ns) * step_ns
        while t <= last:
            for k, n in self._count(by, sel, t - r_ns, t).items():
                series[k].append([t / 1e9, str(n)])
            t += step_ns
        return {"resultType": "matrix", "result": [{"metric": dict(k), "values": v} for k, v in sorted(series.items())]}

    def _lines(self, params: dict[str, str]) -> dict:
        sel = parse_selector(params["query"])
        start, end, limit = int(params["start"]), int(params["end"]), int(params["limit"])
        hits = [e for e in self._entries if start <= e.ts_ns < end and sel.matches(e)]
        backward = params.get("direction", "backward") == "backward"
        hits = (hits[::-1] if backward else hits)[:limit]
        streams: dict[tuple, list] = defaultdict(list)
        for e in hits:
            streams[tuple(sorted(e.stream.items()))].append([str(e.ts_ns), e.line, {"structuredMetadata": e.metadata}])
        return {"resultType": "streams", "result": [{"stream": dict(k), "values": v} for k, v in streams.items()],
                "encodingFlags": ["categorize-labels"]}
