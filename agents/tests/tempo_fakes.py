"""A fake Tempo (httpx MockTransport) over synthetic traces, and an adversarial span corpus.

``FakeTempo`` evaluates the subset of TraceQL the Tempo tools render (one span selector of ``&&``-joined
conditions; ``select(...)``; ``count_over_time()`` / ``sum|max|histogram_over_time(duration)`` ``by (...)``) over
in-memory spans, and answers the four read endpoints in Tempo 2.8's JSON shapes (trace ids without leading zeros,
OTLP JSON traces, metric samples at step multiples).  Failure modes: ``fail`` (HTTP 500), ``malformed`` (not
JSON), ``timeout``, ``oversize``.

``build_traces(start, end, fault=...)`` generates one checkout request every ``every_s`` seconds:
api-gateway -> order-service (-> postgres INSERT) -> payment-service -> payment-provider (synthetic-psp), plus an
inventory lookup.  ``fault`` changes the INCIDENT period only:

* ``"psp_timeout"``: the provider call times out (3 s, error), errors propagate to the callers;
* ``"inventory_slow"``: inventory-service's database call takes 900 ms;
* ``None``: no change (control).

``hostile=True`` adds spans that must never reach an agent (simulator component, ``/internal`` fault route, SQL
with ``pg_sleep``, IP addresses, secrets) - see ``test_tempo_tools``.
"""

from __future__ import annotations

import json
import math
import random
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qsl, unquote, urlparse

import httpx

END = datetime(2026, 11, 20, 12, 8, tzinfo=UTC)
START = END - timedelta(minutes=8)          # baseline: the 8 minutes before


def ns(t: datetime) -> int:
    return int(round(t.timestamp() * 1e9))


@dataclass
class FSpan:
    trace_id: str
    span_id: str
    parent: str | None
    service: str
    name: str
    kind: str                    # server / client / internal
    status: str                  # ok / error / unset
    start: int
    end: int
    attrs: dict[str, str] = field(default_factory=dict)
    events: list[dict[str, str]] = field(default_factory=list)
    status_message: str = ""

    @property
    def duration_s(self) -> float:
        return (self.end - self.start) / 1e9


class _Ids:
    def __init__(self, seed: int) -> None:
        self.r = random.Random(seed)

    def trace(self) -> str:
        return "%032x" % self.r.getrandbits(128)

    def span(self) -> str:
        return "%016x" % self.r.getrandbits(64)


def build_traces(start: datetime, end: datetime, *, fault: str | None = None, every_s: float = 10.0,
                 hostile: bool = False, seed: int = 7) -> list[FSpan]:
    """Spans of the baseline AND the incident period (``start`` .. ``end`` is the incident window)."""
    ids = _Ids(seed)
    spans: list[FSpan] = []
    t = start - (end - start)
    i = 0
    while t < end:
        incident = t >= start
        tid = ids.trace()
        if i == 0:
            tid = "0" + tid[1:]                     # a leading zero: Tempo will drop it
        t0 = ns(t)
        ms = 1_000_000
        psp_fail = incident and fault == "psp_timeout"
        inv_slow = incident and fault == "inventory_slow"
        psp_d = 3000 * ms if psp_fail else 40 * ms
        inv_db = 900 * ms if inv_slow else 2 * ms
        gw, gwc, osrv, odb, oinv, inv, invdb, opay, pay, psp = (ids.span() for _ in range(10))
        cur = t0 + 1 * ms
        inv_start = cur
        inv_end = inv_start + inv_db + 4 * ms
        pay_start = inv_end + 1 * ms
        pay_end = pay_start + psp_d + 6 * ms
        o_end = pay_end + 3 * ms
        g_end = o_end + 1 * ms
        err = "error" if psp_fail else "unset"
        spans += [
            FSpan(tid, gw, None, "api-gateway", "POST /api/v1/orders", "server", err, t0, g_end + 1 * ms,
                  {"http.route": "/api/v1/orders", "http.request.method": "POST",
                   "http.response.status_code": "502" if psp_fail else "201", "client.address": "172.18.0.17",
                   "user_agent.original": "sre-traffic-generator/1.0", "url.path": "/api/v1/orders"}),
            FSpan(tid, gwc, gw, "api-gateway", "POST", "client", err, t0 + ms // 2, g_end,
                  {"http.request.method": "POST", "server.address": "order-service:8000",
                   **({"error.type": "502"} if psp_fail else {})}),
            FSpan(tid, osrv, gwc, "order-service", "POST /orders", "server", err, t0 + ms // 2 + 10, o_end,
                  {"http.route": "/orders", "http.request.method": "POST",
                   "http.response.status_code": "502" if psp_fail else "201"}),
            FSpan(tid, oinv, osrv, "order-service", "GET", "client", "unset", inv_start, inv_end,
                  {"http.request.method": "GET", "server.address": "inventory-service:8000"}),
            FSpan(tid, inv, oinv, "inventory-service", "GET /products/{product_id}", "server", "unset",
                  inv_start + 10, inv_end - 10, {"http.route": "/products/{product_id}", "http.request.method": "GET"}),
            FSpan(tid, invdb, inv, "inventory-service", "SELECT", "client", "unset", inv_start + ms, inv_start + ms + inv_db,
                  {"db.system": "postgresql", "db.statement": "SELECT * FROM products WHERE id = $1",
                   "server.address": "172.18.0.5"}),
            FSpan(tid, odb, osrv, "order-service", "INSERT", "client", "unset", o_end - 2 * ms, o_end - ms,
                  {"db.system": "postgresql", "db.statement": "INSERT INTO orders (id) VALUES ($1)",
                   "db.user": "app_user"}),
            FSpan(tid, opay, osrv, "order-service", "POST", "client", err, pay_start, pay_end,
                  {"http.request.method": "POST", "server.address": "payment-service:8000",
                   **({"error.type": "502"} if psp_fail else {})}),
            FSpan(tid, pay, opay, "payment-service", "POST /payments", "server", err, pay_start + 10, pay_end - 10,
                  {"http.route": "/payments", "http.request.method": "POST", "payment.amount": "42.00"}),
            FSpan(tid, psp, pay, "payment-service", "POST", "client", err, pay_start + 2 * ms, pay_start + 2 * ms + psp_d,
                  {"peer.service": "synthetic-psp", "psp.outcome": "timeout" if psp_fail else "approved",
                   "psp.reference": "ref-123", **({"error.type": "ReadTimeout"} if psp_fail else {})},
                  [{"name": "exception", "exception.type": "httpx.ReadTimeout",
                    "exception.message": "timed out contacting 10.1.2.3 (password=hunter2)"}] if psp_fail else [],
                  "ReadTimeout" if psp_fail else ""),
        ]
        if hostile and i % 6 == 0:
            h = ids.span()
            spans += [
                FSpan(tid, ids.span(), gw, "incident-simulator", "inject fault", "internal", "unset", t0, t0 + ms),
                FSpan(tid, h, gw, "api-gateway", "POST /internal/faults/db", "server", "unset", t0, t0 + ms,
                      {"http.route": "/internal/faults/db"}),
                FSpan(tid, ids.span(), osrv, "order-service", "SELECT", "client", "unset", o_end - 2 * ms, o_end - ms,
                      {"db.system": "postgresql", "db.statement": "SELECT pg_sleep($1)"}),
            ]
        t += timedelta(seconds=every_s)
        i += 1
    return spans


# --- TraceQL subset ----------------------------------------------------------------------------------------------
_FIELD = {"resource.service.name": lambda s: s.service, "name": lambda s: s.name, "kind": lambda s: s.kind,
          "status": lambda s: s.status, "duration": lambda s: s.duration_s}


def _value(s: FSpan, key: str):
    if key in _FIELD:
        return _FIELD[key](s)
    if key.startswith("span."):
        return s.attrs.get(key[5:])
    return None


def _cond(expr: str):
    m = re.fullmatch(r'\s*([a-z._]+)\s*(!=|>=|<=|=|>|<)\s*("(?:[^"]*)"|[0-9]+ms|[0-9]+|[a-z]+)\s*', expr)
    if m is None:
        raise ValueError(f"fake tempo cannot parse {expr!r}")
    key, op, raw = m.groups()
    if raw.startswith('"'):
        val: object = raw[1:-1]
    elif raw.endswith("ms"):
        val = int(raw[:-2]) / 1000
    elif raw.isdigit():
        val = int(raw)
    else:
        val = raw

    def test(s: FSpan) -> bool:
        v = _value(s, key)
        if v is None:
            return False
        if isinstance(val, (int, float)) and not isinstance(v, (int, float)):
            try:
                v = float(v)
            except ValueError:
                return False
        return {"=": v == val, "!=": v != val, ">=": v >= val, "<=": v <= val, ">": v > val, "<": v < val}[op]
    return test


def parse(q: str):
    """(span predicate, stage text)."""
    lits = re.findall(r'"[^"]*"', q)
    shape = re.sub(r'"[^"]*"', "\x00", q)
    m = re.fullmatch(r"\s*\{([^{}]*)\}\s*(?:\|\s*(.*))?", shape)
    if m is None:
        raise ValueError(f"fake tempo cannot parse {q!r}")
    it = iter(lits)
    sel = re.sub("\x00", lambda _: next(it), m.group(1))
    stage = re.sub("\x00", lambda _: next(it), m.group(2) or "")
    conds = [_cond(c) for c in sel.split("&&")] if sel.strip() else []
    return (lambda s: all(c(s) for c in conds)), stage.strip()


def _attr(k: str, v) -> dict:
    return {"key": k, "value": {"intValue": str(v)} if isinstance(v, int) else {"stringValue": str(v)}}


class FakeTempo:
    def __init__(self, spans: list[FSpan], *, fail: bool = False, malformed: bool = False, timeout: bool = False,
                 oversize: bool = False, fail_paths: tuple[str, ...] = ()) -> None:
        self.spans = spans
        self.by_trace: dict[str, list[FSpan]] = defaultdict(list)
        for s in spans:
            self.by_trace[s.trace_id].append(s)
        self.fail, self.malformed, self.timeout, self.oversize = fail, malformed, timeout, oversize
        self.fail_paths = fail_paths
        self.requests: list[tuple[str, dict[str, str]]] = []

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = urlparse(str(request.url))
        params = dict(parse_qsl(url.query))
        path = unquote(url.path)
        self.requests.append((path, params))
        if request.method != "GET":
            return httpx.Response(405)
        if self.timeout:
            raise httpx.ReadTimeout("timed out", request=request)
        if self.fail or any(path.startswith(p) for p in self.fail_paths):
            return httpx.Response(500, text="internal error at 10.0.0.1")
        if self.malformed:
            return httpx.Response(200, text="<html>not json</html>")
        if self.oversize:
            return httpx.Response(200, content=b"{" + b" " * 9_000_000 + b"}")
        if path == "/api/search":
            return httpx.Response(200, json=self.search(params))
        if path.startswith("/api/v2/traces/"):
            return self.trace(path.rsplit("/", 1)[1])
        if path == "/api/metrics/query_range":
            return httpx.Response(200, json=self.metrics(params))
        if path.startswith("/api/v2/search/tag/") and path.endswith("/values"):
            return httpx.Response(200, json=self.values(path[len("/api/v2/search/tag/"):-len("/values")], params))
        if path == "/ready":
            return httpx.Response(200, text="ready")
        return httpx.Response(404)

    def _in(self, s: FSpan, params: dict[str, str]) -> bool:
        return int(params["start"]) * 10**9 <= s.start < int(params["end"]) * 10**9

    def search(self, p: dict[str, str]) -> dict:
        pred, stage = parse(p["q"])
        sel = re.fullmatch(r"select\((.*)\)", stage)
        keys = [k.strip() for k in sel.group(1).split(",")] if sel else []
        hits: dict[str, list[FSpan]] = defaultdict(list)
        for s in self.spans:
            if self._in(s, p) and pred(s):
                hits[s.trace_id].append(s)
        out = []
        for tid in list(hits)[: int(p.get("limit", 20))]:
            spans = self.by_trace[tid]
            root = next((s for s in spans if s.parent is None), spans[0])
            shown = []
            for s in hits[tid][: int(p.get("spss", 3))]:
                attrs = []
                for k in keys:
                    v = {"resource.service.name": ("service.name", s.service), "status": ("status", s.status),
                         "kind": ("kind", s.kind)}.get(k)
                    if v:
                        attrs.append(_attr(*v))
                    elif k.startswith("span.") and k[5:] in s.attrs:
                        attrs.append(_attr(k[5:], s.attrs[k[5:]]))
                shown.append({"spanID": s.span_id, "name": s.name, "startTimeUnixNano": str(s.start),
                              "durationNanos": str(s.end - s.start), "attributes": attrs})
            out.append({"traceID": tid.lstrip("0"), "rootServiceName": root.service, "rootTraceName": root.name,
                        "startTimeUnixNano": str(min(x.start for x in spans)),
                        "durationMs": int((max(x.end for x in spans) - min(x.start for x in spans)) / 1e6),
                        "spanSets": [{"spans": shown, "matched": len(hits[tid])}]})
        return {"traces": out, "metrics": {"inspectedBytes": "1"}}

    def trace(self, tid: str) -> httpx.Response:
        spans = self.by_trace.get(tid) or self.by_trace.get(tid.rjust(32, "0"))
        if not spans:
            return httpx.Response(404, text="trace not found")
        by_svc: dict[str, list[FSpan]] = defaultdict(list)
        for s in spans:
            by_svc[s.service].append(s)
        rs = []
        for svc, ss in by_svc.items():
            rs.append({"resource": {"attributes": [_attr("service.name", svc)]}, "scopeSpans": [{"spans": [
                {"traceId": tid, "spanId": s.span_id, **({"parentSpanId": s.parent} if s.parent else {}),
                 "name": s.name, "kind": f"SPAN_KIND_{s.kind.upper()}", "startTimeUnixNano": str(s.start),
                 "endTimeUnixNano": str(s.end), "attributes": [_attr(k, v) for k, v in s.attrs.items()],
                 "events": [{"name": e["name"], "attributes": [_attr(k, v) for k, v in e.items() if k != "name"]}
                            for e in s.events],
                 "status": {"code": "STATUS_CODE_ERROR", "message": s.status_message} if s.status == "error"
                 else {}} for s in ss]}]})
        return httpx.Response(200, json={"trace": {"resourceSpans": rs}})

    def metrics(self, p: dict[str, str]) -> dict:
        pred, stage = parse(p["q"])
        m = re.fullmatch(r"(count_over_time\(\)|(sum|max|histogram)_over_time\(duration\))(?:\s+by\s+\((.*)\))?", stage)
        if m is None:
            raise ValueError(f"fake tempo: stage {stage!r}")
        fn = m.group(2) or "count"
        keys = [k.strip() for k in (m.group(3) or "").split(",") if k.strip()]
        step = int(p["step"].rstrip("s"))
        start, end = int(p["start"]), int(p["end"])
        acc: dict[tuple, dict[int, float]] = defaultdict(lambda: defaultdict(float))
        for s in self.spans:
            if not (start * 10**9 <= s.start < end * 10**9) or not pred(s):
                continue
            labels = tuple((k, str(_value(s, k)) if _value(s, k) is not None else "nil") for k in keys)
            if fn == "histogram":
                b = 2.0 ** math.ceil(math.log2(max(s.end - s.start, 1))) / 1e9      # powers of two in ns, as Tempo
                labels = labels + (("__bucket", repr(b)),)
            bucket = (int(s.start // 10**9) // step) * step
            cur = acc[labels][bucket]
            acc[labels][bucket] = (cur + 1 if fn in ("count", "histogram") else cur + s.duration_s if fn == "sum"
                                   else max(cur, s.duration_s))
        series = []
        for labels, pts in acc.items():
            lab = [_attr(k if k in ("status", "name", "kind", "__bucket") else k, v) for k, v in labels
                   if v != "nil"]
            if fn == "histogram":
                lab = [({"key": "__bucket", "value": {"doubleValue": float(v)}} if k == "__bucket"
                        else _attr(k, v)) for k, v in labels if v != "nil"]
            series.append({"labels": lab, "samples": [{"timestampMs": str(b * 1000), "value": v}
                                                      for b, v in sorted(pts.items())]})
        return {"series": series}

    def values(self, tag: str, p: dict[str, str]) -> dict:
        pred, _ = parse(p.get("q", "{ }"))
        key = tag if tag in _FIELD else tag
        vals = sorted({str(v) for s in self.spans if self._in(s, p) and pred(s)
                       and (v := _value(s, key)) is not None})
        return {"tagValues": [{"type": "string", "value": v} for v in vals]}
