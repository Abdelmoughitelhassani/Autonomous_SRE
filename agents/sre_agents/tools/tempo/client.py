"""The only HTTP client the Tempo tools have (read-only).

* bound to one base URL, redirects disabled, GET only;
* only four query endpoints and the readiness probe: TraceQL search (``/api/search``), one trace by id
  (``/api/v2/traces/{id}`` - Tempo 2.8 answers 404 on the v1 path), TraceQL metrics (``/api/metrics/query_range``)
  and the values of ONE tag (``/api/v2/search/tag/{tag}/values``).  No tag enumeration (``/api/v2/search/tags``),
  no ingestion, no admin, no flush, no deletion;
* bounded response size and timeouts;
* responses are validated and normalised (``SpanRecord`` / ``TraceHit`` / ``MetricSeries``) before anything else
  looks at them: a response without Tempo's documented shape is a ``TempoError`` ("malformed response"), and no
  error message ever quotes what Tempo sent.  What an agent may see is decided by the guard (``guard.py``).

Tempo drops the leading zeros of trace ids (31 hex digits instead of 32): ids are left-padded to 32 here.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import httpx

from ..base import ToolError

SEARCH_PATH = "/api/search"
TRACE_PATH = "/api/v2/traces/"
METRICS_PATH = "/api/metrics/query_range"
TAG_VALUES_PATH = "/api/v2/search/tag/"
READY_PATH = "/ready"
MAX_RESPONSE_BYTES = 8_000_000
MAX_SEARCH_LIMIT = 50
MAX_SPANS_PER_SET = 10
MAX_TRACE_SPANS = 2_000
HEX_ID = re.compile(r"^[0-9a-f]{1,32}$")
TAG_NAME = re.compile(r"^(resource|span)\.[a-z][a-z0-9_.]{0,63}$|^(name|status|kind)$")


class TempoError(ToolError):
    pass


class ForbiddenEndpoint(TempoError):
    pass


class MalformedResponse(TempoError):
    """Tempo's answer does not have the expected shape.  The message never quotes the response."""

    def __init__(self) -> None:
        super().__init__("tempo returned a malformed response")


def norm_trace_id(v: Any) -> str:
    """A Tempo trace id as 32 lowercase hex digits (Tempo omits leading zeros)."""
    if not isinstance(v, str) or not HEX_ID.fullmatch(v.lower()):
        raise MalformedResponse()
    return v.lower().rjust(32, "0")


def norm_span_id(v: Any) -> str:
    if not isinstance(v, str) or not re.fullmatch(r"[0-9a-fA-F]{1,16}", v):
        raise MalformedResponse()
    return v.lower().rjust(16, "0")


def _ns(v: Any) -> int:
    if isinstance(v, bool) or not isinstance(v, (str, int)) or not re.fullmatch(r"[0-9]{1,19}", str(v)):
        raise MalformedResponse()
    return int(v)


def _attr_value(v: Any) -> str | None:
    """OTLP JSON ``AnyValue`` -> a string (scalars only; arrays / maps / bytes are dropped)."""
    if not isinstance(v, dict):
        raise MalformedResponse()
    for k in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if k in v:
            x = v[k]
            if k == "doubleValue":
                if isinstance(x, bool) or not isinstance(x, (int, float, str)):
                    raise MalformedResponse()
                try:
                    f = float(x)
                except ValueError:
                    raise MalformedResponse() from None
                return repr(f) if math.isfinite(f) else None
            if k == "boolValue":
                return "true" if x is True else "false" if x is False else None
            if isinstance(x, (dict, list)):
                raise MalformedResponse()
            return str(x)
    return None


def _attrs(items: Any) -> dict[str, str]:
    if items is None:
        return {}
    if not isinstance(items, list):
        raise MalformedResponse()
    out: dict[str, str] = {}
    for a in items:
        if not isinstance(a, dict) or not isinstance(a.get("key"), str):
            raise MalformedResponse()
        val = _attr_value(a.get("value", {}))
        if val is not None:
            out[a["key"]] = val
    return out


@dataclass(frozen=True)
class SpanRecord:
    """One span, as read from Tempo (unguarded: never handed to a model as is)."""

    trace_id: str
    span_id: str
    parent_span_id: str | None
    service: str
    name: str
    kind: str                       # server / client / internal / producer / consumer / unspecified
    status: str                     # ok / error / unset
    status_message: str
    start_ns: int
    end_ns: int
    attributes: dict[str, str] = field(default_factory=dict)
    events: tuple[dict[str, str], ...] = ()

    @property
    def duration_ms(self) -> float:
        return (self.end_ns - self.start_ns) / 1e6


@dataclass(frozen=True)
class MatchedSpan:
    span_id: str
    name: str
    start_ns: int
    duration_ns: int
    attributes: dict[str, str]


@dataclass(frozen=True)
class TraceHit:
    trace_id: str
    root_service: str | None
    root_name: str | None
    start_ns: int
    duration_ms: float | None
    spans: tuple[MatchedSpan, ...]
    matched: int


@dataclass(frozen=True)
class MetricSeries:
    labels: dict[str, str]
    samples: tuple[tuple[float, float], ...]     # (unix seconds of the bucket start, value)


_KIND = {"SPAN_KIND_SERVER": "server", "SPAN_KIND_CLIENT": "client", "SPAN_KIND_INTERNAL": "internal",
         "SPAN_KIND_PRODUCER": "producer", "SPAN_KIND_CONSUMER": "consumer", "SPAN_KIND_UNSPECIFIED": "unspecified",
         2: "server", 3: "client", 1: "internal", 4: "producer", 5: "consumer", 0: "unspecified"}
_STATUS = {"STATUS_CODE_ERROR": "error", "STATUS_CODE_OK": "ok", "STATUS_CODE_UNSET": "unset", 2: "error", 1: "ok",
           0: "unset"}


def parse_trace(trace_id: str, body: Any) -> list[SpanRecord]:
    """``/api/v2/traces/{id}`` -> spans (OTLP JSON ``resourceSpans``)."""
    if not isinstance(body, dict):
        raise MalformedResponse()
    trace = body.get("trace", body)
    if not isinstance(trace, dict):
        raise MalformedResponse()
    rss = trace.get("resourceSpans", trace.get("batches")) or []
    if not isinstance(rss, list):
        raise MalformedResponse()
    out: list[SpanRecord] = []
    for rs in rss:
        if not isinstance(rs, dict):
            raise MalformedResponse()
        res = _attrs((rs.get("resource") or {}).get("attributes"))
        service = res.get("service.name", "")
        scopes = rs.get("scopeSpans", rs.get("instrumentationLibrarySpans")) or []
        if not isinstance(scopes, list):
            raise MalformedResponse()
        for ss in scopes:
            if not isinstance(ss, dict) or not isinstance(ss.get("spans") or [], list):
                raise MalformedResponse()
            for sp in ss.get("spans") or []:
                if not isinstance(sp, dict) or not isinstance(sp.get("name", ""), str):
                    raise MalformedResponse()
                st = sp.get("status") or {}
                if not isinstance(st, dict):
                    raise MalformedResponse()
                events = []
                for ev in sp.get("events") or []:
                    if not isinstance(ev, dict):
                        raise MalformedResponse()
                    events.append({"name": str(ev.get("name", ""))[:120], **_attrs(ev.get("attributes"))})
                start, end = _ns(sp.get("startTimeUnixNano")), _ns(sp.get("endTimeUnixNano"))
                parent = sp.get("parentSpanId") or None
                out.append(SpanRecord(
                    trace_id=trace_id, span_id=norm_span_id(_b64_or_hex(sp.get("spanId"))),
                    parent_span_id=norm_span_id(_b64_or_hex(parent)) if parent else None, service=service,
                    name=sp.get("name", ""), kind=_KIND.get(sp.get("kind"), "unspecified"),
                    status=_STATUS.get(st.get("code"), "unset"), status_message=str(st.get("message", ""))[:300],
                    start_ns=start, end_ns=max(end, start), attributes=_attrs(sp.get("attributes")),
                    events=tuple(events[:10])))
                if len(out) > MAX_TRACE_SPANS:
                    raise TempoError(f"trace has more than {MAX_TRACE_SPANS} spans: not read")
    return out


def _b64_or_hex(v: Any) -> str:
    """Span ids are hex in Tempo's v2 JSON; base64 (OTLP proto-JSON) is accepted and converted."""
    if not isinstance(v, str):
        raise MalformedResponse()
    if re.fullmatch(r"[0-9a-fA-F]{1,16}", v):
        return v
    import base64
    try:
        raw = base64.b64decode(v, validate=True)
    except ValueError:
        raise MalformedResponse() from None
    if len(raw) != 8:
        raise MalformedResponse()
    return raw.hex()


def parse_search(body: Any) -> list[TraceHit]:
    if not isinstance(body, dict) or not isinstance(body.get("traces") or [], list):
        raise MalformedResponse()
    hits = []
    for t in body.get("traces") or []:
        if not isinstance(t, dict):
            raise MalformedResponse()
        spans: list[MatchedSpan] = []
        sets = t.get("spanSets") or ([t["spanSet"]] if isinstance(t.get("spanSet"), dict) else [])
        matched = 0
        seen: set[str] = set()
        for s in sets:
            if not isinstance(s, dict) or not isinstance(s.get("spans") or [], list):
                raise MalformedResponse()
            m = s.get("matched", 0)
            matched += m if isinstance(m, int) and not isinstance(m, bool) else 0
            for sp in s.get("spans") or []:
                if not isinstance(sp, dict):
                    raise MalformedResponse()
                sid = norm_span_id(sp.get("spanID"))
                if sid in seen:
                    continue
                seen.add(sid)
                nm = sp.get("name", "")
                spans.append(MatchedSpan(span_id=sid, name=nm if isinstance(nm, str) else "", start_ns=_ns(sp.get("startTimeUnixNano")),
                                         duration_ns=_ns(sp.get("durationNanos", 0)),
                                         attributes=_attrs(sp.get("attributes"))))
        dur = t.get("durationMs")
        if dur is not None and (isinstance(dur, bool) or not isinstance(dur, (int, float))):
            raise MalformedResponse()
        root_s, root_n = t.get("rootServiceName"), t.get("rootTraceName")
        hits.append(TraceHit(trace_id=norm_trace_id(t.get("traceID")),
                             root_service=root_s if isinstance(root_s, str) else None,
                             root_name=root_n if isinstance(root_n, str) else None,
                             start_ns=_ns(t.get("startTimeUnixNano", 0)), duration_ms=float(dur) if dur is not None
                             else None, spans=tuple(spans), matched=matched))
    return hits


def parse_metrics(body: Any) -> list[MetricSeries]:
    if not isinstance(body, dict) or not isinstance(body.get("series") or [], list):
        raise MalformedResponse()
    out = []
    for s in body.get("series") or []:
        if not isinstance(s, dict):
            raise MalformedResponse()
        labels = _attrs(s.get("labels"))
        pts = []
        for p in s.get("samples") or []:
            if not isinstance(p, dict):
                raise MalformedResponse()
            ts = _ns(p.get("timestampMs")) / 1000.0
            if "value" not in p:
                continue                        # an empty bucket (Tempo omits the value)
            v = p["value"]
            if isinstance(v, bool) or not isinstance(v, (int, float, str)):
                raise MalformedResponse()
            try:
                x = float(v)
            except ValueError:
                raise MalformedResponse() from None
            if not math.isfinite(x) or x < 0:
                continue
            pts.append((ts, x))
        out.append(MetricSeries(labels=labels, samples=tuple(pts)))
    return out


def parse_tag_values(body: Any) -> list[str]:
    if not isinstance(body, dict) or not isinstance(body.get("tagValues") or [], list):
        raise MalformedResponse()
    out = []
    for v in body.get("tagValues") or []:
        if not isinstance(v, dict) or not isinstance(v.get("value"), (str, int, float)) or isinstance(v.get("value"), bool):
            raise MalformedResponse()
        out.append(str(v["value"]))
    return out


class TempoReadClient:
    def __init__(self, base_url: str, *, timeout_s: float = 15.0, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._base = base_url.rstrip("/")
        self._http = httpx.AsyncClient(base_url=self._base, timeout=timeout_s, follow_redirects=False,
                                       transport=transport)

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _get(self, path: str, params: dict[str, Any]) -> tuple[Any, bytes]:
        allowed = (path in (SEARCH_PATH, METRICS_PATH, READY_PATH)
                   or (path.startswith(TRACE_PATH) and re.fullmatch(r"[0-9a-f]{32}", path[len(TRACE_PATH):]))
                   or (path.startswith(TAG_VALUES_PATH) and path.endswith("/values")
                       and TAG_NAME.fullmatch(path[len(TAG_VALUES_PATH):-len("/values")])))
        if not allowed:
            raise ForbiddenEndpoint(f"endpoint not allowed: {path[:60]}")
        try:
            r = await self._http.get(path, params=params)
        except httpx.TimeoutException:
            raise TempoError("tempo query timed out") from None
        except httpx.HTTPError as exc:
            raise TempoError(f"tempo unreachable ({type(exc).__name__})") from None
        raw = r.content
        if len(raw) > MAX_RESPONSE_BYTES:
            raise TempoError("tempo response too large")
        if r.status_code == 404 and path.startswith(TRACE_PATH):
            return {"trace": {}}, raw
        if r.status_code != 200:
            raise TempoError(f"tempo answered HTTP {r.status_code}")
        if path == READY_PATH:
            return raw.decode("utf-8", "replace")[:100], raw
        try:
            return json.loads(raw), raw
        except ValueError:
            raise MalformedResponse() from None

    async def search(self, traceql: str, start: datetime, end: datetime, *, limit: int, spans_per_set: int
                     ) -> tuple[list[TraceHit], bytes]:
        body, raw = await self._get(SEARCH_PATH, {
            "q": traceql, "start": int(start.timestamp()), "end": int(math.ceil(end.timestamp())),
            "limit": max(1, min(limit, MAX_SEARCH_LIMIT)), "spss": max(1, min(spans_per_set, MAX_SPANS_PER_SET))})
        return parse_search(body), raw

    async def trace(self, trace_id: str, start: datetime | None = None, end: datetime | None = None
                    ) -> tuple[list[SpanRecord], bytes]:
        tid = norm_trace_id(trace_id)
        params = {} if start is None or end is None else {"start": int(start.timestamp()),
                                                            "end": int(math.ceil(end.timestamp()))}
        body, raw = await self._get(TRACE_PATH + tid, params)
        return parse_trace(tid, body), raw

    async def metrics(self, traceql: str, start: datetime, end: datetime, step_s: int
                      ) -> tuple[list[MetricSeries], bytes]:
        body, raw = await self._get(METRICS_PATH, {"q": traceql, "start": int(start.timestamp()),
                                                   "end": int(math.ceil(end.timestamp())), "step": f"{step_s}s"})
        return parse_metrics(body), raw

    async def tag_values(self, tag: str, traceql: str, start: datetime, end: datetime) -> tuple[list[str], bytes]:
        if not TAG_NAME.fullmatch(tag):
            raise ForbiddenEndpoint("tag not allowed")
        body, raw = await self._get(f"{TAG_VALUES_PATH}{tag}/values", {
            "q": traceql, "start": int(start.timestamp()), "end": int(math.ceil(end.timestamp()))})
        return parse_tag_values(body), raw

    async def ready(self) -> str:
        body, _ = await self._get(READY_PATH, {})
        return str(body)
