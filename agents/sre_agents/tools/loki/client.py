"""The only HTTP client the Loki tools have.

* bound to one base URL, redirects disabled, GET only;
* only the two query endpoints and the readiness probe: no ``/labels``, ``/label/*/values``, ``/series``,
  ``/index/*``, ``/detected_*``, ``/patterns`` (they would enumerate every stream, including the ones an
  agent must not see), no ``/tail``, ``/push``, ``/delete`` or admin endpoint;
* bounded entries per request, response size and timeouts;
* responses are validated and normalised (``LogLine`` / ``Sample``) before anything else looks at them: a
  response that does not have Loki's documented shape is a ``LokiError`` ("malformed response"), never a
  ``ValueError`` / ``TypeError`` escaping to the runtime, and no error message ever quotes what Loki sent
  (values, error texts, ``errorType`` outside the closed list ``LOKI_ERROR_TYPES``).  The guard
  (``guard.py``) decides what of them an agent may see - the client never returns data to a tool unguarded
  on its own: tools only use the collector (``evidence.py``), which applies the guard.

Timestamps are integer nanoseconds; Loki's query ranges are ``[start, end)``.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

import httpx

ALLOWED_PATHS = frozenset({"/loki/api/v1/query", "/loki/api/v1/query_range", "/ready"})
MAX_RESPONSE_BYTES = 5_000_000
MAX_LIMIT = 500                         # entries per log query (Loki's own cap here is 5000)
# Structured metadata separated from stream labels in the response (Loki >= 3).
CATEGORIZE = {"X-Loki-Response-Encoding-Flags": "categorize-labels"}
# ``errorType`` values that may be named in an error.  Loki 3.5.1 answers query errors in plain text (observed:
# parse errors, bad parameters, limits, unknown paths - all ``text/plain``); its JSON error envelope is the
# Prometheus HTTP API one, whose documented error types are listed here.  ``replay_miss`` is the offline replay's
# (``sre_eval.capture.ReplayTransport``).  Any other value is reported as "unrecognised", never quoted.
LOKI_ERROR_TYPES = frozenset({"bad_data", "timeout", "canceled", "execution", "internal", "unavailable",
                              "not_found", "not_acceptable", "replay_miss"})
MAX_TS_NS = 2**63 - 1                    # Loki timestamps are int64 nanoseconds
MAX_SAMPLE_TS_S = 1e11                   # seconds (year ~5000): anything above is not a Loki sample time
_TS_NS = re.compile(r"[0-9]{1,19}")


class LokiError(Exception):
    pass


class ForbiddenEndpoint(LokiError):
    pass


class MalformedResponse(LokiError):
    """Loki's answer does not have the expected shape.  The message never quotes the response."""

    def __init__(self) -> None:
        super().__init__("loki returned a malformed response")


def ns(t: datetime) -> int:
    return int(t.timestamp()) * 10**9 + t.microsecond * 1000


@dataclass(frozen=True)
class LogLine:
    ts_ns: int
    stream: dict[str, str]
    metadata: dict[str, str] = field(default_factory=dict)
    line: str = ""


@dataclass(frozen=True)
class Sample:
    labels: dict[str, str]
    values: tuple[tuple[float, float], ...]     # (unix seconds, value)


def _strs(d: Any) -> dict[str, str]:
    """A label / metadata map: absent -> empty; anything but a map of strings is malformed."""
    if d is None:
        return {}
    if not isinstance(d, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in d.items()):
        raise MalformedResponse()
    return dict(d)


def _list(v: Any) -> list[Any]:
    if v is None:
        return []
    if not isinstance(v, list):
        raise MalformedResponse()
    return v


def _ts_ns(v: Any) -> int:
    if not isinstance(v, str) or not _TS_NS.fullmatch(v) or int(v) > MAX_TS_NS:
        raise MalformedResponse()
    return int(v)


def _sample_point(p: Any) -> tuple[float, float]:
    """``[unix seconds (number), "value" (string)]`` -> finite, non-negative floats."""
    if not isinstance(p, list) or len(p) != 2 or isinstance(p[0], bool) or not isinstance(p[0], (int, float)) \
            or not isinstance(p[1], str):
        raise MalformedResponse()
    try:
        t = float(p[0])
    except OverflowError:                  # a JSON integer beyond float range
        t = math.nan
    try:
        x = float(p[1])
    except ValueError:
        x = math.nan                       # raised below, outside the handler: no chained exception quoting it
    if not (math.isfinite(t) and 0 <= t < MAX_SAMPLE_TS_S and math.isfinite(x) and x >= 0):
        raise MalformedResponse()
    return t, x


def normalise_streams(data: dict[str, Any]) -> list[LogLine]:
    """``resultType: streams`` -> lines, sorted by time."""
    if data.get("resultType") != "streams":
        raise MalformedResponse()
    out = []
    for s in _list(data.get("result")):
        if not isinstance(s, dict):
            raise MalformedResponse()
        stream = _strs(s.get("stream"))
        for v in _list(s.get("values")):
            if not isinstance(v, list) or len(v) not in (2, 3) or not isinstance(v[1], str):
                raise MalformedResponse()
            extra = v[2] if len(v) == 3 else {}
            if not isinstance(extra, dict):
                raise MalformedResponse()
            meta = _strs(extra.get("structuredMetadata"))
            parsed = _strs(extra.get("parsed"))
            out.append(LogLine(ts_ns=_ts_ns(v[0]), stream=stream, metadata={**parsed, **meta}, line=v[1]))
    out.sort(key=lambda e: (e.ts_ns, e.stream.get("service_name", ""), e.line))
    return out


def normalise_samples(data: dict[str, Any]) -> list[Sample]:
    """``vector`` or ``matrix`` -> samples (a vector sample has a single value)."""
    kind = data.get("resultType")
    if kind not in ("vector", "matrix"):
        raise MalformedResponse()
    out = []
    for r in _list(data.get("result")):
        if not isinstance(r, dict):
            raise MalformedResponse()
        labels = _strs(r.get("metric"))
        points = [r.get("value")] if kind == "vector" else _list(r.get("values"))
        out.append(Sample(labels, tuple(_sample_point(p) for p in points)))
    out.sort(key=lambda s: sorted(s.labels.items()))
    return out


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({k for k, _ in pairs}) != len(pairs):     # json keeps the last one: the others would go unchecked
        raise ValueError("duplicate key")
    return dict(pairs)


def _decode(content: bytes) -> Any:
    try:
        return json.loads(content, object_pairs_hook=reject_duplicate_keys)
    except (ValueError, RecursionError):           # not JSON, bad UTF-8, duplicate keys, absurd nesting
        return None


class LokiReadClient:
    def __init__(self, base_url: str, timeout_s: float = 10.0,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self._client = httpx.AsyncClient(base_url=self.base_url, timeout=timeout_s, follow_redirects=False,
                                         transport=transport)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _get(self, path: str, params: dict[str, str], headers: dict[str, str] | None = None
                   ) -> tuple[dict[str, Any], bytes]:
        if path not in ALLOWED_PATHS:
            raise ForbiddenEndpoint(f"endpoint not allowed: {path}")
        try:
            resp = await self._client.get(path, params=params, headers=headers)
        except httpx.TimeoutException:
            raise LokiError("loki request timed out") from None
        except httpx.HTTPError as exc:
            raise LokiError(f"loki unreachable: {type(exc).__name__}") from None
        if len(resp.content) > MAX_RESPONSE_BYTES:
            raise LokiError("loki response too large")
        body = _decode(resp.content)
        if body is None:
            if resp.status_code == 200:
                raise MalformedResponse()
            # Loki answers query errors in plain text; the text is not passed on (it may echo the query).
            raise LokiError(f"loki returned HTTP {resp.status_code} (non-JSON body)")
        if not isinstance(body, dict):
            raise MalformedResponse()
        if body.get("status") != "success":
            kind = body.get("errorType")
            if kind is None:
                raise LokiError(f"loki error (HTTP {resp.status_code})")
            if isinstance(kind, str) and kind in LOKI_ERROR_TYPES:
                raise LokiError(f"loki {kind} (HTTP {resp.status_code})")
            raise LokiError(f"loki error of an unrecognised type (HTTP {resp.status_code})")
        if not isinstance(body.get("data"), dict):
            raise MalformedResponse()
        return body["data"], resp.content

    async def ready(self) -> bool:
        try:
            resp = await self._client.get("/ready")
        except httpx.HTTPError:
            return False
        return resp.status_code == 200

    async def query_lines(self, logql: str, start: datetime, end: datetime, *, limit: int,
                          direction: Literal["forward", "backward"] = "backward") -> tuple[list[LogLine], bytes]:
        if not 1 <= limit <= MAX_LIMIT:
            raise LokiError(f"limit must be within 1..{MAX_LIMIT}")
        data, raw = await self._get("/loki/api/v1/query_range", {
            "query": logql, "start": str(ns(start)), "end": str(ns(end)), "limit": str(limit),
            "direction": direction}, CATEGORIZE)
        return normalise_streams(data), raw

    async def query_count(self, logql: str, at: datetime) -> tuple[list[Sample], bytes]:
        """Instant metric query (``count_over_time``...) evaluated at ``at``."""
        data, raw = await self._get("/loki/api/v1/query", {"query": logql, "time": str(ns(at))})
        return normalise_samples(data), raw

    async def query_count_range(self, logql: str, start: datetime, end: datetime, step_s: int
                                ) -> tuple[list[Sample], bytes]:
        data, raw = await self._get("/loki/api/v1/query_range", {
            "query": logql, "start": str(ns(start)), "end": str(ns(end)), "step": f"{step_s}s"})
        return normalise_samples(data), raw
