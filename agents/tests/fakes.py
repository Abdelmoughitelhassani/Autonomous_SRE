"""Test doubles: an in-memory Prometheus behind ``httpx.MockTransport``."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from sre_agents.contracts.common import TimeWindow
from sre_agents.tools.base import ToolContext
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import EvidenceLedger, PrometheusEvidenceCollector

_SELECTOR = re.compile(r"([a-zA-Z_:][a-zA-Z0-9_:]*)\s*(\{[^}]*\})?")
_MATCHER = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*"([^"]*)"')
_KEYWORDS = {"sum", "by", "rate", "histogram_quantile", "increase", "changes", "le", "max", "min", "avg", "count",
             "ignoring", "on", "or", "and", "unless", "offset", "label_replace", "label_join", "max_over_time",
             "route", "method", "status_code", "target", "error_type", "operation", "state", "outcome", "reason",
             "service", "stream", "client", "server", "topk", "abs"}


def fake_ast(query: str) -> dict[str, Any]:
    """Approximation of ``/api/v1/parse_query`` good enough for unit tests (the real one is tested live)."""
    nodes: list[dict[str, Any]] = []
    for fn in ("label_replace", "label_join"):
        if fn + "(" in query:
            nodes.append({"type": "call", "func": {"name": fn}, "args": []})
    body = re.sub(r"\[[^\]]*\]", "", re.sub(r'"[^"]*"', '""', query))  # drop label values and ranges
    for m in _SELECTOR.finditer(body):
        name, braces = m.group(1), m.group(2)
        if name in _KEYWORDS or re.fullmatch(r"[0-9.]+", name):
            if not braces:
                continue
            name = ""
        raw = query[query.find("{", m.start()) : query.find("}", m.start()) + 1] if braces else ""
        matchers = [{"name": n, "type": t, "value": v} for n, t, v in _MATCHER.findall(raw)]
        if name:
            matchers.append({"name": "__name__", "type": "=", "value": name})
        nodes.append({"type": "vectorSelector", "name": name, "matchers": matchers})
    return {"type": "binaryExpr", "args": nodes}


SeriesFn = Callable[[str, float, float], list[dict[str, Any]]]


def series(labels: dict[str, str], values: list[float], start: float, step: float = 15.0) -> dict[str, Any]:
    return {"metric": labels, "values": [[start + i * step, str(v)] for i, v in enumerate(values)]}


@dataclass
class FakePrometheus:
    """``series_fn(promql, start, end)`` returns the matrix result; default: one flat series."""

    series_fn: SeriesFn | None = None
    alerts: list[dict[str, Any]] = field(default_factory=list)
    instant: list[dict[str, Any]] = field(default_factory=list)   # /api/v1/query vector result
    delay_s: float = 0.0
    requests: list[httpx.Request] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.method != "GET":
            return httpx.Response(405)
        path = urlparse(str(request.url)).path
        qs = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query).items()}
        if path == "/-/ready":
            return httpx.Response(200, text="ready")
        if path == "/api/v1/parse_query":
            return httpx.Response(200, json={"status": "success", "data": fake_ast(qs["query"])})
        if path == "/api/v1/query":
            return httpx.Response(200, json={"status": "success", "data": {"resultType": "vector",
                                                                            "result": self.instant}})
        if path == "/api/v1/query_range":
            start, end = float(qs["start"]), float(qs["end"])
            fn = self.series_fn or (lambda q, s, e: [series({"service": "order-service"}, [1.0, 1.0, 1.0], s)])
            return httpx.Response(200, json={"status": "success",
                                             "data": {"resultType": "matrix", "result": fn(qs["query"], start, end)}})
        if path == "/api/v1/alerts":
            return httpx.Response(200, json={"status": "success", "data": {"alerts": self.alerts}})
        return httpx.Response(404, json={"status": "error", "error": "not found"})

    def transport(self) -> httpx.AsyncBaseTransport:
        if self.delay_s:
            import asyncio

            async def slow(request: httpx.Request) -> httpx.Response:
                await asyncio.sleep(self.delay_s)
                return self.handler(request)
            return httpx.MockTransport(slow)
        return httpx.MockTransport(self.handler)

    def client(self) -> PrometheusReadClient:
        return PrometheusReadClient("http://prometheus:9090", timeout_s=5, transport=self.transport())

    def paths(self) -> list[str]:
        return [urlparse(str(r.url)).path for r in self.requests]


def window(minutes: int = 15) -> TimeWindow:
    end = datetime(2026, 10, 17, 10, 0, tzinfo=UTC)
    return TimeWindow(start=end - timedelta(minutes=minutes), end=end)


def make_ctx(prom: FakePrometheus, win: TimeWindow | None = None) -> ToolContext:
    client = prom.client()
    collector = PrometheusEvidenceCollector(client, max_series=50, max_points=240, min_step_s=15)
    return ToolContext.for_prometheus(win or window(), EvidenceLedger(), client, collector)
