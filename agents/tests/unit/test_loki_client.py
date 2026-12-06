"""Loki client: endpoint allowlist, GET only, limits, error handling, response normalisation."""

from __future__ import annotations

import httpx
import pytest

from sre_agents.tools.loki.client import (
    ALLOWED_PATHS, MAX_LIMIT, ForbiddenEndpoint, LokiError, LokiReadClient, normalise_samples, normalise_streams,
)
from tests.loki_fakes import END, START, FakeLoki, ns


def client(handler) -> LokiReadClient:
    return LokiReadClient("http://loki:3100", timeout_s=5, transport=httpx.MockTransport(handler))


def test_only_query_endpoints_and_readiness_are_allowed():
    assert ALLOWED_PATHS == {"/loki/api/v1/query", "/loki/api/v1/query_range", "/ready"}


@pytest.mark.parametrize("path", ["/loki/api/v1/labels", "/loki/api/v1/label/service_name/values",
                                  "/loki/api/v1/series", "/loki/api/v1/tail", "/loki/api/v1/push",
                                  "/loki/api/v1/index/volume", "/loki/api/v1/detected_fields",
                                  "/loki/api/v1/patterns", "/loki/api/v1/delete", "/config", "/metrics",
                                  "/loki/api/v1/query/../labels"])
async def test_every_other_endpoint_is_refused_before_any_request(path):
    fake = FakeLoki()
    c = LokiReadClient("http://loki:3100", transport=fake.transport())
    with pytest.raises(ForbiddenEndpoint):
        await c._get(path, {})
    assert fake.requests == []


async def test_requests_are_get_with_ns_window_bounded_limit_and_categorised_labels():
    fake = FakeLoki()
    c = LokiReadClient("http://loki:3100", transport=fake.transport())
    lines, raw = await c.query_lines('{service_name="order-service"}', START, END, limit=50)
    r = fake.requests[0]
    assert r.method == "GET" and r.url.path == "/loki/api/v1/query_range"
    assert r.url.params["start"] == str(ns(START)) and r.url.params["end"] == str(ns(END))
    assert r.url.params["limit"] == "50" and r.url.params["direction"] == "backward"
    assert r.headers["X-Loki-Response-Encoding-Flags"] == "categorize-labels"
    assert lines and raw and all(ns(START) <= e.ts_ns < ns(END) for e in lines)
    for bad in (0, MAX_LIMIT + 1):
        with pytest.raises(LokiError):
            await c.query_lines('{service_name="order-service"}', START, END, limit=bad)


async def test_redirects_are_not_followed():
    c = client(lambda r: httpx.Response(302, headers={"location": "http://incident-simulator:8000/x"}))
    with pytest.raises(LokiError, match="non-JSON"):
        await c.query_count('count_over_time({service_name="order-service"}[5m])', END)


@pytest.mark.parametrize("handler,match", [
    (lambda r: httpx.Response(400, text='parse error at line 1: {service_name="incident-simulator"}'), "HTTP 400"),
    (lambda r: httpx.Response(200, json={"status": "error", "errorType": "timeout", "error": "x"}), "timeout"),
    (lambda r: httpx.Response(200, json={"status": "success"}), "malformed response"),
    (lambda r: httpx.Response(200, json=["not", "an", "object"]), "malformed response"),
    (lambda r: httpx.Response(200, content=b"{" + b" " * 5_000_001 + b"}"), "too large"),
])
async def test_errors_are_bounded_and_never_echo_the_body(handler, match):
    c = client(handler)
    with pytest.raises(LokiError, match=match) as exc:
        await c.query_count('count_over_time({service_name="order-service"}[5m])', END)
    assert "simulator" not in str(exc.value)


async def test_timeouts_and_connection_errors_are_loki_errors():
    def slow(r):
        raise httpx.ReadTimeout("slow", request=r)

    def down(r):
        raise httpx.ConnectError("refused", request=r)

    for h, m in ((slow, "timed out"), (down, "unreachable")):
        with pytest.raises(LokiError, match=m):
            await client(h).query_count('count_over_time({service_name="order-service"}[5m])', END)


def test_stream_normalisation_handles_categorised_and_plain_responses():
    categorised = {"resultType": "streams", "result": [{"stream": {"service_name": "order-service"}, "values": [
        ["20", "b", {"structuredMetadata": {"event": "x"}, "parsed": {"k": "v"}}], ["10", "a"]]}]}
    lines = normalise_streams(categorised)
    assert [(e.ts_ns, e.line, e.metadata) for e in lines] == [(10, "a", {}), (20, "b", {"k": "v", "event": "x"})]
    with pytest.raises(LokiError):
        normalise_streams({"resultType": "matrix", "result": []})
    with pytest.raises(LokiError):
        normalise_streams({"resultType": "streams", "result": [{"stream": {}, "values": [["1"]]}]})


def test_sample_normalisation():
    v = normalise_samples({"resultType": "vector", "result": [{"metric": {"event": "b"}, "value": [1.5, "3"]},
                                                              {"metric": {"event": "a"}, "value": [1.5, "2"]}]})
    assert [(s.labels["event"], s.values) for s in v] == [("a", ((1.5, 2.0),)), ("b", ((1.5, 3.0),))]
    m = normalise_samples({"resultType": "matrix", "result": [{"metric": {}, "values": [[1, "1"], [2, "4"]]}]})
    assert m[0].values == ((1.0, 1.0), (2.0, 4.0))
    with pytest.raises(LokiError):
        normalise_samples({"resultType": "vector", "result": [{"metric": {}, "value": [1, "NaN?"]}]})


async def test_ready():
    assert await client(lambda r: httpx.Response(200, text="ready")).ready()
    assert not await client(lambda r: httpx.Response(503, text="Ingester not ready")).ready()
