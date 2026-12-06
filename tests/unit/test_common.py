"""sre_common: app factory, health endpoints, request middleware, metrics,
error handling, fault registry, HTTP client retries."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient

from sre_common.app import create_app
from sre_common.config import BaseServiceSettings
from sre_common.errors import NotFound
from sre_common.faults import KNOWN_FAULTS, FaultRegistry
from sre_common.http_client import ServiceClient, UpstreamError


class Settings(BaseServiceSettings):
    service_name: str = "unit-test-service"
    otel_enabled: bool = False
    internal_admin_enabled: bool = True
    internal_admin_token: str = "secret"


@pytest.fixture(scope="module")
def client() -> TestClient:
    settings = Settings()
    flaky = {"db": True}

    async def startup(app):
        async def db_ok() -> bool:
            return flaky["db"]

        app.state.ctx.health.add_dependency("db", db_ok)
        app.state.flaky = flaky

    app = create_app(settings, title="unit", on_startup=startup)
    router = APIRouter()

    @router.get("/things/{thing_id}")
    async def get_thing(thing_id: str):
        if thing_id == "missing":
            raise NotFound("thing missing", code="THING_NOT_FOUND")
        if thing_id == "boom":
            raise RuntimeError("kaboom")
        return {"thing_id": thing_id}

    app.include_router(router)
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def test_health_and_ready(client: TestClient):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    r = client.get("/ready")
    assert r.status_code == 200 and r.json()["dependencies"]["db"]["status"] == "up"


def test_ready_reports_dependency_unavailable(client: TestClient):
    client.app.state.flaky["db"] = False
    try:
        r = client.get("/ready")
        assert r.status_code == 503
        assert r.json()["status"] == "not_ready"
        assert r.json()["dependencies"]["db"]["status"] == "down"
    finally:
        client.app.state.flaky["db"] = True


def test_request_id_is_propagated_and_generated(client: TestClient):
    r = client.get("/things/1", headers={"X-Request-ID": "req-123"})
    assert r.headers["x-request-id"] == "req-123"
    r = client.get("/things/1")
    assert len(r.headers["x-request-id"]) >= 32


def test_error_contract(client: TestClient):
    r = client.get("/things/missing")
    assert r.status_code == 404
    body = r.json()["error"]
    assert body["code"] == "THING_NOT_FOUND" and body["request_id"]
    r = client.get("/things/boom")
    assert r.status_code == 500 and r.json()["error"]["code"] == "INTERNAL_ERROR"


def test_metrics_exposed_with_route_template(client: TestClient):
    client.get("/things/42")
    text = client.get("/metrics").text
    assert 'http_requests_total{method="GET",route="/things/{thing_id}",service="unit-test-service",status_code="200"}' in text
    assert "http_request_duration_seconds_bucket" in text
    assert "http_requests_in_progress" in text
    assert 'service_info{' in text
    # probes must not pollute request metrics
    assert 'route="/health"' not in text and 'route="/metrics"' not in text


def test_internal_fault_admin_requires_token(client: TestClient):
    assert client.get("/internal/faults").status_code == 401
    r = client.get("/internal/faults", headers={"Authorization": "Bearer secret"})
    assert r.status_code == 200 and set(r.json()["known"]) == set(KNOWN_FAULTS)
    r = client.put("/internal/faults/latency", json={"params": {"delay_ms": 200}}, headers={"Authorization": "Bearer secret"})
    assert r.status_code == 200 and r.json()["enabled"] is True
    assert client.get("/metrics").text.count('fault_injection_active{fault="latency",service="unit-test-service"} 1.0') == 1
    r = client.delete("/internal/faults/latency", headers={"Authorization": "Bearer secret"})
    assert r.status_code == 200
    assert client.put("/internal/faults/unknown", json={}, headers={"Authorization": "Bearer secret"}).status_code == 404


def test_fault_registry_hooks_are_inert_without_handlers():
    reg = FaultRegistry("svc")
    reg.enable("latency", {"delay_ms": 10})
    calls = []

    async def run():
        await reg.inbound("/x", "GET")          # no handler registered -> no-op
        await reg.before_db("orders.insert")

        async def handler(spec, ctx):
            calls.append((spec.name, ctx))

        reg.register_handler("latency", handler)
        await reg.inbound("/y", "POST")
        await reg.before_db("x")               # different hook -> handler not called

    asyncio.run(run())
    assert calls == [("latency", {"route": "/y", "method": "POST"})]
    reg.clear()
    assert reg.active() == []


def test_service_client_retries_idempotent_calls_only():
    attempts = {"GET": 0, "POST": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts[request.method] += 1
        if attempts[request.method] == 1:
            return httpx.Response(503, json={"error": "busy"})
        return httpx.Response(200, json={"ok": True})

    async def run():
        c = ServiceClient("caller", "target", "http://target", timeout_s=1.0, max_retries=2)
        c._client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://target")
        assert (await c.get_json("/x")) == {"ok": True}          # 503 then 200 -> retried
        assert attempts["GET"] == 2
        with pytest.raises(UpstreamError) as exc:
            await c.post_json("/y", {"a": 1})                     # POST without Idempotency-Key -> no retry
        assert exc.value.status_code == 503 and attempts["POST"] == 1
        await c.aclose()

    asyncio.run(run())


def test_service_client_timeout_becomes_upstream_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    async def run():
        c = ServiceClient("caller", "target", "http://target", timeout_s=0.1, max_retries=1)
        c._client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://target")
        with pytest.raises(UpstreamError) as exc:
            await c.get_json("/slow")
        assert exc.value.error_type == "timeout"
        await c.aclose()

    asyncio.run(run())


def test_json_logging_shape(capsys):
    from sre_common.logging import configure_logging, get_logger

    configure_logging("log-test", "9.9.9")
    get_logger("t").info("thing_happened", message="hello", order_id="abc")
    line = capsys.readouterr().out.strip().splitlines()[-1]
    record = json.loads(line)
    assert list(record)[:5] == ["timestamp", "level", "service", "version", "event"]
    assert record["level"] == "INFO" and record["service"] == "log-test" and record["event"] == "thing_happened"
    assert record["message"] == "hello" and record["order_id"] == "abc"
