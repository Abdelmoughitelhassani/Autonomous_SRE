"""Fault primitives (sre_common.faults + the wrappers that implement them):
validation, lifecycle, hook behaviour, admin API, safety constraints."""

from __future__ import annotations

import asyncio
import random
import threading
import time
from decimal import Decimal

import httpx
import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient

from sandbox.payment_service.app.provider import ProviderTimeout, SyntheticProvider
from sandbox.payment_service.app.settings import Settings as PaymentSettings
from sre_common import faults as faults_mod
from sre_common.app import create_app
from sre_common.config import BaseServiceSettings
from sre_common.db import Database
from sre_common.faults import KNOWN_FAULTS, FaultRegistry, InjectedFailure
from sre_common.http_client import ServiceClient, UpstreamError

TOKEN = {"Authorization": "Bearer secret"}


class Settings(BaseServiceSettings):
    service_name: str = "fault-test-service"
    otel_enabled: bool = False
    internal_admin_enabled: bool = True
    internal_admin_token: str = "secret"


# --- registry: validation / lifecycle -----------------------------------------------------------
def test_every_known_fault_is_bounded_and_documented():
    reg = FaultRegistry("svc")
    for name, meta in reg.known().items():
        assert meta["description"], name
        assert name in KNOWN_FAULTS
        assert "seed" in meta["params"]
    assert "memory_leak" not in KNOWN_FAULTS  # intentionally not implemented


def test_unknown_fault_and_invalid_params_are_rejected():
    reg = FaultRegistry("svc")
    with pytest.raises(KeyError):
        reg.enable("rm_rf_slash")
    with pytest.raises(ValueError):
        reg.enable("latency", {"delay_ms": 10 ** 9})           # above the bound
    with pytest.raises(ValueError):
        reg.enable("latency", {"delay_ms": 10, "shell": "id"})  # unknown params are forbidden
    with pytest.raises(ValueError):
        reg.enable("cpu_burn", {"workers": 64})
    with pytest.raises(ValueError):
        reg.enable("error_rate", {"status_code": 200})          # must be a 5xx
    assert reg.active() == []


def test_registries_do_not_share_handlers():
    """register_handler on one registry (one process) must not change another one's behaviour."""
    a, b = FaultRegistry("a"), FaultRegistry("b")
    calls = []

    async def custom(spec, ctx):
        calls.append(ctx)

    a.register_handler("latency", custom)
    b.enable("latency", {"delay_ms": 30})

    async def timed():
        t = time.perf_counter()
        await b.inbound("/x", "GET")
        return time.perf_counter() - t

    assert asyncio.run(timed()) >= 0.025 and calls == []


def test_enable_is_idempotent_and_disable_is_safe():
    reg = FaultRegistry("svc")
    a = reg.enable("latency", {"delay_ms": 5})
    b = reg.enable("latency", {"delay_ms": 5})
    assert a is b and len(reg.active()) == 1
    c = reg.enable("latency", {"delay_ms": 6})   # new params replace the spec
    assert c is not a and c.params["delay_ms"] == 6
    reg.disable("latency")
    reg.disable("latency")                        # no-op
    reg.disable("never_enabled")
    assert reg.active() == []


def test_disabled_by_default_and_hooks_are_cheap_when_idle():
    reg = FaultRegistry("svc")
    assert reg.active() == []

    async def run():
        start = time.perf_counter()
        for _ in range(1000):
            await reg.inbound("/x", "GET")
            await reg.before_db("op")
            await reg.outbound("t", "GET")
            await reg.consumer("e")
        return time.perf_counter() - start

    assert asyncio.run(run()) < 1.0


# --- hook handlers ---------------------------------------------------------------------------------
def test_latency_fault_delays_matching_routes_only():
    reg = FaultRegistry("svc")
    reg.enable("latency", {"delay_ms": 60, "route": "/reservations"})

    async def timed(route):
        t = time.perf_counter()
        await reg.inbound(route, "POST")
        return time.perf_counter() - t

    assert asyncio.run(timed("/reservations")) >= 0.05
    assert asyncio.run(timed("/products")) < 0.02
    assert reg.get("latency").state["injected"] == 1


def test_probabilistic_faults_are_reproducible_with_a_seed():
    def sample(seed):
        reg = FaultRegistry("svc")
        reg.enable("error_rate", {"probability": 0.5, "seed": seed})
        out = []

        async def run():
            for _ in range(40):
                try:
                    await reg.inbound("/x", "GET")
                    out.append(0)
                except InjectedFailure:
                    out.append(1)

        asyncio.run(run())
        return out

    assert sample(42) == sample(42)
    assert 5 < sum(sample(42)) < 35


def test_error_rate_fault_raises_typed_5xx():
    reg = FaultRegistry("svc")
    reg.enable("error_rate", {"status_code": 503})
    with pytest.raises(InjectedFailure) as exc:
        asyncio.run(reg.inbound("/x", "GET"))
    assert exc.value.status_code == 503 and exc.value.code == "SERVICE_UNAVAILABLE"


def test_dependency_timeout_asks_for_a_delay_only_for_its_target():
    reg = FaultRegistry("svc")
    reg.enable("dependency_timeout", {"target": "inventory-service", "delay_ms": 1500})
    assert asyncio.run(reg.outbound("inventory-service", "POST")).get("delay_s") == 1.5
    assert "delay_s" not in asyncio.run(reg.outbound("payment-service", "POST"))


def test_service_client_enforces_deadline_across_injected_delay():
    reg = FaultRegistry("svc")
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json={"ok": True})

    async def run():
        c = ServiceClient("caller", "target", "http://target", timeout_s=0.2, max_retries=1, faults=reg)
        c._client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://target")
        reg.enable("dependency_timeout", {"target": "target", "delay_ms": 50})
        assert (await c.get_json("/x")) == {"ok": True}          # below the deadline: delayed but delivered
        reg.enable("dependency_timeout", {"target": "target", "delay_ms": 500})
        start = time.perf_counter()
        with pytest.raises(UpstreamError) as exc:
            await c.get_json("/x")                                # above the deadline: never sent, timeout
        elapsed = time.perf_counter() - start
        assert exc.value.error_type == "timeout"
        assert 0.35 < elapsed < 1.5                               # 2 attempts x 0.2 s deadline + backoff
        assert calls["n"] == 1, "the request must not reach the callee when the wire is black-holed"
        await c.aclose()

    asyncio.run(run())


def test_consumer_stall_delays_only_matching_events():
    reg = FaultRegistry("svc")
    reg.enable("consumer_stall", {"delay_ms": 60, "event_type": "order.confirmed"})

    async def timed(et):
        t = time.perf_counter()
        await reg.consumer(et)
        return time.perf_counter() - t

    assert asyncio.run(timed("order.confirmed")) >= 0.05
    assert asyncio.run(timed("order.cancelled")) < 0.02


# --- stateful faults --------------------------------------------------------------------------------
def test_cpu_burn_starts_and_stops_threads():
    reg = FaultRegistry("svc")
    before = threading.active_count()

    async def run():
        spec = await reg.aenable("cpu_burn", {"workers": 2})
        assert spec.state["workers"] == 2
        assert threading.active_count() == before + 2
        assert "_threads" not in spec.as_dict()["state"]   # private state never leaves the process
        await reg.adisable("cpu_burn")

    asyncio.run(run())
    time.sleep(0.2)
    assert threading.active_count() == before


def test_process_crash_exits_after_grace_period(monkeypatch):
    exits = []
    monkeypatch.setattr(faults_mod, "_exit", lambda code: exits.append(code))
    reg = FaultRegistry("svc")

    async def run():
        await reg.aenable("process_crash", {"delay_ms": 20, "exit_code": 3})
        assert exits == []          # response can still be sent
        await asyncio.sleep(0.1)
        assert exits == [3]

    asyncio.run(run())


class _FakeConn:
    def __init__(self, log):
        self.log = log

    async def execute(self, sql, *args):
        self.log.append((sql, args))
        if sql.startswith("SELECT pg_sleep"):
            await asyncio.sleep(min(args[0], 0.01))   # a real round-trip yields to the loop
        return "OK"

    async def fetchval(self, sql, *args):
        self.log.append((sql, args))
        return 1


class _FakePool:
    """Just enough of asyncpg.Pool for Database.acquire()."""

    def __init__(self, size, log):
        self._free = [_FakeConn(log) for _ in range(size)]
        self._size = size

    async def acquire(self, timeout=None):
        if not self._free:
            await asyncio.sleep(timeout or 0)
            raise asyncio.TimeoutError()
        return self._free.pop()

    async def release(self, conn):
        self._free.append(conn)

    def get_size(self):
        return self._size

    def get_idle_size(self):
        return len(self._free)

    def get_min_size(self):
        return 1

    def get_max_size(self):
        return self._size


def _db(pool_max: int, log: list) -> tuple[Database, FaultRegistry]:
    reg = FaultRegistry("svc")
    db = Database(BaseServiceSettings(service_name="svc", db_pool_max=pool_max, db_pool_acquire_timeout_s=0.05), faults=reg)
    db._pool = _FakePool(pool_max, log)
    return db, reg


def test_db_slow_query_runs_pg_sleep_on_the_same_connection():
    log: list = []
    db, reg = _db(2, log)
    reg.enable("db_slow_query", {"delay_ms": 800, "operation": "products."})

    async def run():
        await db.fetchval("products.count", "SELECT count(*) FROM products")
        await db.fetchval("orders.get", "SELECT 1")

    asyncio.run(run())
    assert log[0] == ("SELECT pg_sleep($1)", (0.8,))     # only before the matching operation
    assert log[1][0].startswith("SELECT count")
    assert log[2] == ("SELECT 1", ())


def test_db_pool_exhaustion_holds_connections_and_releases_them():
    log: list = []
    db, reg = _db(3, log)

    async def run():
        spec = await reg.aenable("db_pool_exhaustion", {"held_connections": 3})
        assert spec.state["held"] == 3 and db.stats()["in_use"] == 3
        with pytest.raises(Exception) as exc:                     # DatabaseUnavailable -> 503
            await db.fetchval("orders.get", "SELECT 1")
        assert exc.value.status_code == 503
        assert not await db.ping()                                # readiness sees it too
        await reg.adisable("db_pool_exhaustion")
        assert db.stats()["in_use"] == 0
        assert await db.ping()

    asyncio.run(run())
    assert any(sql == "SELECT pg_sleep($1)" for sql, _ in log)


def test_payment_provider_degraded_overrides_and_restores():
    settings = PaymentSettings(provider_latency_median_ms=1, provider_timeout_ms=5, provider_timeout_rate=0.0,
                               provider_error_rate=0.0)
    prov = SyntheticProvider(settings, rng=random.Random(1))
    reg = FaultRegistry("payment-service")
    prov.register_faults(reg)
    assert "payment_provider_degraded" in reg.known()

    async def authorize():
        return await prov.authorize(amount=Decimal("10"), currency="EUR", method="card", reference="x")

    async def run():
        await reg.aenable("payment_provider_degraded", {"mode": "timeout", "rate": 1.0})
        with pytest.raises(ProviderTimeout):
            await authorize()
        await reg.adisable("payment_provider_degraded")
        assert prov.overrides == {}
        assert (await authorize()).outcome in ("approved", "declined")
        with pytest.raises(ValueError):
            reg.enable("payment_provider_degraded", {"mode": "nuke"})

    asyncio.run(run())


# --- admin API -------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def client() -> TestClient:
    app = create_app(Settings(), title="faults")
    router = APIRouter()

    @router.get("/things")
    async def things():
        return {"ok": True}

    app.include_router(router)
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def test_admin_surface_is_absent_when_disabled():
    class Off(Settings):
        internal_admin_enabled: bool = False

    with TestClient(create_app(Off(), title="off")) as c:
        assert c.get("/internal/faults", headers=TOKEN).status_code == 404


def test_admin_api_validates_and_reports(client: TestClient):
    assert client.put("/internal/faults/latency", json={"params": {}}).status_code == 401
    assert client.put("/internal/faults/nope", json={"params": {}}, headers=TOKEN).status_code == 404
    r = client.put("/internal/faults/latency", json={"params": {"delay_ms": -1}}, headers=TOKEN)
    assert r.status_code == 422
    r = client.put("/internal/faults/latency", json={"params": {"delay_ms": 30, "route": "/things"}}, headers=TOKEN)
    assert r.status_code == 200 and r.json()["params"]["delay_ms"] == 30
    t = time.perf_counter()
    assert client.get("/things").status_code == 200
    assert time.perf_counter() - t >= 0.025
    listing = client.get("/internal/faults", headers=TOKEN).json()
    assert [f["name"] for f in listing["active"]] == ["latency"]
    assert client.delete("/internal/faults/latency", headers=TOKEN).status_code == 200
    assert client.get("/internal/faults", headers=TOKEN).json()["active"] == []


def test_injected_error_uses_the_error_contract_and_metrics(client: TestClient):
    client.put("/internal/faults/error_rate", json={"params": {"status_code": 503}}, headers=TOKEN)
    try:
        r = client.get("/things", headers={"X-Request-ID": "inj-1"})
        assert r.status_code == 503
        assert r.json()["error"] == {"code": "SERVICE_UNAVAILABLE", "message": "service temporarily unavailable",
                                     "details": {}, "request_id": "inj-1"}
        text = client.get("/metrics").text
        assert 'http_requests_total{method="GET",route="/things",service="fault-test-service",status_code="503"}' in text
        assert 'fault_injection_active{fault="error_rate",service="fault-test-service"} 1.0' in text
    finally:
        client.delete("/internal/faults", headers=TOKEN)
    assert client.get("/things").status_code == 200


def test_control_surface_is_quiet(client: TestClient):
    """/internal/* must not show up in RED metrics (it would leak the ground truth into the symptoms)."""
    client.get("/internal/faults", headers=TOKEN)
    assert 'route="/internal/faults"' not in client.get("/metrics").text
