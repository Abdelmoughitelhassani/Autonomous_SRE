"""Incident Simulator against the running platform (``make sim-up``): every
scenario injects, produces its real symptoms in the system and in the
observability stack, and restores cleanly.

Skipped when the simulator is not reachable (plain ``make integration-test``
on a platform started without the simulator profile)."""

from __future__ import annotations

import os
import time
import uuid

import httpx
import pytest

from tests.conftest import wait_until

pytestmark = pytest.mark.integration

SIM_URL = os.environ.get("SIMULATOR_URL", "http://incident-simulator:8000")
TRAFFIC_URL = os.environ.get("TRAFFIC_URL", "http://traffic-generator:8000")
TOKEN = os.environ.get("SIM_TOKEN") or os.environ.get("INTERNAL_ADMIN_TOKEN", "change-me-internal-token")
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture(scope="module")
def sim() -> httpx.Client:
    c = httpx.Client(base_url=SIM_URL, timeout=30.0, headers=AUTH)
    try:
        r = c.get("/scenarios")
    except httpx.HTTPError:
        pytest.skip("incident simulator not running (make sim-up)")
    if r.status_code == 401:
        pytest.fail("INTERNAL_ADMIN_TOKEN does not match the simulator's token")
    assert r.status_code == 200, r.text
    c.post("/scenarios/stop-all")
    yield c
    c.post("/scenarios/stop-all")   # never leave the sandbox broken
    c.close()


@pytest.fixture
def clean(sim):
    yield
    sim.post("/scenarios/stop-all")


def _prom(http, urls, query: str):
    return http.get(f"{urls['prometheus']}/api/v1/query", params={"query": query}).json()["data"]["result"]


def _prom_value(http, urls, query: str) -> float | None:
    res = _prom(http, urls, query)
    return float(res[0]["value"][1]) if res else None


def _order(gateway, sample_customer, product, request_id: str, idempotent: bool = True) -> httpx.Response:
    """Without an Idempotency-Key the gateway does not retry a failed POST (3 x ~9 s would exceed the
    test client's timeout); order-service's own reservation retries are still exercised."""
    headers = {"X-Request-ID": request_id}
    if idempotent:
        headers["Idempotency-Key"] = str(uuid.uuid4())
    return gateway.post("/api/v1/orders", headers=headers,
                        json={"customer_id": sample_customer["customer_id"], "payment_method": "card",
                              "items": [{"product_id": product["product_id"], "quantity": 1}]})


# --- control plane ------------------------------------------------------------------------------
def test_catalogue_and_safety(sim):
    body = sim.get("/scenarios").json()
    ids = {s["scenario_id"] for s in body["scenarios"]}
    assert {"db_pool_exhaustion", "db_slow_queries", "payment_provider_outage", "inventory_latency",
            "network_latency", "service_crash_loop", "cpu_saturation", "traffic_spike"} <= ids
    assert all(not s["active"] for s in body["scenarios"]), "scenarios must be off by default"
    assert sim.get("/scenarios/active").json()["count"] == 0
    assert httpx.get(f"{SIM_URL}/scenarios").status_code == 401
    assert sim.post("/scenarios/rm_rf/start").status_code == 404
    r = sim.post("/scenarios/cpu_saturation/start", json={"parameters": {"workers": 500}})
    assert r.status_code == 422
    gt = sim.get("/scenarios/db_pool_exhaustion/ground-truth").json()
    assert gt["ground_truth"]["root_cause"] == "database_connection_pool_exhaustion"


def test_services_expose_fault_hooks_only_with_token(urls, http):
    for name in ("order", "payment", "inventory"):
        assert http.get(f"{urls[name]}/internal/faults").status_code == 401
        listing = http.get(f"{urls[name]}/internal/faults", headers=AUTH).json()
        assert listing["active"] == [], f"{name} has leftover faults: {listing['active']}"
        assert "db_pool_exhaustion" in listing["known"]
    assert "payment_provider_degraded" in http.get(f"{urls['payment']}/internal/faults", headers=AUTH).json()["known"]


# --- scenarios ---------------------------------------------------------------------------------------
def test_db_pool_exhaustion_symptoms_and_restore(sim, clean, urls, http, gateway, sample_customer, in_stock_products):
    r = sim.post("/scenarios/db_pool_exhaustion/start", json={"duration_s": 120})
    assert r.status_code == 200 and r.json()["created"], r.text
    assert r.json()["run"]["actions"][0]["status"] == "applied"

    def pool_full():
        text = http.get(f"{urls['order']}/metrics").text
        return 'db_pool_connections{service="order-service",state="in_use"} 10.0' in text
    wait_until(pool_full, timeout=15, message="order-service pool fully in use")

    rid = f"sim-pool-{uuid.uuid4().hex[:8]}"
    t = time.perf_counter()
    resp = _order(gateway, sample_customer, in_stock_products[0], rid)
    assert resp.status_code == 503, resp.text
    assert resp.json()["error"]["code"] in ("DATABASE_UNAVAILABLE", "DEPENDENCY_UNAVAILABLE")
    assert time.perf_counter() - t >= 4.5, "the request must genuinely wait for the pool acquire timeout"
    assert http.get(f"{urls['order']}/ready").status_code == 503
    text = http.get(f"{urls['order']}/metrics").text
    assert "db_pool_acquire_timeouts_total" in text and 'fault_injection_active{fault="db_pool_exhaustion",service="order-service"} 1.0' in text
    active = sim.get("/scenarios/active").json()
    assert active["count"] == 1 and active["active"][0]["actions"][0]["observed"] == "present"

    # Prometheus & Loki see the real symptoms
    wait_until(lambda: (_prom_value(http, urls, 'db_pool_connections{service="order-service",state="in_use"}') or 0) >= 10,
               timeout=45, interval=3, message="pool gauge in Prometheus")
    wait_until(lambda: (_prom_value(http, urls, 'fault_injection_active{service="order-service",fault="db_pool_exhaustion"}') or 0) == 1,
               timeout=30, interval=3, message="fault gauge in Prometheus")

    def loki_has_timeout_log():
        resp = http.get(f"{urls['loki']}/loki/api/v1/query_range",
                        params={"query": '{service_name="order-service"} | json | event="db_pool_acquire_timeout"', "limit": 5})
        return resp.json()["data"]["result"]
    wait_until(loki_has_timeout_log, timeout=60, interval=3, message="db_pool_acquire_timeout log in Loki")

    r = sim.post("/scenarios/db_pool_exhaustion/stop")
    assert r.status_code == 200 and r.json()["was_active"] and r.json()["restored"][0]["restored"]
    wait_until(lambda: http.get(f"{urls['order']}/ready").status_code == 200, timeout=30, message="order-service ready again")
    assert 'db_pool_connections{service="order-service",state="in_use"} 10.0' not in http.get(f"{urls['order']}/metrics").text
    assert http.get(f"{urls['order']}/internal/faults", headers=AUTH).json()["active"] == []
    resp = _order(gateway, sample_customer, in_stock_products[0], f"sim-pool-after-{uuid.uuid4().hex[:8]}")
    assert resp.status_code == 201, resp.text
    assert sim.post("/scenarios/db_pool_exhaustion/stop").json()["was_active"] is False   # idempotent


def _catalogue_ms(gateway) -> float:
    """Best of three (the platform may be under background traffic)."""
    best = float("inf")
    for _ in range(3):
        t = time.perf_counter()
        assert gateway.get("/api/v1/products", params={"category": "books", "limit": 5}).status_code == 200
        best = min(best, time.perf_counter() - t)
    return best


def test_db_slow_queries_are_slow_in_postgres(sim, clean, urls, http, gateway):
    fast = _catalogue_ms(gateway)
    r = sim.post("/scenarios/db_slow_queries/start", json={"duration_s": 120, "parameters": {"delay_ms": 700}})
    assert r.status_code == 200, r.text
    slow = _catalogue_ms(gateway)
    assert slow >= 1.3 and slow > fast + 1.0, f"2 catalogue queries x 700 ms expected (fast={fast:.2f}s, slow={slow:.2f}s)"
    text = http.get(f"{urls['inventory']}/metrics").text
    assert 'db_query_duration_seconds_bucket{le="1.0",operation="products.list",service="inventory-service"}' in text

    def pg_slow_log():
        resp = http.get(f"{urls['loki']}/loki/api/v1/query_range",
                        params={"query": '{service_name="postgres"} |= "duration:" |= "pg_sleep"', "limit": 5})
        return resp.json()["data"]["result"]
    wait_until(pg_slow_log, timeout=60, interval=3, message="Postgres slow-query log line in Loki")

    sim.post("/scenarios/db_slow_queries/stop")
    assert _catalogue_ms(gateway) < 1.0


def test_payment_provider_outage_fails_payments_not_services(sim, clean, urls, http, gateway, sample_customer, in_stock_products):
    r = sim.post("/scenarios/payment_provider_outage/start", json={"duration_s": 120})
    assert r.status_code == 200, r.text
    rid = f"sim-psp-{uuid.uuid4().hex[:8]}"
    t = time.perf_counter()
    resp = _order(gateway, sample_customer, in_stock_products[0], rid)
    elapsed = time.perf_counter() - t
    assert resp.status_code == 201, resp.text                  # the platform works; the provider does not
    assert resp.json()["status"] == "PAYMENT_FAILED" and resp.json()["payment_status"] == "FAILED"
    assert elapsed >= 5.5, "two provider attempts of 3 s each"
    summary = gateway.get(f"/api/v1/orders/{resp.json()['order_id']}/summary").json()
    assert summary["payments"][0]["failure_reason"] == "provider_timeout"
    assert http.get(f"{urls['payment']}/ready").status_code == 200
    text = http.get(f"{urls['payment']}/metrics").text
    assert 'payment_provider_requests_total{outcome="timeout",provider="synthetic-psp",service="payment-service"}' in text
    assert 'payment_failures_total{reason="provider_timeout",service="payment-service"}' in text

    def loki_has_timeout():
        resp = http.get(f"{urls['loki']}/loki/api/v1/query_range",
                        params={"query": f'{{service_name="payment-service"}} | json | request_id="{rid}" | event="payment_provider_timeout"', "limit": 5})
        return resp.json()["data"]["result"]
    wait_until(loki_has_timeout, timeout=60, interval=3, message="payment_provider_timeout log in Loki")

    sim.post("/scenarios/payment_provider_outage/stop")
    resp = _order(gateway, sample_customer, in_stock_products[0], f"sim-psp-after-{uuid.uuid4().hex[:8]}")
    assert resp.status_code == 201 and resp.json()["payment_status"] in ("PAID", "DECLINED")


def test_inventory_latency_times_out_checkouts(sim, clean, urls, http, gateway, sample_customer, in_stock_products):
    r = sim.post("/scenarios/inventory_latency/start", json={"duration_s": 120})
    assert r.status_code == 200, r.text
    t = time.perf_counter()
    assert gateway.get("/api/v1/products", params={"limit": 1}).status_code == 200   # slow but within the 5 s gateway timeout
    assert time.perf_counter() - t >= 3.3
    resp = _order(gateway, sample_customer, in_stock_products[0], f"sim-inv-{uuid.uuid4().hex[:8]}", idempotent=False)
    assert resp.status_code == 503 and resp.json()["error"]["code"] == "DEPENDENCY_UNAVAILABLE", resp.text
    otext = http.get(f"{urls['order']}/metrics").text
    assert 'http_client_errors_total{error_type="timeout",service="order-service",target="inventory-service"}' in otext
    assert 'orders_rejected_total{reason="timeout",service="order-service"}' in otext
    itext = http.get(f"{urls['inventory']}/metrics").text
    assert 'http_request_duration_seconds_bucket{le="5.0",method="GET",route="/products",service="inventory-service"}' in itext
    sim.post("/scenarios/inventory_latency/stop")
    t = time.perf_counter()
    assert gateway.get("/api/v1/products", params={"limit": 1}).status_code == 200
    assert time.perf_counter() - t < 1.0


def test_network_latency_never_reaches_inventory(sim, clean, urls, http, gateway, sample_customer, in_stock_products):
    def reservations_seen() -> list[str]:
        text = http.get(f"{urls['inventory']}/metrics").text
        return sorted(l for l in text.splitlines() if l.startswith('http_requests_total{method="POST",route="/reservations"'))

    r = sim.post("/scenarios/network_latency/start", json={"duration_s": 120})
    assert r.status_code == 200, r.text
    time.sleep(4)                       # let requests that were already on the wire land
    before = reservations_seen()
    t = time.perf_counter()
    resp = _order(gateway, sample_customer, in_stock_products[0], f"sim-net-{uuid.uuid4().hex[:8]}", idempotent=False)
    elapsed = time.perf_counter() - t
    assert resp.status_code == 503, resp.text
    assert elapsed >= 8.5, "3 attempts x 3 s deadline"
    otext = http.get(f"{urls['order']}/metrics").text
    assert 'http_client_errors_total{error_type="timeout",service="order-service",target="inventory-service"}' in otext
    # the discriminating signal: inventory-service never saw any reservation request (ours or the traffic generator's)
    assert reservations_seen() == before, "inventory-service must not receive black-holed requests"
    # and the catalogue path (gateway -> inventory) is unaffected
    t = time.perf_counter()
    assert gateway.get("/api/v1/products", params={"limit": 1}).status_code == 200
    assert time.perf_counter() - t < 1.0
    sim.post("/scenarios/network_latency/stop")
    resp = _order(gateway, sample_customer, in_stock_products[0], f"sim-net-after-{uuid.uuid4().hex[:8]}")
    assert resp.status_code == 201, resp.text


def test_cpu_saturation_is_visible_and_reversible(sim, clean, urls, http, gateway):
    r = sim.post("/scenarios/cpu_saturation/start", json={"duration_s": 120})
    assert r.status_code == 200, r.text
    assert r.json()["run"]["actions"][0]["status"] == "applied"
    before = _prom_value(http, urls, 'process_cpu_seconds_total{job="order-service"}')
    time.sleep(12)
    for _ in range(10):
        assert gateway.get("/api/v1/customers/sample", params={"n": 5}).status_code == 200
    wait_until(lambda: (_prom_value(http, urls, 'process_cpu_seconds_total{job="order-service"}') or 0) - (before or 0) >= 8,
               timeout=60, interval=3, message="order-service burning >= 8 CPU-seconds")
    listing = http.get(f"{urls['order']}/internal/faults", headers=AUTH).json()["active"]
    assert listing[0]["name"] == "cpu_burn" and listing[0]["state"]["workers"] == 2
    sim.post("/scenarios/cpu_saturation/stop")
    assert http.get(f"{urls['order']}/internal/faults", headers=AUTH).json()["active"] == []
    time.sleep(6)
    b = _prom_value(http, urls, 'process_cpu_seconds_total{job="order-service"}')
    time.sleep(12)
    a = _prom_value(http, urls, 'process_cpu_seconds_total{job="order-service"}')
    assert a is not None and b is not None and a - b < 4, "CPU back to baseline after restore"


def test_service_crash_loop_restarts_payment_service(sim, clean, urls, http):
    start_before = _prom_value(http, urls, 'service_start_time_seconds{service="payment-service"}')
    r = sim.post("/scenarios/service_crash_loop/start", json={"duration_s": 60})
    assert r.status_code == 200, r.text
    assert r.json()["run"]["actions"][0]["status"] == "fired"

    def down_or_restarted():
        try:
            return http.get(f"{urls['payment']}/health", timeout=2).status_code != 200
        except httpx.HTTPError:
            return True
    wait_until(down_or_restarted, timeout=15, interval=0.5, message="payment-service process to exit")
    wait_until(lambda: http.get(f"{urls['payment']}/health").status_code == 200, timeout=90, interval=2,
               message="Docker restarting payment-service")
    wait_until(lambda: (_prom_value(http, urls, 'service_start_time_seconds{service="payment-service"}') or 0) > (start_before or 0),
               timeout=60, interval=3, message="new process start time scraped")
    assert http.get(f"{urls['payment']}/internal/faults", headers=AUTH).json()["active"] == []  # fresh process

    def fatal_logged():
        resp = http.get(f"{urls['loki']}/loki/api/v1/query_range",
                        params={"query": '{service_name="payment-service"} | json | event="fatal_error"', "limit": 5})
        return resp.json()["data"]["result"]
    wait_until(fatal_logged, timeout=60, interval=3, message="fatal_error log line in Loki")
    r = sim.post("/scenarios/service_crash_loop/stop")
    assert r.status_code == 200 and r.json()["was_active"]
    wait_until(lambda: http.get(f"{urls['payment']}/ready").status_code == 200, timeout=90, interval=2, message="payment-service ready")


def test_traffic_spike_multiplies_load(sim, clean, http):
    try:
        st = http.get(f"{TRAFFIC_URL}/control", headers=AUTH, timeout=3)
    except httpx.HTTPError:
        pytest.skip("traffic generator not running (make traffic-bg)")
    assert st.status_code == 200, st.text
    r = sim.post("/scenarios/traffic_spike/start", json={"duration_s": 60, "parameters": {"multiplier": 3.0}})
    assert r.status_code == 200, r.text
    st = http.get(f"{TRAFFIC_URL}/control", headers=AUTH).json()
    assert st["active"] and st["multiplier"] == 3.0 and st["remaining_s"] <= 60
    assert "traffic_load_multiplier 3.0" in http.get(f"{TRAFFIC_URL}/metrics").text
    sim.post("/scenarios/traffic_spike/stop")
    st = http.get(f"{TRAFFIC_URL}/control", headers=AUTH).json()
    assert not st["active"] and st["multiplier"] == 1.0


def test_conflict_ttl_and_stop_all(sim, clean, urls, http):
    assert sim.post("/scenarios/cpu_saturation/start", json={"duration_s": 15}).status_code == 200
    r = sim.post("/scenarios/inventory_latency/start", json={"duration_s": 30})
    assert r.status_code == 200
    assert sim.get("/scenarios/active").json()["count"] == 2
    wait_until(lambda: {a["scenario_id"] for a in sim.get("/scenarios/active").json()["active"]} == {"inventory_latency"},
               timeout=40, interval=2, message="cpu_saturation to expire on its own (TTL)")
    assert http.get(f"{urls['order']}/internal/faults", headers=AUTH).json()["active"] == []
    hist = sim.get("/scenarios/history").json()["runs"]
    assert any(h["scenario_id"] == "cpu_saturation" and h["stop_reason"] == "ttl_expired" for h in hist)
    body = sim.post("/scenarios/stop-all").json()
    assert {s["scenario_id"] for s in body["stopped"]} == {"inventory_latency"}
    assert sim.get("/scenarios/active").json()["count"] == 0
    for name in ("order", "payment", "inventory"):
        assert http.get(f"{urls[name]}/internal/faults", headers=AUTH).json()["active"] == []
