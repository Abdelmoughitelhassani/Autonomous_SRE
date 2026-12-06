"""Platform smoke test - one scripted journey that proves the whole SUO works:

    services healthy -> data seeded -> checkout through the gateway -> stock committed via events
    -> metrics scraped -> logs in Loki -> trace in Tempo -> Grafana wired.

Run with ``make smoke-test`` after ``docker compose up -d && make seed``.
"""

from __future__ import annotations

import asyncio
import os
import uuid

import asyncpg
import pytest

from tests.conftest import new_traceparent, wait_until

pytestmark = pytest.mark.smoke


def _fetch(dsn: str, sql: str, *args):
    async def run():
        conn = await asyncpg.connect(dsn, timeout=10)
        try:
            return await conn.fetch(sql, *args)
        finally:
            await conn.close()

    return asyncio.run(run())


def test_01_services_are_ready(urls, http):
    for name in ("gateway", "order", "payment", "inventory"):
        r = http.get(f"{urls[name]}/ready")
        assert r.status_code == 200, f"{name} not ready: {r.text}"


def test_02_dataset_is_seeded(database_url):
    row = _fetch(database_url, "SELECT (SELECT count(*) FROM inventory.products) AS p, (SELECT count(*) FROM orders.customers) AS c")[0]
    assert row["p"] > 0 and row["c"] > 0, "empty database - run `make seed`"


def test_03_checkout_and_event_driven_stock_commit(gateway, database_url, sample_customer, in_stock_products, urls, http):
    trace_id, traceparent = new_traceparent()
    rid = f"smoke-{uuid.uuid4().hex[:12]}"
    order = None
    for _ in range(6):
        r = gateway.post("/api/v1/orders", headers={"traceparent": traceparent, "X-Request-ID": rid},
                         json={"customer_id": sample_customer["customer_id"], "payment_method": "card",
                               "items": [{"product_id": in_stock_products[0]["product_id"], "quantity": 1}]})
        assert r.status_code == 201, r.text
        if r.json()["status"] == "CONFIRMED":
            order = r.json()
            break
        trace_id, traceparent = new_traceparent()
        rid = f"smoke-{uuid.uuid4().hex[:12]}"
    assert order is not None, "no confirmed order in 6 attempts (payment provider declining everything?)"
    pytest.smoke_ctx = {"order": order, "trace_id": trace_id, "request_id": rid}

    wait_until(lambda: _fetch(database_url, "SELECT status FROM inventory.reservations WHERE order_id = $1",
                              uuid.UUID(order["order_id"]))[0]["status"] == "COMMITTED",
               timeout=30, message="inventory consumer committing the reservation")
    assert gateway.get(f"/api/v1/orders/{order['order_id']}/summary").json()["payments"][0]["status"] == "CAPTURED"


def test_04_metrics_are_scraped(urls, http):
    def series(query):
        return http.get(f"{urls['prometheus']}/api/v1/query", params={"query": query}).json()["data"]["result"]
    assert series('up{job="order-service"} == 1'), "Prometheus is not scraping order-service"
    assert series('checkouts_total'), "business metrics missing"
    assert series('pg_stat_activity_count'), "postgres_exporter metrics missing"
    assert series('container_memory_usage_total_bytes'), "docker stats metrics missing"


def test_05_logs_reach_loki(urls, http):
    ctx = pytest.smoke_ctx

    def query():
        resp = http.get(f"{urls['loki']}/loki/api/v1/query_range",
                        params={"query": f'{{service_name=~".+"}} | json | request_id="{ctx["request_id"]}"', "limit": 100})
        streams = resp.json()["data"]["result"]
        return streams if len({s["stream"]["service_name"] for s in streams}) >= 3 else None

    streams = wait_until(query, timeout=60, interval=3, message="checkout logs from >= 3 services in Loki")
    assert all(s["stream"].get("trace_id") == ctx["trace_id"] for s in streams)


def test_06_trace_reaches_tempo(urls, http):
    ctx = pytest.smoke_ctx

    def fetch():
        resp = http.get(f"{urls['tempo']}/api/traces/{ctx['trace_id']}")
        return resp.json() if resp.status_code == 200 and resp.json().get("batches") else None

    trace = wait_until(fetch, timeout=60, interval=3, message="checkout trace in Tempo")
    services = {a["value"]["stringValue"] for b in trace["batches"] for a in b["resource"]["attributes"] if a["key"] == "service.name"}
    assert {"api-gateway", "order-service", "inventory-service", "payment-service"} <= services


def test_07_grafana_is_wired(urls, http):
    auth = (os.environ.get("GRAFANA_USER", "admin"), os.environ.get("GRAFANA_PASSWORD", "admin"))
    for d in http.get(f"{urls['grafana']}/api/datasources", auth=auth).json():
        if d["type"] == "tempo":  # no health endpoint in the Tempo plugin: use the proxy
            echo = http.get(f"{urls['grafana']}/api/datasources/proxy/uid/{d['uid']}/api/echo", auth=auth)
            assert echo.status_code == 200, f"Tempo unreachable through Grafana: {echo.text}"
            continue
        health = http.get(f"{urls['grafana']}/api/datasources/uid/{d['uid']}/health", auth=auth).json()
        assert health.get("status") == "OK", f"{d['name']}: {health}"
    boards = http.get(f"{urls['grafana']}/api/search", params={"type": "dash-db"}, auth=auth).json()
    assert len(boards) >= 7, "dashboards not provisioned"
