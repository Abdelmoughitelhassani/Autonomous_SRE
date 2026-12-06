"""Database consistency, inter-service events, health checks and metrics
(requires the running platform)."""

from __future__ import annotations

import asyncio
import uuid

import asyncpg
import pytest
import redis

from tests.conftest import wait_until

pytestmark = pytest.mark.integration
SERVICES = ("gateway", "order", "payment", "inventory")


def _query(dsn: str, sql: str, *args):
    async def run():
        conn = await asyncpg.connect(dsn, timeout=10)
        try:
            return await conn.fetch(sql, *args)
        finally:
            await conn.close()

    return asyncio.run(run())


# --- health --------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", SERVICES)
def test_health_and_ready(urls, http, name):
    base = urls[name]
    h = http.get(f"{base}/health")
    assert h.status_code == 200 and h.json()["status"] == "ok" and h.json()["version"]
    r = http.get(f"{base}/ready")
    assert r.status_code == 200, r.text
    deps = r.json()["dependencies"]
    assert deps, "readiness must list dependencies"
    assert all(d["status"] == "up" for d in deps.values()), deps
    if name in ("order", "payment", "inventory"):
        assert "postgres" in deps


# --- database -------------------------------------------------------------------------------------
def test_schema_and_seed_present(database_url):
    tables = {(r["table_schema"], r["table_name"]) for r in _query(
        database_url, "SELECT table_schema, table_name FROM information_schema.tables WHERE table_schema IN ('orders','payments','inventory')")}
    expected = {("orders", "customers"), ("orders", "orders"), ("orders", "order_items"), ("orders", "order_events"),
                ("payments", "payments"), ("payments", "payment_attempts"), ("inventory", "products"),
                ("inventory", "suppliers"), ("inventory", "reservations"), ("inventory", "reservation_items"),
                ("inventory", "stock_movements")}
    assert expected <= tables
    counts = _query(database_url, "SELECT (SELECT count(*) FROM orders.customers) AS c, (SELECT count(*) FROM inventory.products) AS p, "
                                  "(SELECT count(*) FROM orders.orders) AS o")[0]
    assert counts["c"] >= 1000 and counts["p"] >= 1000 and counts["o"] >= 5000, "run `make seed`"
    assert _query(database_url, "SELECT count(*) AS n FROM public.schema_migrations")[0]["n"] >= 4
    assert _query(database_url, "SELECT count(*) AS n FROM pg_extension WHERE extname = 'pg_stat_statements'")[0]["n"] == 1


def test_readonly_role_cannot_write(database_url):
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        _query(database_url, "UPDATE inventory.products SET price = price WHERE false")


def test_order_and_stock_are_consistent_across_services(gateway, database_url, sample_customer, in_stock_products):
    """A confirmed order must end with a COMMITTED reservation (via the event bus) and a ledger entry."""
    product = in_stock_products[0]
    before = _query(database_url, "SELECT stock_on_hand, stock_reserved FROM inventory.products WHERE product_id = $1",
                    uuid.UUID(product["product_id"]))[0]
    order = None
    for _ in range(5):
        r = gateway.post("/api/v1/orders", json={"customer_id": sample_customer["customer_id"], "payment_method": "wallet",
                                                 "items": [{"product_id": product["product_id"], "quantity": 1}]})
        assert r.status_code == 201, r.text
        if r.json()["status"] == "CONFIRMED":
            order = r.json()
            break
    if order is None:
        pytest.skip("no confirmed order after 5 attempts")

    def reservation_committed():
        rows = _query(database_url, "SELECT status FROM inventory.reservations WHERE order_id = $1", uuid.UUID(order["order_id"]))
        return rows and rows[0]["status"] == "COMMITTED"

    wait_until(reservation_committed, timeout=20, message="reservation COMMITTED by the inventory consumer")
    after = _query(database_url, "SELECT stock_on_hand, stock_reserved FROM inventory.products WHERE product_id = $1",
                   uuid.UUID(product["product_id"]))[0]
    assert after["stock_on_hand"] == before["stock_on_hand"] - 1
    assert after["stock_reserved"] == before["stock_reserved"]
    reasons = {r["reason"] for r in _query(database_url, "SELECT reason FROM inventory.stock_movements WHERE order_id = $1",
                                           uuid.UUID(order["order_id"]))}
    assert reasons == {"reserve", "commit"}
    payment = _query(database_url, "SELECT status FROM payments.payments WHERE order_id = $1", uuid.UUID(order["order_id"]))[0]
    assert payment["status"] == "CAPTURED"
    events = [r["event_type"] for r in _query(database_url, "SELECT event_type FROM orders.order_events WHERE order_id = $1 ORDER BY event_id",
                                             uuid.UUID(order["order_id"]))]
    assert events[:2] == ["order_created", "order_confirmed"]


# --- events ----------------------------------------------------------------------------------------
def test_event_stream_has_consumer_group_and_no_backlog(redis_url, gateway, sample_customer, in_stock_products):
    r = redis.Redis.from_url(redis_url, decode_responses=True)
    groups = {g["name"]: g for g in r.xinfo_groups("orders.events")}
    assert "inventory-service" in groups
    dlq_before = r.xlen("orders.events.dlq")
    resp = gateway.post("/api/v1/orders", json={"customer_id": sample_customer["customer_id"], "payment_method": "card",
                                                "items": [{"product_id": in_stock_products[-1]["product_id"], "quantity": 1}]})
    assert resp.status_code == 201, resp.text  # publishes order.confirmed or order.payment_failed
    wait_until(lambda: (r.xinfo_groups("orders.events") and
                        all(g["pending"] == 0 and (g.get("lag") or 0) == 0 for g in r.xinfo_groups("orders.events"))),
               timeout=30, message="event consumer to drain the stream")
    assert r.xlen("orders.events.dlq") == dlq_before, "event was dead-lettered"


# --- metrics ------------------------------------------------------------------------------------------
REQUIRED_METRICS = ["http_requests_total", "http_request_duration_seconds_bucket", "http_requests_in_progress",
                    "http_request_errors_total", "service_ready", "service_info", "process_resident_memory_bytes"]
DB_METRICS = ["db_query_duration_seconds_bucket", "db_pool_connections", "db_queries_total"]
BUSINESS = {"order": ["orders_total", "checkouts_total", "order_value_total", "checkout_duration_seconds_bucket"],
            "payment": ["payments_total", "payment_failures_total", "payment_provider_requests_total"],
            "inventory": ["inventory_reservations_total", "inventory_reserved_units", "events_consumed_total"]}


@pytest.mark.parametrize("name", SERVICES)
def test_service_exposes_prometheus_metrics(urls, http, name):
    text = http.get(f"{urls[name]}/metrics").text
    for m in REQUIRED_METRICS + (DB_METRICS if name != "gateway" else []) + BUSINESS.get(name, []):
        assert m in text, f"{name}: metric {m} missing"
    assert 'service="' in text
    assert "_created " not in text, "the *_created series should be disabled"


def test_prometheus_scrapes_everything(urls, http):
    targets = http.get(f"{urls['prometheus']}/api/v1/targets").json()["data"]["activeTargets"]
    health = {t["labels"]["job"]: t["health"] for t in targets}
    for job in ("api-gateway", "order-service", "payment-service", "inventory-service", "postgres", "docker",
                "otel-collector", "tempo", "loki", "grafana"):
        assert health.get(job) == "up", f"{job}: {health.get(job)}"
    rules = http.get(f"{urls['prometheus']}/api/v1/rules").json()["data"]["groups"]
    names = {r["name"] for g in rules for r in g["rules"]}
    assert {"service:http_error_ratio:rate1m", "business:orders_per_minute", "HighErrorRate", "DbPoolSaturated"} <= names


def test_infra_and_db_metrics_present(urls, http):
    def val(query: str):
        return http.get(f"{urls['prometheus']}/api/v1/query", params={"query": query}).json()["data"]["result"]
    assert val('container_cpu_utilization_ratio{container_name="order-service"}')
    assert val('container_memory_usage_total_bytes{container_name="postgres"}')
    assert val('pg_settings_max_connections')
    assert val('pg_stat_activity_count')
    assert val('pg_stat_statements_calls_total')
