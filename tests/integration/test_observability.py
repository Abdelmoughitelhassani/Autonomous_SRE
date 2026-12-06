"""Traces (Tempo) and logs (Loki) correlation - requires the running platform."""

from __future__ import annotations

import os
import uuid

import pytest

from tests.conftest import new_traceparent, wait_until

pytestmark = pytest.mark.integration


def _spans(trace: dict) -> list[tuple[str, str]]:
    out = []
    for batch in trace.get("batches", []):
        svc = next((a["value"]["stringValue"] for a in batch["resource"]["attributes"] if a["key"] == "service.name"), "?")
        for ss in batch.get("scopeSpans", []):
            for s in ss.get("spans", []):
                out.append((svc, s["name"]))
    return out


# Spans of one successful checkout, as (service, span name).  Tempo answers as soon as the FIRST batch of a
# trace is ingested and every service exports on its own schedule (SDK batch 2 s, collector batch 2 s): a
# non-empty answer is not a complete trace (a server span ends after its children and can come in a later batch).
CHECKOUT_SPANS = {
    ("api-gateway", "POST /api/v1/orders"),
    ("order-service", "POST /orders"),
    ("inventory-service", "POST /reservations"),
    ("payment-service", "POST /payments"),
    ("payment-service", "psp.authorize"),
}
DB_SPANS = ("INSERT", "SELECT", "UPDATE")


def _checkout_missing(spans: list[tuple[str, str]]) -> list[str]:
    missing = sorted(f"{svc}: {name}" for svc, name in CHECKOUT_SPANS - set(spans))
    if not any(n in DB_SPANS for _, n in spans):
        missing.append("any service: database span (INSERT/SELECT/UPDATE)")
    if not any("publish" in n for _, n in spans):
        missing.append("any service: event publish span")
    return missing


def test_checkout_trace_spans_all_services(gateway, urls, http, sample_customer, in_stock_products):
    trace_id, traceparent = new_traceparent()
    rid = f"trace-test-{uuid.uuid4().hex[:8]}"
    r = gateway.post("/api/v1/orders", headers={"traceparent": traceparent, "X-Request-ID": rid},
                     json={"customer_id": sample_customer["customer_id"], "payment_method": "card",
                           "items": [{"product_id": in_stock_products[0]["product_id"], "quantity": 1}]})
    assert r.status_code == 201, r.text

    seen: dict = {"spans": [], "missing": ["no trace yet"]}

    def fetch():
        """The trace once every expected span is in Tempo (a partial trace keeps the polling going)."""
        resp = http.get(f"{urls['tempo']}/api/traces/{trace_id}")
        if resp.status_code != 200 or not resp.json().get("batches"):
            return None
        seen["spans"] = _spans(resp.json())
        seen["missing"] = _checkout_missing(seen["spans"])
        return resp.json() if not seen["missing"] else None

    try:
        trace = wait_until(fetch, timeout=60, interval=1, message="complete checkout trace in Tempo")
    except pytest.fail.Exception:
        pytest.fail(f"trace {trace_id} incomplete after 60 s - missing: {seen['missing']}; "
                    f"services present: {sorted({s for s, _ in seen['spans']})}; "
                    f"spans present: {sorted(set(seen['spans']))}")
    spans = _spans(trace)
    services = {svc for svc, _ in spans}
    assert {"api-gateway", "order-service", "inventory-service", "payment-service"} <= services, services
    names = {name for _, name in spans}
    assert "POST /api/v1/orders" in names and "POST /reservations" in names and "POST /payments" in names
    assert "psp.authorize" in names, "the payment provider call must be a span"
    assert any(n in ("INSERT", "SELECT", "UPDATE") for _, n in spans), "database spans missing"
    assert any("publish" in n for _, n in spans), "event publish span missing"


def test_logs_are_correlated_by_request_id_and_trace_id(gateway, urls, http, sample_customer):
    trace_id, traceparent = new_traceparent()
    rid = f"log-test-{uuid.uuid4().hex}"
    r = gateway.get(f"/api/v1/customers/{sample_customer['customer_id']}/orders",
                    headers={"X-Request-ID": rid, "traceparent": traceparent})
    assert r.status_code == 200

    def query():
        resp = http.get(f"{urls['loki']}/loki/api/v1/query_range",
                        params={"query": f'{{service_name=~"api-gateway|order-service"}} | json | request_id="{rid}"', "limit": 50})
        streams = resp.json()["data"]["result"]
        return streams if len({s["stream"]["service_name"] for s in streams}) >= 2 else None

    streams = wait_until(query, timeout=60, interval=3, message="logs from gateway and order-service in Loki")
    services = {s["stream"]["service_name"] for s in streams}
    assert {"api-gateway", "order-service"} <= services
    for s in streams:
        assert s["stream"].get("trace_id") == trace_id, "log line must carry the request's trace id"
        assert s["stream"].get("level") in ("INFO", "WARNING", "ERROR")


def test_postgres_logs_are_collected(urls, http):
    resp = http.get(f"{urls['loki']}/loki/api/v1/label/service_name/values")
    assert "postgres" in resp.json()["data"]


def test_grafana_datasources_and_dashboards(urls, http):
    auth = (os.environ.get("GRAFANA_USER", "admin"), os.environ.get("GRAFANA_PASSWORD", "admin"))
    ds = {d["name"]: d for d in http.get(f"{urls['grafana']}/api/datasources", auth=auth).json()}
    assert {"Prometheus", "Loki", "Tempo"} <= set(ds)
    for name in ("Prometheus", "Loki"):
        health = http.get(f"{urls['grafana']}/api/datasources/uid/{ds[name]['uid']}/health", auth=auth).json()
        assert health.get("status") == "OK", f"{name}: {health}"
    # the Tempo plugin has no health endpoint: go through Grafana's datasource proxy instead
    echo = http.get(f"{urls['grafana']}/api/datasources/proxy/uid/{ds['Tempo']['uid']}/api/echo", auth=auth)
    assert echo.status_code == 200 and "echo" in echo.text
    boards = {b["uid"] for b in http.get(f"{urls['grafana']}/api/search", params={"type": "dash-db"}, auth=auth).json()}
    assert {"sre-platform-overview", "sre-service-detail", "sre-business", "sre-database", "sre-infrastructure",
            "sre-distributed", "sre-logs"} <= boards
