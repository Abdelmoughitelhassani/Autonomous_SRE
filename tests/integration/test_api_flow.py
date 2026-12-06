"""End-to-end API behaviour through the gateway (requires the running platform)."""

from __future__ import annotations

import uuid

import pytest

pytestmark = pytest.mark.integration


def _order_body(customer: dict, products: list[dict], qty: int = 1) -> dict:
    return {"customer_id": customer["customer_id"], "payment_method": "card",
            "items": [{"product_id": p["product_id"], "quantity": qty} for p in products[:2]]}


def test_catalogue_endpoints(gateway):
    r = gateway.get("/api/v1/products", params={"category": "electronics", "limit": 3})
    assert r.status_code == 200
    page = r.json()
    assert page["total"] > 0 and len(page["items"]) == 3
    assert {"product_id", "sku", "name", "category", "price", "stock_available"} <= set(page["items"][0])
    r = gateway.get("/api/v1/products/categories")
    assert r.status_code == 200 and len(r.json()) >= 10
    pid = page["items"][0]["product_id"]
    assert gateway.get(f"/api/v1/products/{pid}").json()["product_id"] == pid


def test_checkout_confirms_or_declines_and_is_idempotent(gateway, sample_customer, in_stock_products):
    key = str(uuid.uuid4())
    r = gateway.post("/api/v1/orders", json=_order_body(sample_customer, in_stock_products), headers={"Idempotency-Key": key})
    assert r.status_code == 201, r.text
    order = r.json()
    assert order["status"] in ("CONFIRMED", "PAYMENT_FAILED")
    assert order["payment_status"] in ("PAID", "DECLINED", "FAILED")
    assert order["reservation_id"] and order["payment_id"]
    assert float(order["total_amount"]) == pytest.approx(sum(float(i["line_total"]) for i in order["items"]), abs=0.01)

    replay = gateway.post("/api/v1/orders", json=_order_body(sample_customer, in_stock_products), headers={"Idempotency-Key": key})
    assert replay.status_code == 200 and replay.json()["order_id"] == order["order_id"]

    summary = gateway.get(f"/api/v1/orders/{order['order_id']}/summary").json()
    assert summary["order"]["events"][0]["event_type"] == "order_created"
    assert summary["payments"][0]["order_id"] == order["order_id"]
    assert summary["payments"][0]["attempts"], "payment attempts must be recorded"


def test_cancel_refunds_and_is_idempotent(gateway, sample_customer, in_stock_products):
    for _ in range(5):  # retry until a payment is captured (a few % are declined by design)
        order = gateway.post("/api/v1/orders", json=_order_body(sample_customer, in_stock_products)).json()
        if order["status"] == "CONFIRMED":
            break
    else:
        pytest.skip("could not get a confirmed order")
    r = gateway.post(f"/api/v1/orders/{order['order_id']}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "CANCELLED" and r.json()["payment_status"] == "REFUNDED"
    again = gateway.post(f"/api/v1/orders/{order['order_id']}/cancel")
    assert again.status_code == 200 and again.json()["status"] == "CANCELLED"
    payment = gateway.get(f"/api/v1/payments/{order['payment_id']}").json()
    assert payment["status"] == "REFUNDED"


def test_customer_history(gateway, sample_customer):
    r = gateway.get(f"/api/v1/customers/{sample_customer['customer_id']}/orders", params={"limit": 5})
    assert r.status_code == 200 and "items" in r.json()
    assert gateway.get(f"/api/v1/customers/{sample_customer['customer_id']}").json()["customer_code"].startswith("CUST-")


def test_error_contract(gateway, sample_customer, in_stock_products):
    r = gateway.get(f"/api/v1/orders/{uuid.uuid4()}")
    assert r.status_code == 404 and r.json()["error"]["code"] == "ORDER_NOT_FOUND"
    assert r.headers["x-request-id"]

    r = gateway.post("/api/v1/orders", json={"customer_id": "not-a-uuid", "items": []})
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_FAILED"

    r = gateway.post("/api/v1/orders", json=_order_body({"customer_id": str(uuid.uuid4())}, in_stock_products))
    assert r.status_code == 404 and r.json()["error"]["code"] == "CUSTOMER_NOT_FOUND"

    unknown = [{"product_id": str(uuid.uuid4())}]
    r = gateway.post("/api/v1/orders", json=_order_body(sample_customer, unknown))
    assert r.status_code == 404 and r.json()["error"]["code"] == "PRODUCT_NOT_FOUND"

    scarce = gateway.get("/api/v1/products", params={"limit": 50, "category": "books"}).json()["items"]
    low = min(scarce, key=lambda p: p["stock_available"])
    body = {"customer_id": sample_customer["customer_id"], "payment_method": "card",
            "items": [{"product_id": low["product_id"], "quantity": min(50, low["stock_available"] + 1)}]}
    r = gateway.post("/api/v1/orders", json=body)
    assert r.status_code == 409 and r.json()["error"]["code"] == "INSUFFICIENT_STOCK"
    assert r.json()["error"]["details"]["items"][0]["available"] == low["stock_available"]


def test_request_id_propagates_end_to_end(gateway, sample_customer):
    rid = f"test-{uuid.uuid4()}"
    r = gateway.get(f"/api/v1/customers/{sample_customer['customer_id']}", headers={"X-Request-ID": rid})
    assert r.headers["x-request-id"] == rid
