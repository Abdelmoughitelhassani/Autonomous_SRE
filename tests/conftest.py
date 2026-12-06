"""Shared fixtures.  URLs default to the docker network names (used inside the
`tests` container) and can be overridden for a local run::

    GATEWAY_URL=http://localhost:8080 pytest tests/integration
"""

from __future__ import annotations

import os
import time
import uuid

import httpx
import pytest


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@pytest.fixture(scope="session")
def urls() -> dict[str, str]:
    return {
        "gateway": _env("GATEWAY_URL", "http://api-gateway:8000"),
        "order": _env("ORDER_URL", "http://order-service:8000"),
        "payment": _env("PAYMENT_URL", "http://payment-service:8000"),
        "inventory": _env("INVENTORY_URL", "http://inventory-service:8000"),
        "prometheus": _env("PROMETHEUS_URL", "http://prometheus:9090"),
        "loki": _env("LOKI_URL", "http://loki:3100"),
        "tempo": _env("TEMPO_URL", "http://tempo:3200"),
        "grafana": _env("GRAFANA_URL", "http://grafana:3000"),
    }


@pytest.fixture(scope="session")
def database_url() -> str:
    return _env("DATABASE_URL", "postgresql://sre_readonly:readonly-local-dev@postgres:5432/ecommerce")


@pytest.fixture(scope="session")
def redis_url() -> str:
    return _env("REDIS_URL", "redis://redis:6379/0")


@pytest.fixture(scope="session")
def http() -> httpx.Client:
    with httpx.Client(timeout=30.0) as client:
        yield client


@pytest.fixture(scope="session")
def gateway(urls, http) -> httpx.Client:
    """Client bound to the API gateway; waits until it is ready."""
    base = urls["gateway"]
    deadline = time.time() + 120
    while time.time() < deadline:
        try:
            if http.get(f"{base}/ready").status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(2)
    else:
        pytest.fail(f"api-gateway at {base} never became ready")
    with httpx.Client(base_url=base, timeout=30.0) as client:
        yield client


def wait_until(predicate, timeout: float = 30.0, interval: float = 1.0, message: str = "condition"):
    """Poll ``predicate`` until it returns a truthy value (returned) or the timeout expires (fails)."""
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except Exception as exc:  # noqa: BLE001 - keep polling
            last = exc
        time.sleep(interval)
    pytest.fail(f"timed out waiting for {message} (last: {last!r})")


def new_traceparent() -> tuple[str, str]:
    """A W3C traceparent header with a fresh trace id (so tests can look the trace up in Tempo)."""
    trace_id = uuid.uuid4().hex
    return trace_id, f"00-{trace_id}-{uuid.uuid4().hex[:16]}-01"


@pytest.fixture
def sample_customer(gateway) -> dict:
    r = gateway.get("/api/v1/customers/sample", params={"n": 1})
    assert r.status_code == 200, r.text
    assert r.json(), "no customers - run `make seed` first"
    return r.json()[0]


@pytest.fixture
def in_stock_products(gateway) -> list[dict]:
    r = gateway.get("/api/v1/products", params={"in_stock": "true", "limit": 5, "category": "books"})
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert items, "no products in stock - run `make seed` first"
    return items
