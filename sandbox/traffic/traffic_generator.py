"""Synthetic traffic generator for the e-commerce platform.

    python traffic_generator.py --rps 20 --duration 300 --scenario ramp-spike
    python traffic_generator.py --scenario daily            # endless, seasonal

Models a population of *virtual users* running realistic journeys against the
API gateway (browse catalogue, view a product, checkout, track an order,
cancel...), with a target request rate shaped by a scenario:

    steady      constant rate
    ramp-spike  normal -> progressive ramp-up -> peak -> back to normal
    daily       24h sinusoidal profile compressed into --period minutes
    burst       short random bursts on top of a low baseline

The generator exposes its own Prometheus metrics on :8000/metrics (client-side
view: requests sent, latency observed, errors) so that "what users experience"
can be compared to "what services report".

Load control (Incident Simulator, ``traffic_spike`` scenario): when
``INTERNAL_ADMIN_ENABLED=true`` a token-protected ``/control/load`` endpoint
applies a bounded, time-limited multiplier on top of the scenario shape - the
same knob a load-testing tool exposes.  It is never mounted otherwise.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hmac
import math
import os
import random
import signal
import time
import uuid
from dataclasses import dataclass, field

import httpx
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from pydantic import BaseModel, Field

from sre_common.logging import configure_logging, get_logger

log = get_logger("traffic-generator")

REQUESTS = Counter("traffic_requests_total", "Requests sent by the generator.", ["journey", "step", "status_code"])
LATENCY = Histogram("traffic_request_duration_seconds", "Client-observed latency.", ["journey", "step"],
                    buckets=(0.01, 0.025, 0.05, 0.1, 0.2, 0.3, 0.5, 0.75, 1, 1.5, 2, 3, 5, 10, 20))
TARGET_RPS = Gauge("traffic_target_rps", "Requested rate at this moment.")
ACTUAL_RPS = Gauge("traffic_actual_rps", "Achieved rate over the last 10s.")
IN_FLIGHT = Gauge("traffic_in_flight", "Journeys currently running.")
JOURNEYS = Counter("traffic_journeys_total", "Completed user journeys.", ["journey", "outcome"])
LOAD_MULTIPLIER = Gauge("traffic_load_multiplier", "Multiplier applied on top of the scenario shape (1 = none).")


class LoadControl:
    """Runtime load knob: a bounded multiplier with an expiry (never left on by accident)."""

    def __init__(self, max_concurrency: int) -> None:
        self.multiplier = 1.0
        self.expires_at: float | None = None
        self.base_max_concurrency = max_concurrency
        self.max_concurrency = max_concurrency
        LOAD_MULTIPLIER.set(1.0)

    def apply(self, multiplier: float, duration_s: int, max_concurrency: int | None) -> dict:
        self.multiplier = multiplier
        self.expires_at = time.monotonic() + duration_s
        self.max_concurrency = max_concurrency or self.base_max_concurrency
        LOAD_MULTIPLIER.set(multiplier)
        log.warning("load_control_applied", multiplier=multiplier, duration_s=duration_s,
                    max_concurrency=self.max_concurrency)
        return self.status()

    def reset(self) -> dict:
        if self.multiplier != 1.0:
            log.warning("load_control_reset")
        self.multiplier, self.expires_at, self.max_concurrency = 1.0, None, self.base_max_concurrency
        LOAD_MULTIPLIER.set(1.0)
        return self.status()

    def current(self) -> float:
        if self.expires_at is not None and time.monotonic() >= self.expires_at:
            self.reset()
        return self.multiplier

    def status(self) -> dict:
        remaining = None if self.expires_at is None else max(0, round(self.expires_at - time.monotonic()))
        return {"multiplier": self.multiplier, "remaining_s": remaining, "max_concurrency": self.max_concurrency,
                "active": self.multiplier != 1.0}


class LoadIn(BaseModel):
    multiplier: float = Field(default=3.0, ge=0.0, le=10.0)
    duration_s: int = Field(default=300, ge=1, le=3600)
    max_concurrency: int | None = Field(default=None, ge=1, le=500)


def build_control_app(control: LoadControl, admin_enabled: bool, token: str) -> FastAPI:
    """Metrics endpoint (always) + load control (only when the admin surface is enabled)."""
    app = FastAPI(title="Traffic Generator", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/metrics", include_in_schema=False)
    async def metrics() -> Response:
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "service": "traffic-generator"}

    if not admin_enabled:
        return app

    async def require_token(request: Request) -> None:
        given = request.headers.get("authorization", "")
        if not token or not hmac.compare_digest(given.encode(), f"Bearer {token}".encode()):   # constant time
            raise HTTPException(status_code=401, detail="invalid admin token")

    @app.get("/control", dependencies=[Depends(require_token)])
    async def get_control() -> dict:
        control.current()
        return control.status()

    @app.put("/control/load", dependencies=[Depends(require_token)])
    async def put_load(body: LoadIn) -> dict:
        return control.apply(body.multiplier, body.duration_s, body.max_concurrency)

    @app.delete("/control/load", dependencies=[Depends(require_token)])
    async def delete_load() -> dict:
        return control.reset()

    log.warning("internal_admin_enabled", message="/control/* endpoints are exposed")
    return app


class _QuietServer(uvicorn.Server):
    """uvicorn without its own signal handlers (the generator installs its own)."""

    @contextlib.contextmanager
    def capture_signals(self):
        yield


# journey mix (weights) - what a real shop's traffic looks like
JOURNEY_MIX = [("browse", 45), ("product_detail", 15), ("checkout", 15), ("track_order", 15),
               ("customer_history", 6), ("cancel_order", 4)]
PAYMENT_METHODS = [("card", 62), ("paypal", 22), ("wallet", 10), ("bank_transfer", 6)]
CATEGORIES = ["electronics", "computers", "home", "fashion", "beauty", "sports", "toys", "books",
              "grocery", "garden", "automotive", "pet-supplies"]


def pick(rng: random.Random, weighted: list[tuple]) -> str:
    return rng.choices([v for v, _ in weighted], [w for _, w in weighted])[0]


@dataclass
class World:
    """Ids discovered through the API (never from the DB) and reused across journeys."""
    customers: list[dict] = field(default_factory=list)
    products: list[dict] = field(default_factory=list)
    recent_orders: list[str] = field(default_factory=list)  # ids created by this generator


class Client:
    def __init__(self, base_url: str, timeout: float) -> None:
        self.http = httpx.AsyncClient(base_url=base_url, timeout=timeout,
                                      limits=httpx.Limits(max_connections=200, max_keepalive_connections=50),
                                      headers={"user-agent": "sre-traffic-generator/1.0"})

    async def call(self, journey: str, step: str, method: str, path: str, **kw) -> httpx.Response | None:
        start = time.perf_counter()
        status = "error"
        try:
            resp = await self.http.request(method, path, **kw)
            status = str(resp.status_code)
            return resp
        except httpx.TimeoutException:
            status = "timeout"
            return None
        except httpx.HTTPError:
            status = "conn_error"
            return None
        finally:
            LATENCY.labels(journey, step).observe(time.perf_counter() - start)
            REQUESTS.labels(journey, step, status).inc()


# --- journeys ---------------------------------------------------------------------------------
async def think(rng: random.Random, lo: float = 0.2, hi: float = 1.2) -> None:
    await asyncio.sleep(rng.uniform(lo, hi))


async def j_browse(c: Client, w: World, rng: random.Random) -> str:
    cat = rng.choice(CATEGORIES) if rng.random() < 0.7 else None
    params = {"limit": rng.choice([12, 20, 24]), "offset": rng.choice([0, 0, 0, 20, 40])}
    if cat:
        params["category"] = cat
    if rng.random() < 0.15:
        params["q"] = rng.choice(["nordica", "kestrel", "lumo", "smart", "eco", "pro"])
    r = await c.call("browse", "list_products", "GET", "/api/v1/products", params=params)
    if r is not None and r.status_code == 200:
        items = r.json().get("items", [])
        for p in items[:5]:
            if len(w.products) < 400:
                w.products.append(p)
        if items and rng.random() < 0.5:
            await think(rng)
            await c.call("browse", "product_detail", "GET", f"/api/v1/products/{rng.choice(items)['product_id']}")
        return "ok"
    return "failed"


async def j_product_detail(c: Client, w: World, rng: random.Random) -> str:
    if not w.products:
        return await j_browse(c, w, rng)
    p = rng.choice(w.products)
    r = await c.call("product_detail", "product_detail", "GET", f"/api/v1/products/{p['product_id']}")
    if rng.random() < 0.3:
        await think(rng, 0.1, 0.5)
        await c.call("product_detail", "categories", "GET", "/api/v1/products/categories")
    return "ok" if r is not None and r.status_code == 200 else "failed"


async def j_checkout(c: Client, w: World, rng: random.Random) -> str:
    if not w.customers or len(w.products) < 3:
        return "skipped"
    cust = rng.choice(w.customers)
    in_stock = [p for p in w.products if p.get("stock_available", 0) > 0]
    if not in_stock:
        return "skipped"
    n = rng.choices([1, 2, 3, 4, 5], [45, 25, 15, 10, 5])[0]
    chosen = {p["product_id"]: p for p in rng.sample(in_stock, min(n, len(in_stock)))}
    items = [{"product_id": pid, "quantity": rng.choices([1, 2, 3], [80, 15, 5])[0]} for pid in chosen]
    # a user looks at the cart items before paying
    await c.call("checkout", "product_detail", "GET", f"/api/v1/products/{items[0]['product_id']}")
    await think(rng, 0.5, 2.0)
    r = await c.call("checkout", "create_order", "POST", "/api/v1/orders",
                     json={"customer_id": cust["customer_id"], "items": items, "payment_method": pick(rng, PAYMENT_METHODS)},
                     headers={"Idempotency-Key": str(uuid.uuid4())})
    if r is None:
        return "failed"
    if r.status_code == 201:
        order = r.json()
        w.recent_orders.append(order["order_id"])
        if len(w.recent_orders) > 500:
            w.recent_orders.pop(0)
        await think(rng, 0.3, 1.0)
        await c.call("checkout", "get_order", "GET", f"/api/v1/orders/{order['order_id']}")
        return "ok" if order["status"] == "CONFIRMED" else "payment_failed"
    if r.status_code in (409, 404):  # stock ran out / product retired - normal business rejection
        return "rejected"
    return "failed"


async def j_track_order(c: Client, w: World, rng: random.Random) -> str:
    if not w.recent_orders:
        return "skipped"
    oid = rng.choice(w.recent_orders)
    if rng.random() < 0.35:
        r = await c.call("track_order", "order_summary", "GET", f"/api/v1/orders/{oid}/summary")
    else:
        r = await c.call("track_order", "get_order", "GET", f"/api/v1/orders/{oid}")
    return "ok" if r is not None and r.status_code == 200 else "failed"


async def j_customer_history(c: Client, w: World, rng: random.Random) -> str:
    if not w.customers:
        return "skipped"
    cust = rng.choice(w.customers)
    r = await c.call("customer_history", "customer_orders", "GET", f"/api/v1/customers/{cust['customer_id']}/orders",
                     params={"limit": 10})
    if r is not None and r.status_code == 200 and rng.random() < 0.4:
        orders = r.json().get("items", [])
        if orders:
            await think(rng, 0.2, 0.8)
            await c.call("customer_history", "get_order", "GET", f"/api/v1/orders/{rng.choice(orders)['order_id']}")
    return "ok" if r is not None and r.status_code == 200 else "failed"


async def j_cancel_order(c: Client, w: World, rng: random.Random) -> str:
    if not w.recent_orders:
        return "skipped"
    oid = rng.choice(w.recent_orders)
    r = await c.call("cancel_order", "cancel_order", "POST", f"/api/v1/orders/{oid}/cancel")
    if r is None:
        return "failed"
    return "ok" if r.status_code == 200 else "rejected" if r.status_code == 409 else "failed"


JOURNEYS_FN = {"browse": j_browse, "product_detail": j_product_detail, "checkout": j_checkout,
               "track_order": j_track_order, "customer_history": j_customer_history, "cancel_order": j_cancel_order}
# approximate number of HTTP requests per journey, used to convert journeys/s -> requests/s
JOURNEY_COST = {"browse": 1.5, "product_detail": 1.3, "checkout": 3.0, "track_order": 1.0,
                "customer_history": 1.4, "cancel_order": 1.0}


# --- load shapes -------------------------------------------------------------------------------------
def shape(scenario: str, t: float, duration: float, rng: random.Random, period_s: float) -> float:
    """Multiplier applied to --rps at elapsed time t (seconds)."""
    if scenario == "steady":
        return 1.0
    if scenario == "ramp-spike":
        d = duration if duration > 0 else 600.0
        phase = (t % d) / d
        if phase < 0.30:
            return 1.0                                 # normal
        if phase < 0.50:
            return 1.0 + 2.5 * (phase - 0.30) / 0.20   # progressive ramp to 3.5x
        if phase < 0.65:
            return 3.5                                 # peak
        if phase < 0.80:
            return 3.5 - 2.5 * (phase - 0.65) / 0.15   # back down
        return 1.0
    if scenario == "daily":
        # 24h profile compressed into `period_s`: trough at "4am", peaks at "13h" and "21h"
        h = (t % period_s) / period_s * 24
        base = 0.35 + 0.65 * (0.5 - 0.5 * math.cos((h - 4) / 24 * 2 * math.pi))
        evening = 0.35 * math.exp(-((h - 21) ** 2) / 4.5)
        return base + evening + rng.gauss(0, 0.03)
    if scenario == "burst":
        return 0.6 + (2.5 if int(t / 20) % 6 == 0 else 0.0)
    raise ValueError(scenario)


async def bootstrap(c: Client, w: World, log_) -> None:
    for attempt in range(60):
        r = await c.call("bootstrap", "customers_sample", "GET", "/api/v1/customers/sample", params={"n": 300})
        if r is not None and r.status_code == 200:
            w.customers = r.json()
            break
        log_.warning("bootstrap_waiting_for_gateway", attempt=attempt + 1)
        await asyncio.sleep(2)
    for cat in CATEGORIES:
        r = await c.call("bootstrap", "products", "GET", "/api/v1/products", params={"category": cat, "limit": 25, "in_stock": "true"})
        if r is not None and r.status_code == 200:
            w.products.extend(r.json().get("items", []))
    log_.info("bootstrap_complete", customers=len(w.customers), products=len(w.products))


async def run(args: argparse.Namespace, control: LoadControl | None = None) -> None:
    control = control or LoadControl(args.max_concurrency)
    rng = random.Random(args.seed)
    c = Client(args.gateway_url, args.timeout)
    w = World()
    await bootstrap(c, w, log)
    if not w.customers or not w.products:
        log.error("bootstrap_failed", message="no customers/products - did you run `make seed`?")
        return

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows
            pass

    running: set[asyncio.Task] = set()
    sent_window: list[float] = []
    started = time.monotonic()
    credit = 0.0
    last = started
    log.info("traffic_started", rps=args.rps, duration=args.duration or "unbounded", scenario=args.scenario,
             max_concurrency=args.max_concurrency)

    async def launch(name: str) -> None:
        IN_FLIGHT.inc()
        try:
            outcome = await JOURNEYS_FN[name](c, w, rng)
            JOURNEYS.labels(name, outcome).inc()
        except Exception as exc:  # noqa: BLE001
            JOURNEYS.labels(name, "exception").inc()
            log.warning("journey_exception", journey=name, error=str(exc))
        finally:
            IN_FLIGHT.dec()

    while not stop.is_set():
        now = time.monotonic()
        elapsed = now - started
        if args.duration and elapsed >= args.duration:
            break
        target_rps = max(0.0, args.rps * shape(args.scenario, elapsed, args.duration, rng, args.period * 60)
                         * control.current())
        TARGET_RPS.set(target_rps)
        avg_cost = sum(JOURNEY_COST[j] * wgt for j, wgt in JOURNEY_MIX) / sum(wgt for _, wgt in JOURNEY_MIX)
        credit += target_rps / avg_cost * (now - last)
        last = now
        while credit >= 1.0 and len(running) < control.max_concurrency:
            credit -= 1.0
            name = pick(rng, JOURNEY_MIX)
            t = asyncio.create_task(launch(name))
            running.add(t)
            t.add_done_callback(running.discard)
            sent_window.append(now)
        sent_window[:] = [s for s in sent_window if now - s <= 10]
        ACTUAL_RPS.set(len(sent_window) * avg_cost / 10)
        if int(elapsed) % 30 == 0 and int(elapsed) != int(elapsed - 0.05):
            log.info("traffic_progress", elapsed_s=int(elapsed), target_rps=round(target_rps, 1),
                     in_flight=len(running), customers=len(w.customers), orders_created=len(w.recent_orders))
        await asyncio.sleep(0.05)

    log.info("traffic_draining", in_flight=len(running))
    if running:
        await asyncio.wait(running, timeout=30)
    await c.http.aclose()
    log.info("traffic_finished", elapsed_s=round(time.monotonic() - started))


def main() -> None:
    ap = argparse.ArgumentParser(description="Synthetic e-commerce traffic generator")
    ap.add_argument("--gateway-url", default=os.environ.get("GATEWAY_URL", "http://localhost:8080"))
    ap.add_argument("--rps", type=float, default=float(os.environ.get("TRAFFIC_RPS", 6)),
                    help="baseline requests per second (scenario shapes multiply it)")
    ap.add_argument("--duration", type=int, default=int(os.environ.get("TRAFFIC_DURATION", 0)),
                    help="seconds to run; 0 = until stopped")
    ap.add_argument("--scenario", choices=["steady", "ramp-spike", "daily", "burst"],
                    default=os.environ.get("TRAFFIC_SCENARIO", "steady"))
    ap.add_argument("--period", type=float, default=float(os.environ.get("TRAFFIC_PERIOD_MIN", 60)),
                    help="minutes for one simulated day (daily scenario)")
    ap.add_argument("--max-concurrency", type=int, default=int(os.environ.get("TRAFFIC_MAX_CONCURRENCY", 60)))
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--seed", type=int, default=int(os.environ.get("TRAFFIC_SEED", 1)))
    ap.add_argument("--metrics-port", type=int, default=int(os.environ.get("HTTP_PORT", 8000)))
    args = ap.parse_args()

    configure_logging("traffic-generator", os.environ.get("SERVICE_VERSION", "1.0.0"), os.environ.get("LOG_LEVEL", "INFO"))
    control = LoadControl(args.max_concurrency)
    admin_enabled = os.environ.get("INTERNAL_ADMIN_ENABLED", "false").lower() in ("1", "true", "yes")
    server = _QuietServer(uvicorn.Config(
        build_control_app(control, admin_enabled, os.environ.get("INTERNAL_ADMIN_TOKEN", "")),
        host="0.0.0.0", port=args.metrics_port, log_config=None, access_log=False))

    async def main_async() -> None:
        server_task = asyncio.create_task(server.serve())
        try:
            await run(args, control)
        finally:
            server.should_exit = True
            await server_task

    asyncio.run(main_async())


if __name__ == "__main__":
    main()
