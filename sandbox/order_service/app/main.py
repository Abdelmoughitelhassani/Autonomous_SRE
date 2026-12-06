"""order-service: customers, orders and the checkout saga."""

from __future__ import annotations

import asyncio
from uuid import UUID

from fastapi import APIRouter, FastAPI, Header, Query, Request, Response, status

from sre_common.app import ServiceContext, create_app, run
from sre_common.db import Database
from sre_common.events import EventBus
from sre_common.http_client import ServiceClient
from sre_common.logging import get_logger

from .repository import OrderRepository
from .schemas import Customer, CustomerPage, Order, OrderIn, OrderPage
from .service import OrderService
from .settings import Settings

settings = Settings()
log = get_logger("order-service")
router = APIRouter()


def _svc(request: Request) -> OrderService:
    return request.app.state.service


def _repo(request: Request) -> OrderRepository:
    return request.app.state.repo


# --- orders ---------------------------------------------------------------------------------
@router.post("/orders", response_model=Order, status_code=status.HTTP_201_CREATED, tags=["orders"])
async def create_order(request: Request, body: OrderIn, response: Response,
                       idempotency_key: str | None = Header(default=None, alias="Idempotency-Key", max_length=128)) -> Order:
    order, created = await _svc(request).create_order(body, idempotency_key)
    if not created:
        response.status_code = status.HTTP_200_OK
    return order


@router.get("/orders", response_model=OrderPage, tags=["orders"])
async def list_orders(request: Request, customer_id: UUID | None = None,
                      status_: str | None = Query(default=None, alias="status", max_length=32),
                      limit: int = Query(default=20, ge=1, le=100), offset: int = Query(default=0, ge=0)) -> OrderPage:
    return await _repo(request).list_orders(customer_id=customer_id, status=status_, limit=limit, offset=offset)


@router.get("/orders/{order_id}", response_model=Order, tags=["orders"])
async def get_order(request: Request, order_id: UUID, include_events: bool = False) -> Order:
    return await _repo(request).get_order(order_id, with_events=include_events)


@router.post("/orders/{order_id}/cancel", response_model=Order, tags=["orders"])
async def cancel_order(request: Request, order_id: UUID, response: Response) -> Order:
    order, changed = await _svc(request).cancel_order(order_id)
    if not changed:
        response.status_code = status.HTTP_200_OK
    return order


# --- customers -----------------------------------------------------------------------------------
@router.get("/customers", response_model=CustomerPage, tags=["customers"])
async def list_customers(request: Request, limit: int = Query(default=50, ge=1, le=500),
                         offset: int = Query(default=0, ge=0)) -> CustomerPage:
    return await _repo(request).list_customers(limit, offset)


@router.get("/customers/sample", response_model=list[Customer], tags=["customers"])
async def sample_customers(request: Request, n: int = Query(default=100, ge=1, le=1000)) -> list[Customer]:
    return await _repo(request).sample_customers(n)


@router.get("/customers/{customer_id}", response_model=Customer, tags=["customers"])
async def get_customer(request: Request, customer_id: UUID) -> Customer:
    return await _repo(request).get_customer(customer_id)


@router.get("/customers/{customer_id}/orders", response_model=OrderPage, tags=["customers"])
async def customer_orders(request: Request, customer_id: UUID, limit: int = Query(default=20, ge=1, le=100),
                          offset: int = Query(default=0, ge=0)) -> OrderPage:
    await _repo(request).get_customer(customer_id)
    return await _repo(request).list_orders(customer_id=customer_id, status=None, limit=limit, offset=offset)


# --- lifecycle -------------------------------------------------------------------------------------
async def _periodic(name: str, interval: float, fn) -> None:
    while True:
        await asyncio.sleep(interval)
        try:
            await fn()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            log.error("background_job_failed", job=name, error=str(exc), error_type=type(exc).__name__)


async def on_startup(app: FastAPI) -> None:
    ctx: ServiceContext = app.state.ctx
    db = Database(settings, faults=ctx.faults)
    await db.connect()
    repo = OrderRepository(db)
    inventory = ServiceClient(settings.service_name, "inventory-service", settings.inventory_service_url,
                              timeout_s=settings.inventory_timeout_s, max_retries=settings.http_client_max_retries,
                              faults=ctx.faults)
    payments = ServiceClient(settings.service_name, "payment-service", settings.payment_service_url,
                             timeout_s=settings.payment_timeout_s, max_retries=settings.http_client_max_retries,
                             faults=ctx.faults)
    bus = EventBus(settings.service_name, settings.redis_url, settings.events_stream)
    service = OrderService(db, repo, inventory, payments, bus, settings)

    ctx.health.add_dependency("postgres", db.ping)
    ctx.health.add_dependency("redis", bus.ping)
    ctx.health.add_dependency("inventory-service", inventory.health, critical=False)
    ctx.health.add_dependency("payment-service", payments.health, critical=False)

    app.state.db, app.state.repo, app.state.service = db, repo, service
    app.state.clients, app.state.bus = (inventory, payments), bus
    app.state.jobs = [
        asyncio.create_task(_periodic("reconcile_pending", settings.reconcile_interval_s, service.reconcile_pending)),
        asyncio.create_task(_periodic("fulfilment", settings.fulfilment_interval_s, service.advance_fulfilment)),
        asyncio.create_task(_periodic("gauges", settings.gauges_interval_s, service.refresh_gauges)),
    ]


async def on_shutdown(app: FastAPI) -> None:
    for t in app.state.jobs:
        t.cancel()
    for c in app.state.clients:
        await c.aclose()
    await app.state.bus.close()
    await app.state.db.close()


app = create_app(settings, title="Order Service", on_startup=on_startup, on_shutdown=on_shutdown)
app.include_router(router)

if __name__ == "__main__":
    run(app, settings)
