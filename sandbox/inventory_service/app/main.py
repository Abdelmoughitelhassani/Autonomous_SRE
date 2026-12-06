"""inventory-service: product catalogue, stock levels and reservations.

Sync API (HTTP) for the catalogue and reservations; async consumer of order
events (Redis Streams) to commit / release reservations; two background
jobs (reservation expiry sweep, stock gauges).
"""

from __future__ import annotations

import asyncio
import socket
from typing import Any
from uuid import UUID

from fastapi import FastAPI

from sre_common.app import ServiceContext, create_app, run
from sre_common.db import Database
from sre_common.events import EventBus, EventConsumer
from sre_common.logging import get_logger

from .repository import InventoryRepository
from .routes import router
from .settings import Settings

settings = Settings()
log = get_logger("inventory-service")


async def _periodic(name: str, interval: float, fn) -> None:
    while True:
        try:
            await fn()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - background jobs must survive
            log.error("background_job_failed", job=name, error=str(exc), error_type=type(exc).__name__)
        await asyncio.sleep(interval)


async def on_startup(app: FastAPI) -> None:
    ctx: ServiceContext = app.state.ctx
    db = Database(settings, faults=ctx.faults)
    await db.connect()
    repo = InventoryRepository(db, settings.service_name)
    bus = EventBus(settings.service_name, settings.redis_url, settings.events_stream)

    async def on_order_confirmed(payload: dict[str, Any]) -> None:
        await repo.commit_by_order(UUID(payload["order_id"]))

    async def on_order_released(payload: dict[str, Any]) -> None:
        await repo.release_by_order(UUID(payload["order_id"]))

    consumer = EventConsumer(
        bus, group=settings.events_group, consumer_name=socket.gethostname(),
        handlers={"order.confirmed": on_order_confirmed,
                  "order.payment_failed": on_order_released,
                  "order.cancelled": on_order_released},
        dlq_stream=settings.events_dlq_stream, max_delivery_attempts=settings.events_max_delivery_attempts,
        faults=ctx.faults,
    )
    await consumer.start()

    async def sweep() -> None:
        n = await repo.expire_stale()
        if n:
            log.info("reservations_expired", count=n)

    jobs = [
        asyncio.create_task(_periodic("expire_reservations", settings.expiry_sweep_interval_s, sweep)),
        asyncio.create_task(_periodic("stock_gauges", settings.stock_gauge_interval_s,
                                      lambda: repo.refresh_stock_gauges(settings.low_stock_threshold))),
    ]

    ctx.health.add_dependency("postgres", db.ping)
    ctx.health.add_dependency("redis", bus.ping)

    app.state.settings = settings
    app.state.db = db
    app.state.repo = repo
    app.state.bus = bus
    app.state.consumer = consumer
    app.state.jobs = jobs


async def on_shutdown(app: FastAPI) -> None:
    for t in app.state.jobs:
        t.cancel()
    await app.state.consumer.stop()
    await app.state.bus.close()
    await app.state.db.close()


app = create_app(settings, title="Inventory Service", on_startup=on_startup, on_shutdown=on_shutdown)
app.include_router(router)

if __name__ == "__main__":
    run(app, settings)
