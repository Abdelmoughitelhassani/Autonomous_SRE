"""api-gateway: the public edge of the platform (backend-for-frontend).

Explicit, typed routes are forwarded to the owning service; nothing else is
reachable from outside.  The gateway adds the request id, propagates trace
context, applies per-dependency timeouts / retries, and exposes one composed
endpoint (order summary) that fans out to two services in parallel.
"""

from __future__ import annotations

import asyncio
from typing import Any
from uuid import UUID

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.responses import JSONResponse

from sre_common.app import ServiceContext, create_app, run
from sre_common.config import BaseServiceSettings
from sre_common.http_client import ServiceClient, UpstreamError


class Settings(BaseServiceSettings):
    service_name: str = "api-gateway"
    order_service_url: str = "http://order-service:8000"
    inventory_service_url: str = "http://inventory-service:8000"
    payment_service_url: str = "http://payment-service:8000"
    order_timeout_s: float = 15.0        # checkout = reservation + payment
    inventory_timeout_s: float = 5.0
    payment_timeout_s: float = 5.0


settings = Settings()
router = APIRouter(prefix="/api/v1")

_FORWARD_HEADERS = {"idempotency-key", "accept-language", "x-forwarded-for"}


def _clients(request: Request) -> dict[str, ServiceClient]:
    return request.app.state.clients


async def _proxy(request: Request, client: ServiceClient, path: str, method: str | None = None) -> Response:
    headers = {k: v for k, v in request.headers.items() if k.lower() in _FORWARD_HEADERS}
    body: Any = None
    if request.method in ("POST", "PUT", "PATCH"):
        raw = await request.body()
        if raw:
            import json
            try:
                body = json.loads(raw)
            except ValueError:
                return JSONResponse(status_code=400, content={"error": {"code": "INVALID_JSON", "message": "body is not JSON"}})
    upstream = await client.request(method or request.method, path, json=body,
                                    params=dict(request.query_params), headers=headers)
    if upstream.status_code >= 500:
        raise UpstreamError(client.target, f"{client.target} returned {upstream.status_code}",
                            status_code=upstream.status_code, error_type=f"http_{upstream.status_code}")
    return Response(content=upstream.content, status_code=upstream.status_code,
                    media_type=upstream.headers.get("content-type", "application/json"))


# --- catalogue (inventory-service) --------------------------------------------------------
@router.get("/products", tags=["catalogue"])
async def list_products(request: Request) -> Response:
    return await _proxy(request, _clients(request)["inventory"], "/products")


@router.get("/products/categories", tags=["catalogue"])
async def categories(request: Request) -> Response:
    return await _proxy(request, _clients(request)["inventory"], "/products/categories")


@router.get("/products/{product_id}", tags=["catalogue"])
async def get_product(request: Request, product_id: UUID) -> Response:
    return await _proxy(request, _clients(request)["inventory"], f"/products/{product_id}")


# --- orders / customers (order-service) --------------------------------------------------------
@router.post("/orders", tags=["orders"], status_code=201)
async def create_order(request: Request) -> Response:
    return await _proxy(request, _clients(request)["orders"], "/orders")


@router.get("/orders", tags=["orders"])
async def list_orders(request: Request) -> Response:
    return await _proxy(request, _clients(request)["orders"], "/orders")


@router.get("/orders/{order_id}", tags=["orders"])
async def get_order(request: Request, order_id: UUID) -> Response:
    return await _proxy(request, _clients(request)["orders"], f"/orders/{order_id}")


@router.post("/orders/{order_id}/cancel", tags=["orders"])
async def cancel_order(request: Request, order_id: UUID) -> Response:
    return await _proxy(request, _clients(request)["orders"], f"/orders/{order_id}/cancel")


@router.get("/orders/{order_id}/summary", tags=["orders"])
async def order_summary(request: Request, order_id: UUID) -> JSONResponse:
    """Composed view: order + its payments, fetched in parallel from two services."""
    c = _clients(request)
    order, payments = await asyncio.gather(
        c["orders"].get_json(f"/orders/{order_id}", params={"include_events": "true"}),
        c["payments"].get_json("/payments", params={"order_id": str(order_id)}),
    )
    return JSONResponse({"order": order, "payments": payments})


@router.get("/customers", tags=["customers"])
async def list_customers(request: Request) -> Response:
    return await _proxy(request, _clients(request)["orders"], "/customers")


@router.get("/customers/sample", tags=["customers"])
async def sample_customers(request: Request) -> Response:
    return await _proxy(request, _clients(request)["orders"], "/customers/sample")


@router.get("/customers/{customer_id}", tags=["customers"])
async def get_customer(request: Request, customer_id: UUID) -> Response:
    return await _proxy(request, _clients(request)["orders"], f"/customers/{customer_id}")


@router.get("/customers/{customer_id}/orders", tags=["customers"])
async def customer_orders(request: Request, customer_id: UUID) -> Response:
    return await _proxy(request, _clients(request)["orders"], f"/customers/{customer_id}/orders")


# --- payments (payment-service, read-only from the edge) -----------------------------------------
@router.get("/payments/{payment_id}", tags=["payments"])
async def get_payment(request: Request, payment_id: UUID) -> Response:
    return await _proxy(request, _clients(request)["payments"], f"/payments/{payment_id}")


# --- lifecycle -----------------------------------------------------------------------------------------
async def on_startup(app: FastAPI) -> None:
    ctx: ServiceContext = app.state.ctx
    clients = {
        "orders": ServiceClient(settings.service_name, "order-service", settings.order_service_url,
                                timeout_s=settings.order_timeout_s, faults=ctx.faults),
        "inventory": ServiceClient(settings.service_name, "inventory-service", settings.inventory_service_url,
                                   timeout_s=settings.inventory_timeout_s, faults=ctx.faults),
        "payments": ServiceClient(settings.service_name, "payment-service", settings.payment_service_url,
                                  timeout_s=settings.payment_timeout_s, faults=ctx.faults),
    }
    for c in clients.values():
        ctx.health.add_dependency(c.target, c.health, critical=(c.target != "payment-service"))
    app.state.clients = clients


async def on_shutdown(app: FastAPI) -> None:
    for c in app.state.clients.values():
        await c.aclose()


app = create_app(settings, title="API Gateway", on_startup=on_startup, on_shutdown=on_shutdown)
app.include_router(router)

if __name__ == "__main__":
    run(app, settings)
