"""payment-service: processes payments against a synthetic external PSP."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, FastAPI, Header, Query, Request, Response, status

from sre_common.app import ServiceContext, create_app, run
from sre_common.db import Database

from .provider import SyntheticProvider
from .schemas import Payment, PaymentIn
from .service import PaymentService
from .settings import Settings

settings = Settings()
router = APIRouter(tags=["payments"])


def _svc(request: Request) -> PaymentService:
    return request.app.state.service


@router.post("/payments", response_model=Payment, status_code=status.HTTP_201_CREATED)
async def create_payment(request: Request, body: PaymentIn, response: Response,
                         idempotency_key: str | None = Header(default=None, alias="Idempotency-Key",
                                                              max_length=128)) -> Payment:
    payment, created = await _svc(request).create(body, idempotency_key)
    if not created:
        response.status_code = status.HTTP_200_OK
    return payment


@router.get("/payments", response_model=list[Payment])
async def list_payments(request: Request, order_id: UUID = Query(...)) -> list[Payment]:
    return await _svc(request).list_for_order(order_id)


@router.get("/payments/{payment_id}", response_model=Payment)
async def get_payment(request: Request, payment_id: UUID) -> Payment:
    return await _svc(request).get(payment_id)


@router.post("/payments/{payment_id}/refund", response_model=Payment)
async def refund_payment(request: Request, payment_id: UUID, response: Response) -> Payment:
    payment, changed = await _svc(request).refund(payment_id)
    if not changed:
        response.status_code = status.HTTP_200_OK
    return payment


async def on_startup(app: FastAPI) -> None:
    ctx: ServiceContext = app.state.ctx
    db = Database(settings, faults=ctx.faults)
    await db.connect()
    app.state.db = db
    provider = SyntheticProvider(settings)
    provider.register_faults(ctx.faults)
    app.state.service = PaymentService(db, provider, settings)
    ctx.health.add_dependency("postgres", db.ping)


async def on_shutdown(app: FastAPI) -> None:
    await app.state.db.close()


app = create_app(settings, title="Payment Service", on_startup=on_startup, on_shutdown=on_shutdown)
app.include_router(router)

if __name__ == "__main__":
    run(app, settings)
