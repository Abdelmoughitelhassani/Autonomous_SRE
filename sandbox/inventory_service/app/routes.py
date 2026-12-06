from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Query, Request, Response, status

from .repository import InventoryRepository
from .schemas import CategorySummary, Product, ProductPage, Reservation, ReservationIn

router = APIRouter()


def _repo(request: Request) -> InventoryRepository:
    return request.app.state.repo


@router.get("/products", response_model=ProductPage, tags=["catalogue"])
async def list_products(request: Request,
                        category: str | None = Query(default=None, max_length=64),
                        q: str | None = Query(default=None, max_length=64),
                        in_stock: bool = Query(default=False),
                        limit: int = Query(default=20, ge=1, le=100),
                        offset: int = Query(default=0, ge=0, le=100_000)) -> ProductPage:
    return await _repo(request).list_products(category=category, query=q, limit=limit, offset=offset,
                                              in_stock=in_stock)


@router.get("/products/categories", response_model=list[CategorySummary], tags=["catalogue"])
async def categories(request: Request) -> list[CategorySummary]:
    return await _repo(request).categories()


@router.get("/products/{product_id}", response_model=Product, tags=["catalogue"])
async def get_product(request: Request, product_id: UUID) -> Product:
    return await _repo(request).get_product(product_id)


@router.post("/reservations", response_model=Reservation, status_code=status.HTTP_201_CREATED, tags=["reservations"])
async def create_reservation(request: Request, body: ReservationIn, response: Response) -> Reservation:
    settings = request.app.state.settings
    reservation, created = await _repo(request).reserve(body.order_id, body.items, settings.reservation_ttl_seconds)
    if not created:
        response.status_code = status.HTTP_200_OK  # idempotent replay
    return reservation


@router.get("/reservations/{reservation_id}", response_model=Reservation, tags=["reservations"])
async def get_reservation(request: Request, reservation_id: UUID) -> Reservation:
    return await _repo(request).get_reservation(reservation_id)


@router.post("/reservations/{reservation_id}/commit", response_model=Reservation, tags=["reservations"])
async def commit_reservation(request: Request, reservation_id: UUID) -> Reservation:
    return await _repo(request).commit(reservation_id)


@router.post("/reservations/{reservation_id}/release", response_model=Reservation, tags=["reservations"])
async def release_reservation(request: Request, reservation_id: UUID) -> Reservation:
    return await _repo(request).release(reservation_id)
