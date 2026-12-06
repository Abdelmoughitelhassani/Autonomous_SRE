"""API contract of the inventory service (request/response models)."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from uuid import UUID

from pydantic import BaseModel, Field


class Product(BaseModel):
    product_id: UUID
    sku: str
    name: str
    category: str
    price: Decimal
    currency: str
    stock_on_hand: int
    stock_reserved: int
    stock_available: int
    supplier_id: UUID
    is_active: bool


class ProductPage(BaseModel):
    items: list[Product]
    total: int
    limit: int
    offset: int


class CategorySummary(BaseModel):
    category: str
    products: int
    units_available: int


class ReservationItemIn(BaseModel):
    product_id: UUID
    quantity: int = Field(ge=1, le=50)


class ReservationIn(BaseModel):
    order_id: UUID
    items: list[ReservationItemIn] = Field(min_length=1, max_length=20)


class ReservationItem(BaseModel):
    product_id: UUID
    name: str
    quantity: int
    unit_price: Decimal
    line_total: Decimal


class Reservation(BaseModel):
    reservation_id: UUID
    order_id: UUID
    status: str
    items: list[ReservationItem]
    total_amount: Decimal
    currency: str = "EUR"
    expires_at: datetime
    created_at: datetime
