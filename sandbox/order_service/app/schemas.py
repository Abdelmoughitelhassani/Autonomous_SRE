"""API contract of the order service."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

PaymentMethod = Literal["card", "paypal", "bank_transfer", "wallet"]


class OrderItemIn(BaseModel):
    product_id: UUID
    quantity: int = Field(ge=1, le=50)


class OrderIn(BaseModel):
    customer_id: UUID
    items: list[OrderItemIn] = Field(min_length=1, max_length=20)
    payment_method: PaymentMethod = "card"


class OrderItem(BaseModel):
    line_no: int
    product_id: UUID
    quantity: int
    unit_price: Decimal
    line_total: Decimal


class OrderEvent(BaseModel):
    event_type: str
    payload: dict
    created_at: datetime


class Order(BaseModel):
    order_id: UUID
    customer_id: UUID
    status: str
    payment_status: str
    currency: str
    total_amount: Decimal
    item_count: int
    reservation_id: UUID | None = None
    payment_id: UUID | None = None
    failure_reason: str | None = None
    created_at: datetime
    updated_at: datetime
    items: list[OrderItem] = []
    events: list[OrderEvent] = []


class OrderPage(BaseModel):
    items: list[Order]
    limit: int
    offset: int


class Customer(BaseModel):
    customer_id: UUID
    customer_code: str
    country: str
    segment: str
    created_at: datetime


class CustomerPage(BaseModel):
    items: list[Customer]
    total: int
    limit: int
    offset: int
