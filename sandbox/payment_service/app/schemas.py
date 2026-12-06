"""API contract of the payment service."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

PaymentMethod = Literal["card", "paypal", "bank_transfer", "wallet"]


class PaymentIn(BaseModel):
    order_id: UUID
    amount: Decimal = Field(gt=0, max_digits=12, decimal_places=2)
    currency: str = Field(default="EUR", min_length=3, max_length=3)
    payment_method: PaymentMethod


class PaymentAttempt(BaseModel):
    attempt_no: int
    outcome: str
    provider_latency_ms: int
    created_at: datetime


class Payment(BaseModel):
    payment_id: UUID
    order_id: UUID
    amount: Decimal
    currency: str
    payment_method: str
    status: str                      # PENDING | CAPTURED | DECLINED | FAILED | REFUNDED
    provider: str
    provider_ref: str | None = None
    failure_reason: str | None = None
    created_at: datetime
    updated_at: datetime
    attempts: list[PaymentAttempt] = []
