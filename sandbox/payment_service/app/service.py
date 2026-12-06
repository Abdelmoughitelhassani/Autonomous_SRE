"""Payment processing: idempotent creation, provider retries, refunds."""

from __future__ import annotations

import json
from decimal import Decimal
from uuid import UUID

from sre_common.db import Database
from sre_common.errors import Conflict, NotFound
from sre_common.logging import get_logger
from sre_common.metrics import business_counter

from .provider import ProviderError, ProviderTimeout, SyntheticProvider
from .schemas import Payment, PaymentAttempt, PaymentIn
from .settings import Settings

log = get_logger(__name__)

PAYMENTS_TOTAL = business_counter(
    "payments_total", "Payments by final status and method.", ("status", "payment_method"))
PAYMENT_FAILURES_TOTAL = business_counter(
    "payment_failures_total", "Declined or failed payments by reason.", ("reason",))
PAYMENT_AMOUNT_TOTAL = business_counter(
    "payment_amount_total", "Sum of payment amounts by status (synthetic revenue when status=CAPTURED).",
    ("status", "currency"))
REFUNDS_TOTAL = business_counter("payment_refunds_total", "Refunds processed.")


class PaymentService:
    def __init__(self, db: Database, provider: SyntheticProvider, settings: Settings) -> None:
        self.db = db
        self.provider = provider
        self.s = settings

    # --- queries ------------------------------------------------------------------------
    async def get(self, payment_id: UUID) -> Payment:
        row = await self.db.fetchrow("payments.get", "SELECT * FROM payments WHERE payment_id = $1", payment_id)
        if row is None:
            raise NotFound(f"payment {payment_id} not found", code="PAYMENT_NOT_FOUND")
        return await self._to_model(row)

    async def list_for_order(self, order_id: UUID) -> list[Payment]:
        rows = await self.db.fetch("payments.list_by_order",
                                   "SELECT * FROM payments WHERE order_id = $1 ORDER BY created_at", order_id)
        return [await self._to_model(r) for r in rows]

    async def _to_model(self, row) -> Payment:
        attempts = await self.db.fetch(
            "payment_attempts.list",
            "SELECT attempt_no, outcome, provider_latency_ms, created_at FROM payment_attempts "
            "WHERE payment_id = $1 ORDER BY attempt_no", row["payment_id"])
        return Payment(**dict(row), attempts=[PaymentAttempt(**dict(a)) for a in attempts])

    # --- commands -------------------------------------------------------------------------
    async def create(self, body: PaymentIn, idempotency_key: str | None) -> tuple[Payment, bool]:
        key = idempotency_key or f"order:{body.order_id}"
        row = await self.db.fetchrow(
            "payments.insert",
            "INSERT INTO payments (order_id, idempotency_key, amount, currency, payment_method, status, provider) "
            "VALUES ($1, $2, $3, $4, $5, 'PENDING', $6) ON CONFLICT (idempotency_key) DO NOTHING RETURNING *",
            body.order_id, key, body.amount, body.currency, body.payment_method, self.s.provider_name)
        if row is None:  # idempotent replay
            existing = await self.db.fetchrow("payments.get_by_key",
                                              "SELECT * FROM payments WHERE idempotency_key = $1", key)
            if existing["status"] == "PENDING":
                raise Conflict("payment is still being processed", code="PAYMENT_IN_PROGRESS")
            log.info("payment_replayed", payment_id=str(existing["payment_id"]), idempotency_key=key)
            return await self._to_model(existing), False

        payment_id = row["payment_id"]
        log.info("payment_started", payment_id=str(payment_id), order_id=str(body.order_id),
                 amount=str(body.amount), currency=body.currency, payment_method=body.payment_method)

        status, provider_ref, reason = "FAILED", None, "provider_unavailable"
        for attempt_no in range(1, self.s.provider_max_attempts + 1):
            try:
                result = await self.provider.authorize(amount=body.amount, currency=body.currency,
                                                       method=body.payment_method, reference=str(payment_id))
                await self._record_attempt(payment_id, attempt_no, result.outcome, result.latency_ms, result.raw)
                if result.outcome == "approved":
                    status, provider_ref, reason = "CAPTURED", result.provider_ref, None
                else:
                    status, reason = "DECLINED", result.reason
                break
            except ProviderTimeout as exc:
                await self._record_attempt(payment_id, attempt_no, "timeout", self.s.provider_timeout_ms, {"error": str(exc)})
                reason = "provider_timeout"
                log.warning("payment_provider_timeout", payment_id=str(payment_id), attempt=attempt_no)
            except ProviderError as exc:
                await self._record_attempt(payment_id, attempt_no, "error", 0, {"error": str(exc)})
                reason = "provider_error"
                log.warning("payment_provider_error", payment_id=str(payment_id), attempt=attempt_no, error=str(exc))

        updated = await self.db.fetchrow(
            "payments.update_status",
            "UPDATE payments SET status = $2, provider_ref = $3, failure_reason = $4, updated_at = now() "
            "WHERE payment_id = $1 RETURNING *", payment_id, status, provider_ref, reason)

        PAYMENTS_TOTAL.labels(self.s.service_name, status, body.payment_method).inc()
        PAYMENT_AMOUNT_TOTAL.labels(self.s.service_name, status, body.currency).inc(float(body.amount))
        if status != "CAPTURED":
            PAYMENT_FAILURES_TOTAL.labels(self.s.service_name, reason or "unknown").inc()
            log.warning("payment_failed", payment_id=str(payment_id), order_id=str(body.order_id),
                        status=status, reason=reason, payment_method=body.payment_method)
        else:
            log.info("payment_captured", payment_id=str(payment_id), order_id=str(body.order_id),
                     amount=str(body.amount), provider_ref=provider_ref)
        return await self._to_model(updated), True

    async def _record_attempt(self, payment_id: UUID, attempt_no: int, outcome: str, latency_ms: int, raw: dict | None) -> None:
        await self.db.execute(
            "payment_attempts.insert",
            "INSERT INTO payment_attempts (payment_id, attempt_no, outcome, provider_latency_ms, provider_response) "
            "VALUES ($1, $2, $3, $4, $5::jsonb)", payment_id, attempt_no, outcome, latency_ms, json.dumps(raw or {}))

    async def refund(self, payment_id: UUID) -> tuple[Payment, bool]:
        async with self.db.transaction() as tx:
            row = await tx.fetchrow("payments.lock", "SELECT * FROM payments WHERE payment_id = $1 FOR UPDATE", payment_id)
            if row is None:
                raise NotFound(f"payment {payment_id} not found", code="PAYMENT_NOT_FOUND")
            if row["status"] == "REFUNDED":
                return await self._to_model(row), False
            if row["status"] != "CAPTURED":
                raise Conflict(f"cannot refund a payment in status {row['status']}", code="PAYMENT_STATE_CONFLICT")
            updated = await tx.fetchrow("payments.refund",
                                        "UPDATE payments SET status = 'REFUNDED', updated_at = now() WHERE payment_id = $1 RETURNING *",
                                        payment_id)
        REFUNDS_TOTAL.labels(self.s.service_name).inc()
        PAYMENT_AMOUNT_TOTAL.labels(self.s.service_name, "REFUNDED", row["currency"]).inc(float(Decimal(row["amount"])))
        log.info("payment_refunded", payment_id=str(payment_id), order_id=str(row["order_id"]), amount=str(row["amount"]))
        return await self._to_model(updated), True
