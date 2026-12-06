"""Order checkout saga and lifecycle.

    POST /orders
      1. validate customer                         (orders DB)
      2. reserve stock                              (inventory-service, sync)
      3. persist order PENDING_PAYMENT              (orders DB)
      4. charge                                     (payment-service, sync, idempotent)
      5. CONFIRMED  -> publish order.confirmed      (inventory commits the reservation)
         PAYMENT_FAILED -> publish order.payment_failed (inventory releases stock)
         payment-service unreachable -> order stays PENDING_PAYMENT, 503 to the caller,
         the reconciler settles it later (or abandons it after the reservation TTL).
"""

from __future__ import annotations

import time
import uuid
from decimal import Decimal
from uuid import UUID

from opentelemetry import trace

from sre_common.db import Database
from sre_common.errors import Conflict, DependencyUnavailable
from sre_common.events import EventBus
from sre_common.http_client import ServiceClient, UpstreamError
from sre_common.logging import get_logger
from sre_common.metrics import business_counter, business_gauge, business_histogram

from .repository import OrderRepository
from .schemas import Order, OrderIn
from .settings import Settings

log = get_logger(__name__)
tracer = trace.get_tracer("order-service")

ORDERS_TOTAL = business_counter("orders_total", "Orders by lifecycle transition.", ("status",))
CHECKOUTS_TOTAL = business_counter("checkouts_total", "Checkout attempts that produced an order.")
ORDERS_REJECTED_TOTAL = business_counter("orders_rejected_total", "Checkouts rejected before an order existed.", ("reason",))
ORDER_VALUE_TOTAL = business_counter("order_value_total", "Sum of confirmed order amounts (synthetic revenue).", ("currency",))
ORDER_ITEMS = business_histogram("order_items_per_order", "Items per order.", buckets=(1, 2, 3, 4, 5, 6, 8, 10, 15, 20))
ORDER_AMOUNT = business_histogram("order_amount", "Order amount distribution.",
                                  buckets=(10, 25, 50, 75, 100, 150, 200, 300, 500, 750, 1000, 2000, 5000))
CHECKOUT_DURATION = business_histogram("checkout_duration_seconds", "End-to-end checkout saga latency.", ("outcome",))
ORDERS_PENDING = business_gauge("orders_pending_payment", "Orders currently waiting for a payment outcome.")
ORDERS_BY_STATUS_24H = business_gauge("orders_by_status_24h", "Orders created in the last 24h by status.", ("status",))
CANCELLATIONS_TOTAL = business_counter("order_cancellations_total", "Order cancellations.", ("previous_status",))


class OrderService:
    def __init__(self, db: Database, repo: OrderRepository, inventory: ServiceClient, payments: ServiceClient,
                 bus: EventBus, settings: Settings) -> None:
        self.db = db
        self.repo = repo
        self.inventory = inventory
        self.payments = payments
        self.bus = bus
        self.s = settings

    # --- checkout ---------------------------------------------------------------------
    async def create_order(self, body: OrderIn, idempotency_key: str | None) -> tuple[Order, bool]:
        if idempotency_key:
            existing = await self.repo.get_by_idempotency_key(idempotency_key)
            if existing is not None:
                log.info("order_replayed", order_id=str(existing.order_id), idempotency_key=idempotency_key)
                return existing, False

        start = time.perf_counter()
        customer = await self.repo.get_customer(body.customer_id)
        order_id = uuid.uuid4()
        log.info("checkout_started", order_id=str(order_id), customer_id=str(customer.customer_id),
                 customer_segment=customer.segment, items=len(body.items), payment_method=body.payment_method)

        # 1. reserve stock (prices come back from inventory - the source of truth)
        try:
            reservation = await self.inventory.post_json(
                "/reservations", {"order_id": str(order_id),
                                  "items": [{"product_id": str(i.product_id), "quantity": i.quantity} for i in body.items]},
                headers={"Idempotency-Key": str(order_id)}, timeout_s=self.s.inventory_timeout_s)
        except UpstreamError as exc:
            reason = exc.error_type if exc.status_code is None or exc.status_code >= 500 else \
                (exc.body.get("error", {}).get("code", "rejected").lower() if isinstance(exc.body, dict) else "rejected")
            ORDERS_REJECTED_TOTAL.labels(self.s.service_name, reason).inc()
            CHECKOUT_DURATION.labels(self.s.service_name, "rejected").observe(time.perf_counter() - start)
            log.warning("checkout_rejected", order_id=str(order_id), stage="reserve_stock", reason=reason)
            raise

        items = [{"product_id": UUID(i["product_id"]), "quantity": i["quantity"],
                  "unit_price": Decimal(str(i["unit_price"])), "line_total": Decimal(str(i["line_total"]))}
                 for i in reservation["items"]]
        total = Decimal(str(reservation["total_amount"]))
        currency = reservation.get("currency", "EUR")

        # 2. persist the order
        async with self.db.transaction() as tx:
            await self.repo.insert_order(tx, order_id=order_id, customer_id=customer.customer_id, total=total,
                                         currency=currency, reservation_id=UUID(reservation["reservation_id"]),
                                         items=items, idempotency_key=idempotency_key)
        CHECKOUTS_TOTAL.labels(self.s.service_name).inc()
        ORDERS_TOTAL.labels(self.s.service_name, "PENDING_PAYMENT").inc()
        ORDER_ITEMS.labels(self.s.service_name).observe(sum(i["quantity"] for i in items))
        ORDER_AMOUNT.labels(self.s.service_name).observe(float(total))

        # 3. charge
        try:
            payment = await self.payments.post_json(
                "/payments", {"order_id": str(order_id), "amount": str(total), "currency": currency,
                              "payment_method": body.payment_method},
                headers={"Idempotency-Key": f"order:{order_id}"}, timeout_s=self.s.payment_timeout_s)
        except UpstreamError as exc:
            async with self.db.transaction() as tx:
                await self.repo.update_status(tx, order_id, status="PENDING_PAYMENT",
                                              failure_reason=f"payment_service_{exc.error_type}",
                                              expected_status="PENDING_PAYMENT")
            CHECKOUT_DURATION.labels(self.s.service_name, "payment_unavailable").observe(time.perf_counter() - start)
            log.error("checkout_payment_unavailable", order_id=str(order_id), error_type=exc.error_type,
                      message="order left PENDING_PAYMENT for reconciliation")
            raise DependencyUnavailable("payment service unavailable, order pending reconciliation",
                                        details={"order_id": str(order_id), "target": exc.target,
                                                 "error_type": exc.error_type}) from exc

        order = await self._settle(order_id, payment)
        outcome = "confirmed" if order.status == "CONFIRMED" else "payment_failed"
        CHECKOUT_DURATION.labels(self.s.service_name, outcome).observe(time.perf_counter() - start)
        log.info("checkout_completed", order_id=str(order_id), status=order.status, payment_status=order.payment_status,
                 total_amount=str(order.total_amount), duration_ms=round((time.perf_counter() - start) * 1000))
        return order, True

    async def _settle(self, order_id: UUID, payment: dict) -> Order:
        """Apply a payment outcome to a PENDING_PAYMENT order and publish the domain event."""
        payment_id = UUID(payment["payment_id"])
        status = payment["status"]
        if status == "CAPTURED":
            new_status, pay_status, event, reason = "CONFIRMED", "PAID", "order.confirmed", None
        elif status == "DECLINED":
            new_status, pay_status, event, reason = "PAYMENT_FAILED", "DECLINED", "order.payment_failed", payment.get("failure_reason")
        elif status == "FAILED":
            new_status, pay_status, event, reason = "PAYMENT_FAILED", "FAILED", "order.payment_failed", payment.get("failure_reason")
        else:  # PENDING / REFUNDED: nothing to settle yet
            return await self.repo.get_order(order_id)

        async with self.db.transaction() as tx:
            changed = await self.repo.update_status(tx, order_id, status=new_status, payment_status=pay_status,
                                                    payment_id=payment_id, failure_reason=reason,
                                                    expected_status="PENDING_PAYMENT")
        if changed:
            ORDERS_TOTAL.labels(self.s.service_name, new_status).inc()
            order = await self.repo.get_order(order_id)
            if new_status == "CONFIRMED":
                ORDER_VALUE_TOTAL.labels(self.s.service_name, order.currency).inc(float(order.total_amount))
                log.info("order_confirmed", order_id=str(order_id), payment_id=str(payment_id),
                         total_amount=str(order.total_amount))
            else:
                log.warning("order_payment_failed", order_id=str(order_id), payment_id=str(payment_id), reason=reason)
            await self.bus.publish(event, {"order_id": str(order_id), "payment_id": str(payment_id),
                                           "total_amount": str(order.total_amount), "reason": reason}, key=str(order_id))
            return order
        return await self.repo.get_order(order_id)

    # --- cancellation -----------------------------------------------------------------------
    async def cancel_order(self, order_id: UUID, reason: str = "customer_request") -> tuple[Order, bool]:
        order = await self.repo.get_order(order_id)
        previous = order.status
        if previous == "CANCELLED":
            return order, False
        if previous not in ("CONFIRMED", "PENDING_PAYMENT", "PAYMENT_FAILED"):
            raise Conflict(f"order in status {previous} cannot be cancelled", code="ORDER_STATE_CONFLICT")

        payment_status = order.payment_status
        if previous == "CONFIRMED" and order.payment_id is not None:
            # Refund first, outside any DB transaction (never hold row locks across a network call).
            try:
                await self.payments.post_json(f"/payments/{order.payment_id}/refund", {}, retries=1)
                payment_status = "REFUNDED"
            except UpstreamError as exc:
                raise DependencyUnavailable("refund failed, order not cancelled",
                                            details={"target": exc.target, "error_type": exc.error_type}) from exc

        async with self.db.transaction() as tx:
            changed = await self.repo.update_status(tx, order_id, status="CANCELLED", payment_status=payment_status,
                                                    failure_reason=reason, expected_status=previous)
        if not changed:
            raise Conflict("order changed concurrently, retry", code="ORDER_STATE_CONFLICT")
        ORDERS_TOTAL.labels(self.s.service_name, "CANCELLED").inc()
        CANCELLATIONS_TOTAL.labels(self.s.service_name, previous).inc()
        log.info("order_cancelled", order_id=str(order_id), previous_status=previous, reason=reason)
        if previous in ("CONFIRMED", "PENDING_PAYMENT"):
            await self.bus.publish("order.cancelled", {"order_id": str(order_id), "previous_status": previous,
                                                       "reason": reason}, key=str(order_id))
        return await self.repo.get_order(order_id), True

    # --- background jobs --------------------------------------------------------------------------
    async def reconcile_pending(self) -> None:
        """Settle orders whose payment outcome we never received (payment-service was down / timed out)."""
        stale = await self.repo.stale_pending(self.s.reconcile_after_s, limit=50)
        if not stale:
            return
        settled = abandoned = 0
        for row in stale:
            order_id = row["order_id"]
            with tracer.start_as_current_span("reconcile_order", attributes={"order.id": str(order_id)}):
                try:
                    payments = await self.payments.get_json("/payments", params={"order_id": str(order_id)}, retries=0)
                except UpstreamError:
                    log.warning("reconcile_payment_service_unavailable", order_id=str(order_id))
                    break  # dependency still down - try again next tick
                final = [p for p in payments if p["status"] in ("CAPTURED", "DECLINED", "FAILED")]
                if final:
                    await self._settle(order_id, final[-1])
                    settled += 1
                elif (time.time() - row["created_at"].timestamp()) > self.s.abandon_pending_after_s:
                    async with self.db.transaction() as tx:
                        await self.repo.update_status(tx, order_id, status="FAILED", payment_status="FAILED",
                                                      failure_reason="payment_never_completed",
                                                      expected_status="PENDING_PAYMENT")
                    ORDERS_TOTAL.labels(self.s.service_name, "FAILED").inc()
                    await self.bus.publish("order.cancelled", {"order_id": str(order_id), "previous_status": "PENDING_PAYMENT",
                                                               "reason": "payment_never_completed"}, key=str(order_id))
                    abandoned += 1
        if settled or abandoned:
            log.info("orders_reconciled", settled=settled, abandoned=abandoned, examined=len(stale))

    async def advance_fulfilment(self) -> None:
        shipped = await self.repo.advance_fulfilment("CONFIRMED", "SHIPPED", self.s.ship_after_s, limit=200)
        delivered = await self.repo.advance_fulfilment("SHIPPED", "DELIVERED", self.s.deliver_after_s, limit=200)
        for n, status in ((len(shipped), "SHIPPED"), (len(delivered), "DELIVERED")):
            if n:
                ORDERS_TOTAL.labels(self.s.service_name, status).inc(n)
        if shipped or delivered:
            log.info("fulfilment_advanced", shipped=len(shipped), delivered=len(delivered))

    async def refresh_gauges(self) -> None:
        counts = await self.repo.status_counts()
        for status in ("PENDING_PAYMENT", "CONFIRMED", "PAYMENT_FAILED", "SHIPPED", "DELIVERED", "CANCELLED", "FAILED"):
            ORDERS_BY_STATUS_24H.labels(self.s.service_name, status).set(counts.get(status, 0))
        ORDERS_PENDING.labels(self.s.service_name).set(counts.get("PENDING_PAYMENT", 0))
