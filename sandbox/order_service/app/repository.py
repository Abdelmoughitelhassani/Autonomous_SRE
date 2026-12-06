"""SQL access for the order service (schema ``orders``)."""

from __future__ import annotations

import json
from decimal import Decimal
from uuid import UUID

from sre_common.db import Database, Transaction
from sre_common.errors import NotFound

from .schemas import Customer, CustomerPage, Order, OrderEvent, OrderItem, OrderPage


class OrderRepository:
    def __init__(self, db: Database) -> None:
        self.db = db

    # --- customers -------------------------------------------------------------------
    async def get_customer(self, customer_id: UUID) -> Customer:
        row = await self.db.fetchrow("customers.get", "SELECT * FROM customers WHERE customer_id = $1", customer_id)
        if row is None:
            raise NotFound(f"customer {customer_id} not found", code="CUSTOMER_NOT_FOUND")
        return Customer(**dict(row))

    async def list_customers(self, limit: int, offset: int) -> CustomerPage:
        total = await self.db.fetchval("customers.count", "SELECT count(*) FROM customers")
        rows = await self.db.fetch("customers.list",
                                   "SELECT * FROM customers ORDER BY customer_code LIMIT $1 OFFSET $2", limit, offset)
        return CustomerPage(items=[Customer(**dict(r)) for r in rows], total=total, limit=limit, offset=offset)

    async def sample_customers(self, n: int) -> list[Customer]:
        rows = await self.db.fetch("customers.sample",
                                   "SELECT * FROM customers TABLESAMPLE BERNOULLI (5) ORDER BY random() LIMIT $1", n)
        return [Customer(**dict(r)) for r in rows]

    # --- orders -----------------------------------------------------------------------------
    async def get_order(self, order_id: UUID, with_events: bool = False) -> Order:
        row = await self.db.fetchrow("orders.get", "SELECT * FROM orders WHERE order_id = $1", order_id)
        if row is None:
            raise NotFound(f"order {order_id} not found", code="ORDER_NOT_FOUND")
        return await self._hydrate(row, with_events)

    async def get_by_idempotency_key(self, key: str) -> Order | None:
        row = await self.db.fetchrow("orders.get_by_key", "SELECT * FROM orders WHERE idempotency_key = $1", key)
        return await self._hydrate(row, False) if row else None

    async def list_orders(self, *, customer_id: UUID | None, status: str | None, limit: int, offset: int) -> OrderPage:
        clauses, args = [], []
        if customer_id is not None:
            args.append(customer_id)
            clauses.append(f"customer_id = ${len(args)}")
        if status:
            args.append(status)
            clauses.append(f"status = ${len(args)}")
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = await self.db.fetch("orders.list",
                                   f"SELECT * FROM orders {where} ORDER BY created_at DESC LIMIT ${len(args) + 1} OFFSET ${len(args) + 2}",
                                   *args, limit, offset)
        return OrderPage(items=[Order(**dict(r)) for r in rows], limit=limit, offset=offset)

    async def _hydrate(self, row, with_events: bool) -> Order:
        items = await self.db.fetch("order_items.list",
                                    "SELECT line_no, product_id, quantity, unit_price, line_total FROM order_items "
                                    "WHERE order_id = $1 ORDER BY line_no", row["order_id"])
        events = []
        if with_events:
            ev = await self.db.fetch("order_events.list",
                                     "SELECT event_type, payload, created_at FROM order_events WHERE order_id = $1 ORDER BY event_id",
                                     row["order_id"])
            events = [OrderEvent(event_type=e["event_type"], payload=json.loads(e["payload"]), created_at=e["created_at"])
                      for e in ev]
        return Order(**dict(row), items=[OrderItem(**dict(i)) for i in items], events=events)

    async def insert_order(self, tx: Transaction, *, order_id: UUID, customer_id: UUID, total: Decimal, currency: str,
                           reservation_id: UUID, items: list[dict], idempotency_key: str | None) -> None:
        await tx.execute(
            "orders.insert",
            "INSERT INTO orders (order_id, customer_id, status, payment_status, currency, total_amount, item_count, "
            "reservation_id, idempotency_key) VALUES ($1, $2, 'PENDING_PAYMENT', 'PENDING', $3, $4, $5, $6, $7)",
            order_id, customer_id, currency, total, len(items), reservation_id, idempotency_key)
        await tx.executemany(
            "order_items.insert",
            "INSERT INTO order_items (order_id, line_no, product_id, quantity, unit_price, line_total) "
            "VALUES ($1, $2, $3, $4, $5, $6)",
            [(order_id, i + 1, it["product_id"], it["quantity"], it["unit_price"], it["line_total"])
             for i, it in enumerate(items)])
        await self.add_event(tx, order_id, "order_created", {"total_amount": str(total), "items": len(items)})

    async def add_event(self, tx: Transaction, order_id: UUID, event_type: str, payload: dict) -> None:
        await tx.execute("order_events.insert",
                         "INSERT INTO order_events (order_id, event_type, payload) VALUES ($1, $2, $3::jsonb)",
                         order_id, event_type, json.dumps(payload, default=str))

    async def update_status(self, tx: Transaction, order_id: UUID, *, status: str, payment_status: str | None = None,
                            payment_id: UUID | None = None, failure_reason: str | None = None,
                            expected_status: str | None = None) -> bool:
        """Optimistic transition; returns False if ``expected_status`` no longer matches."""
        row = await tx.fetchrow(
            "orders.update_status",
            "UPDATE orders SET status = $2, payment_status = coalesce($3, payment_status), "
            "payment_id = coalesce($4, payment_id), failure_reason = $5, version = version + 1, updated_at = now() "
            "WHERE order_id = $1 AND ($6::text IS NULL OR status = $6) RETURNING order_id",
            order_id, status, payment_status, payment_id, failure_reason, expected_status)
        if row is not None:
            await self.add_event(tx, order_id, f"order_{status.lower()}",
                                 {"payment_status": payment_status, "payment_id": payment_id, "reason": failure_reason})
        return row is not None

    async def lock_order(self, tx: Transaction, order_id: UUID):
        row = await tx.fetchrow("orders.lock", "SELECT * FROM orders WHERE order_id = $1 FOR UPDATE", order_id)
        if row is None:
            raise NotFound(f"order {order_id} not found", code="ORDER_NOT_FOUND")
        return row

    # --- background jobs ------------------------------------------------------------------------
    async def stale_pending(self, older_than_s: int, limit: int) -> list:
        return await self.db.fetch("orders.list_stale_pending",
                                   "SELECT order_id, created_at FROM orders WHERE status = 'PENDING_PAYMENT' "
                                   "AND updated_at < now() - make_interval(secs => $1) ORDER BY updated_at LIMIT $2",
                                   older_than_s, limit)

    async def advance_fulfilment(self, from_status: str, to_status: str, after_s: int, limit: int) -> list[UUID]:
        rows = await self.db.fetch(
            "orders.advance_fulfilment",
            "WITH batch AS (SELECT order_id FROM orders WHERE status = $1 AND updated_at < now() - make_interval(secs => $3) "
            "ORDER BY updated_at LIMIT $4 FOR UPDATE SKIP LOCKED) "
            "UPDATE orders o SET status = $2, version = version + 1, updated_at = now() FROM batch WHERE o.order_id = batch.order_id "
            "RETURNING o.order_id", from_status, to_status, after_s, limit)
        ids = [r["order_id"] for r in rows]
        if ids:
            await self.db.execute("order_events.insert_batch",
                                  "INSERT INTO order_events (order_id, event_type, payload) "
                                  "SELECT unnest($1::uuid[]), $2, '{}'::jsonb", ids, f"order_{to_status.lower()}")
        return ids

    async def status_counts(self) -> dict[str, int]:
        rows = await self.db.fetch("orders.status_counts",
                                   "SELECT status, count(*) AS n FROM orders WHERE created_at > now() - interval '1 day' GROUP BY status")
        return {r["status"]: r["n"] for r in rows}
