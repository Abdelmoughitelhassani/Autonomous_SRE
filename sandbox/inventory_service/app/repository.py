"""SQL access for the inventory service (schema ``inventory``).

Stock model: ``stock_on_hand`` is physical stock, ``stock_reserved`` the part
held by unpaid orders.  ``available = on_hand - reserved``.  Reservations are
COMMITTED (stock leaves the warehouse) when the order is confirmed, RELEASED
when payment fails / the order is cancelled, EXPIRED by the sweeper.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
from uuid import UUID

from sre_common.db import Database, Transaction
from sre_common.errors import Conflict, InsufficientStock, NotFound
from sre_common.logging import get_logger
from sre_common.metrics import business_counter, business_gauge

from .schemas import (
    CategorySummary,
    Product,
    ProductPage,
    Reservation,
    ReservationItem,
    ReservationItemIn,
)

log = get_logger(__name__)

RESERVATIONS_TOTAL = business_counter(
    "inventory_reservations_total", "Stock reservation outcomes.", ("outcome",))
RESERVED_UNITS = business_gauge(
    "inventory_reserved_units", "Units currently held by open reservations.")
LOW_STOCK_PRODUCTS = business_gauge(
    "inventory_low_stock_products", "Active products whose available stock is below the threshold.")
OUT_OF_STOCK_PRODUCTS = business_gauge(
    "inventory_out_of_stock_products", "Active products with zero available stock.")

_OUTCOME = {"commit": "committed", "release": "released", "expire": "expired", "restock": "restocked"}

_PRODUCT_COLS = """
    product_id, sku, name, category, price, currency, stock_on_hand, stock_reserved,
    (stock_on_hand - stock_reserved) AS stock_available, supplier_id, is_active
"""


def _product(row) -> Product:
    return Product(**dict(row))


class InventoryRepository:
    def __init__(self, db: Database, service: str) -> None:
        self.db = db
        self.service = service

    # --- catalogue ------------------------------------------------------------------
    async def list_products(self, *, category: str | None, query: str | None, limit: int,
                            offset: int, in_stock: bool) -> ProductPage:
        clauses = ["is_active"]
        args: list = []
        if category:
            args.append(category)
            clauses.append(f"category = ${len(args)}")
        if query:
            args.append(f"{query.lower()}%")
            clauses.append(f"lower(name) LIKE ${len(args)}")
        if in_stock:
            clauses.append("stock_on_hand - stock_reserved > 0")
        where = " AND ".join(clauses)
        total = await self.db.fetchval("products.count", f"SELECT count(*) FROM products WHERE {where}", *args)
        rows = await self.db.fetch(
            "products.list",
            f"SELECT {_PRODUCT_COLS} FROM products WHERE {where} ORDER BY name, product_id "
            f"LIMIT ${len(args) + 1} OFFSET ${len(args) + 2}", *args, limit, offset)
        return ProductPage(items=[_product(r) for r in rows], total=total, limit=limit, offset=offset)

    async def get_product(self, product_id: UUID) -> Product:
        row = await self.db.fetchrow("products.get", f"SELECT {_PRODUCT_COLS} FROM products WHERE product_id = $1",
                                     product_id)
        if row is None:
            raise NotFound(f"product {product_id} not found", code="PRODUCT_NOT_FOUND")
        return _product(row)

    async def categories(self) -> list[CategorySummary]:
        rows = await self.db.fetch(
            "products.categories",
            "SELECT category, count(*) AS products, "
            "coalesce(sum(stock_on_hand - stock_reserved), 0)::bigint AS units_available "
            "FROM products WHERE is_active GROUP BY category ORDER BY category")
        return [CategorySummary(**dict(r)) for r in rows]

    # --- reservations ---------------------------------------------------------------------
    async def get_reservation(self, reservation_id: UUID) -> Reservation:
        async with self.db.transaction() as tx:
            row = await tx.fetchrow("reservations.get",
                                    "SELECT * FROM reservations WHERE reservation_id = $1", reservation_id)
            if row is None:
                raise NotFound(f"reservation {reservation_id} not found", code="RESERVATION_NOT_FOUND")
            return await self._load(tx, row)

    async def get_reservation_by_order(self, tx: Transaction, order_id: UUID) -> Reservation | None:
        row = await tx.fetchrow("reservations.get_by_order",
                                "SELECT * FROM reservations WHERE order_id = $1", order_id)
        return await self._load(tx, row) if row else None

    async def _load(self, tx: Transaction, row) -> Reservation:
        items = await tx.fetch(
            "reservation_items.list",
            "SELECT ri.product_id, p.name, ri.quantity, ri.unit_price, (ri.quantity * ri.unit_price) AS line_total "
            "FROM reservation_items ri JOIN products p USING (product_id) WHERE ri.reservation_id = $1 "
            "ORDER BY p.name", row["reservation_id"])
        rit = [ReservationItem(**dict(i)) for i in items]
        return Reservation(reservation_id=row["reservation_id"], order_id=row["order_id"], status=row["status"],
                           items=rit, total_amount=sum((i.line_total for i in rit), Decimal("0")),
                           expires_at=row["expires_at"], created_at=row["created_at"])

    async def reserve(self, order_id: UUID, items: list[ReservationItemIn], ttl_seconds: int) -> tuple[Reservation, bool]:
        """Reserve stock for an order.  Idempotent on ``order_id``.  Returns (reservation, created)."""
        # Merge duplicate product lines, lock rows in a stable order to avoid deadlocks.
        wanted: dict[UUID, int] = {}
        for it in items:
            wanted[it.product_id] = wanted.get(it.product_id, 0) + it.quantity
        product_ids = sorted(wanted)

        async with self.db.transaction() as tx:
            existing = await self.get_reservation_by_order(tx, order_id)
            if existing is not None:
                return existing, False

            rows = await tx.fetch(
                "products.lock_for_reservation",
                "SELECT product_id, name, price, is_active, stock_on_hand - stock_reserved AS available "
                "FROM products WHERE product_id = ANY($1::uuid[]) ORDER BY product_id FOR UPDATE",
                product_ids)
            found = {r["product_id"]: r for r in rows}
            missing = [str(pid) for pid in product_ids if pid not in found or not found[pid]["is_active"]]
            if missing:
                RESERVATIONS_TOTAL.labels(self.service, "product_not_found").inc()
                raise NotFound("unknown or inactive product(s)", code="PRODUCT_NOT_FOUND",
                               details={"product_ids": missing})
            short = [{"product_id": str(pid), "requested": wanted[pid], "available": found[pid]["available"]}
                     for pid in product_ids if found[pid]["available"] < wanted[pid]]
            if short:
                RESERVATIONS_TOTAL.labels(self.service, "insufficient_stock").inc()
                log.info("reservation_rejected", order_id=str(order_id), reason="insufficient_stock", items=short)
                raise InsufficientStock("insufficient stock", details={"items": short})

            expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
            res_row = await tx.fetchrow(
                "reservations.insert",
                "INSERT INTO reservations (order_id, status, expires_at) VALUES ($1, 'RESERVED', $2) RETURNING *",
                order_id, expires_at)
            rid = res_row["reservation_id"]
            await tx.executemany(
                "reservation_items.insert",
                "INSERT INTO reservation_items (reservation_id, product_id, quantity, unit_price) VALUES ($1, $2, $3, $4)",
                [(rid, pid, wanted[pid], found[pid]["price"]) for pid in product_ids])
            await tx.executemany(
                "products.reserve_stock",
                "UPDATE products SET stock_reserved = stock_reserved + $2, updated_at = now() WHERE product_id = $1",
                [(pid, wanted[pid]) for pid in product_ids])
            await tx.executemany(
                "stock_movements.insert",
                "INSERT INTO stock_movements (product_id, delta, reason, order_id) VALUES ($1, $2, 'reserve', $3)",
                [(pid, -wanted[pid], order_id) for pid in product_ids])
            reservation = await self._load(tx, res_row)

        RESERVATIONS_TOTAL.labels(self.service, "reserved").inc()
        log.info("reservation_created", reservation_id=str(rid), order_id=str(order_id),
                 items=len(product_ids), units=sum(wanted.values()), total_amount=str(reservation.total_amount))
        return reservation, True

    async def _transition(self, tx: Transaction, reservation_id: UUID | None, order_id: UUID | None,
                          target: str, reason: str) -> Reservation | None:
        """Move RESERVED -> COMMITTED | RELEASED | EXPIRED and adjust stock.  Idempotent."""
        if reservation_id is not None:
            row = await tx.fetchrow("reservations.lock", "SELECT * FROM reservations WHERE reservation_id = $1 FOR UPDATE",
                                    reservation_id)
        else:
            row = await tx.fetchrow("reservations.lock_by_order", "SELECT * FROM reservations WHERE order_id = $1 FOR UPDATE",
                                    order_id)
        if row is None:
            return None
        if row["status"] == target:
            return await self._load(tx, row)  # already done (redelivery)
        if row["status"] == "COMMITTED" and target == "RELEASED":
            reason = "restock"  # cancelled after confirmation: goods come back to the warehouse
        elif row["status"] != "RESERVED":
            raise Conflict(f"reservation is {row['status']}, cannot {reason}", code="RESERVATION_STATE_CONFLICT")

        items = await tx.fetch("reservation_items.list_for_update",
                               "SELECT product_id, quantity FROM reservation_items WHERE reservation_id = $1 ORDER BY product_id",
                               row["reservation_id"])
        if target == "COMMITTED":
            sql = ("UPDATE products SET stock_on_hand = stock_on_hand - $2, stock_reserved = stock_reserved - $2, "
                   "updated_at = now() WHERE product_id = $1")
            deltas = [(i["product_id"], -i["quantity"]) for i in items]
        elif reason == "restock":
            sql = "UPDATE products SET stock_on_hand = stock_on_hand + $2, updated_at = now() WHERE product_id = $1"
            deltas = [(i["product_id"], i["quantity"]) for i in items]
        else:
            sql = "UPDATE products SET stock_reserved = stock_reserved - $2, updated_at = now() WHERE product_id = $1"
            deltas = [(i["product_id"], i["quantity"]) for i in items]
        await tx.executemany(f"products.{reason}_stock", sql, [(i["product_id"], i["quantity"]) for i in items])
        await tx.executemany("stock_movements.insert",
                             "INSERT INTO stock_movements (product_id, delta, reason, order_id) VALUES ($1, $2, $3, $4)",
                             [(pid, d, reason, row["order_id"]) for pid, d in deltas])
        updated = await tx.fetchrow("reservations.update_status",
                                    "UPDATE reservations SET status = $2, updated_at = now() WHERE reservation_id = $1 RETURNING *",
                                    row["reservation_id"], target)
        outcome = _OUTCOME[reason]
        RESERVATIONS_TOTAL.labels(self.service, outcome).inc()
        log.info(f"reservation_{outcome}", reservation_id=str(row["reservation_id"]), order_id=str(row["order_id"]))
        return await self._load(tx, updated)

    async def commit_by_order(self, order_id: UUID) -> Reservation | None:
        async with self.db.transaction() as tx:
            return await self._transition(tx, None, order_id, "COMMITTED", "commit")

    async def release_by_order(self, order_id: UUID) -> Reservation | None:
        async with self.db.transaction() as tx:
            return await self._transition(tx, None, order_id, "RELEASED", "release")

    async def commit(self, reservation_id: UUID) -> Reservation:
        async with self.db.transaction() as tx:
            res = await self._transition(tx, reservation_id, None, "COMMITTED", "commit")
        if res is None:
            raise NotFound("reservation not found", code="RESERVATION_NOT_FOUND")
        return res

    async def release(self, reservation_id: UUID) -> Reservation:
        async with self.db.transaction() as tx:
            res = await self._transition(tx, reservation_id, None, "RELEASED", "release")
        if res is None:
            raise NotFound("reservation not found", code="RESERVATION_NOT_FOUND")
        return res

    # --- background jobs ------------------------------------------------------------------
    async def expire_stale(self, limit: int = 100) -> int:
        rows = await self.db.fetch("reservations.list_expired",
                                   "SELECT reservation_id FROM reservations WHERE status = 'RESERVED' AND expires_at < now() "
                                   "ORDER BY expires_at LIMIT $1", limit)
        n = 0
        for r in rows:
            try:
                async with self.db.transaction() as tx:
                    if await self._transition(tx, r["reservation_id"], None, "EXPIRED", "expire"):
                        n += 1
            except Conflict:
                continue
        return n

    async def refresh_stock_gauges(self, low_threshold: int) -> None:
        row = await self.db.fetchrow(
            "products.stock_summary",
            "SELECT coalesce(sum(stock_reserved), 0)::bigint AS reserved, "
            "count(*) FILTER (WHERE stock_on_hand - stock_reserved < $1)::int AS low, "
            "count(*) FILTER (WHERE stock_on_hand - stock_reserved <= 0)::int AS oos "
            "FROM products WHERE is_active", low_threshold)
        RESERVED_UNITS.labels(self.service).set(row["reserved"])
        LOW_STOCK_PRODUCTS.labels(self.service).set(row["low"])
        OUT_OF_STOCK_PRODUCTS.labels(self.service).set(row["oos"])
