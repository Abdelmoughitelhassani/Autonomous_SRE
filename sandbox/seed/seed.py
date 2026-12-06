"""Load the deterministic synthetic dataset into PostgreSQL.

    docker compose run --rm seeder            # or: make seed
    SEED=7 SEED_ORDERS=50000 make seed         # different, still reproducible

Environment: SEED, SEED_CUSTOMERS, SEED_PRODUCTS, SEED_ORDERS, SEED_HISTORY_DAYS,
SEED_ANCHOR (ISO-8601, default: current hour -> identical dataset within the
same hour; set it explicitly for byte-identical datasets across days).
The run **replaces** all business data (TRUNCATE ... CASCADE) and prints the
dataset fingerprint so two runs can be compared.
"""

from __future__ import annotations

import asyncio
import os
import sys
import time
from datetime import datetime, timezone

import asyncpg

from generator import Dataset, SeedConfig, generate
from sre_common.logging import configure_logging, get_logger

log = get_logger("seeder")

TABLES = [  # (schema, table, columns, attr) in FK-safe insertion order
    ("orders", "customers", ["customer_id", "customer_code", "country", "segment", "created_at"], "customers"),
    ("inventory", "suppliers", ["supplier_id", "name", "country", "lead_time_days"], "suppliers"),
    ("inventory", "products", ["product_id", "sku", "name", "category", "price", "currency", "stock_on_hand",
                               "stock_reserved", "supplier_id", "is_active", "created_at", "updated_at"], "products"),
    ("orders", "orders", ["order_id", "customer_id", "status", "payment_status", "currency", "total_amount", "item_count",
                          "reservation_id", "payment_id", "failure_reason", "idempotency_key", "version", "created_at",
                          "updated_at"], "orders"),
    ("orders", "order_items", ["order_id", "line_no", "product_id", "quantity", "unit_price", "line_total"], "order_items"),
    ("orders", "order_events", ["order_id", "event_type", "payload", "created_at"], "order_events"),
    ("payments", "payments", ["payment_id", "order_id", "idempotency_key", "amount", "currency", "payment_method", "status",
                              "provider", "provider_ref", "failure_reason", "created_at", "updated_at"], "payments"),
    ("payments", "payment_attempts", ["payment_id", "attempt_no", "outcome", "provider_latency_ms", "provider_response",
                                      "created_at"], "payment_attempts"),
    ("inventory", "reservations", ["reservation_id", "order_id", "status", "expires_at", "created_at", "updated_at"], "reservations"),
    ("inventory", "reservation_items", ["reservation_id", "product_id", "quantity", "unit_price"], "reservation_items"),
    ("inventory", "stock_movements", ["product_id", "delta", "reason", "order_id", "created_at"], "stock_movements"),
]


def config_from_env() -> SeedConfig:
    cfg = SeedConfig(
        seed=int(os.environ.get("SEED", 42)),
        customers=int(os.environ.get("SEED_CUSTOMERS", 5000)),
        products=int(os.environ.get("SEED_PRODUCTS", 3000)),
        orders=int(os.environ.get("SEED_ORDERS", 20000)),
        history_days=int(os.environ.get("SEED_HISTORY_DAYS", 90)),
    )
    anchor = os.environ.get("SEED_ANCHOR")
    if anchor:
        cfg.anchor = datetime.fromisoformat(anchor.replace("Z", "+00:00")).astimezone(timezone.utc)
    return cfg


async def load(ds: Dataset, dsn: str) -> None:
    conn = await asyncpg.connect(dsn, timeout=10)
    try:
        # COPY uses the binary protocol: jsonb binary format is a version byte (1) + the JSON text
        await conn.set_type_codec("jsonb", encoder=lambda v: b"\x01" + v.encode("utf-8"),
                                  decoder=lambda b: b[1:].decode("utf-8"), schema="pg_catalog", format="binary")
        async with conn.transaction():
            all_tables = ", ".join(f"{s}.{t}" for s, t, _, _ in TABLES)
            await conn.execute(f"TRUNCATE {all_tables} RESTART IDENTITY CASCADE")
            for schema, table, columns, attr in TABLES:
                rows = getattr(ds, attr)
                t0 = time.perf_counter()
                await conn.copy_records_to_table(table, schema_name=schema, columns=columns, records=rows)
                log.info("table_loaded", table=f"{schema}.{table}", rows=len(rows),
                         duration_ms=round((time.perf_counter() - t0) * 1000))
        await conn.execute("ANALYZE")
    finally:
        await conn.close()


async def main() -> int:
    cfg = config_from_env()
    log.info("seed_started", seed=cfg.seed, customers=cfg.customers, products=cfg.products, orders=cfg.orders,
             history_days=cfg.history_days, anchor=cfg.anchor.isoformat())
    t0 = time.perf_counter()
    ds = generate(cfg)
    fp = ds.fingerprint()
    log.info("dataset_generated", fingerprint=fp, duration_ms=round((time.perf_counter() - t0) * 1000), **ds.counts())

    if os.environ.get("SEED_DRY_RUN") == "1":
        return 0
    dsn = os.environ.get("DATABASE_URL") or (
        f"postgresql://{os.environ['DB_USER']}:{os.environ['DB_PASSWORD']}"
        f"@{os.environ.get('DB_HOST', 'postgres')}:{os.environ.get('DB_PORT', '5432')}/{os.environ['DB_NAME']}")
    await load(ds, dsn)
    log.info("seed_complete", fingerprint=fp, total_duration_s=round(time.perf_counter() - t0, 1))
    print(f"\nDataset fingerprint: {fp}\n", file=sys.stderr)
    return 0


if __name__ == "__main__":
    configure_logging("seeder", os.environ.get("SERVICE_VERSION", "1.0.0"))
    sys.exit(asyncio.run(main()))
