"""Minimal, dependency-free SQL migration runner.

Applies ``migrations/NNNN_name.sql`` files in order, each inside its own
transaction, and records them in ``public.schema_migrations`` with a checksum
so that an edited, already-applied migration is detected instead of silently
ignored.  Idempotent: re-running is a no-op.  Runs as a one-shot container
before the services start (``depends_on: condition: service_completed_successfully``).
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import sys
from pathlib import Path

import asyncpg

from sre_common.logging import configure_logging, get_logger

MIGRATIONS_DIR = Path(__file__).parent / "migrations"
log = get_logger("db-migrate")


async def wait_for_db(dsn: str, attempts: int = 60) -> asyncpg.Connection:
    for i in range(1, attempts + 1):
        try:
            return await asyncpg.connect(dsn, timeout=5)
        except (OSError, asyncpg.PostgresError, asyncio.TimeoutError) as exc:
            log.warning("db_not_ready", attempt=i, error=str(exc))
            await asyncio.sleep(min(i, 5))
    raise SystemExit("database never became reachable")


async def main() -> int:
    dsn = os.environ.get("DATABASE_URL") or (
        f"postgresql://{os.environ['DB_USER']}:{os.environ['DB_PASSWORD']}"
        f"@{os.environ.get('DB_HOST', 'postgres')}:{os.environ.get('DB_PORT', '5432')}/{os.environ['DB_NAME']}"
    )
    conn = await wait_for_db(dsn)
    try:
        await conn.execute(
            """
            CREATE TABLE IF NOT EXISTS public.schema_migrations (
                version    TEXT PRIMARY KEY,
                name       TEXT NOT NULL,
                checksum   TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """
        )
        await conn.execute("GRANT SELECT ON public.schema_migrations TO sre_readonly")
        applied = {r["version"]: r["checksum"] for r in await conn.fetch("SELECT version, checksum FROM public.schema_migrations")}
        files = sorted(p for p in MIGRATIONS_DIR.glob("*.sql"))
        count = 0
        for path in files:
            version, _, name = path.stem.partition("_")
            sql = path.read_text(encoding="utf-8")
            checksum = hashlib.sha256(sql.encode("utf-8")).hexdigest()[:16]
            if version in applied:
                if applied[version] != checksum:
                    log.error("migration_modified_after_apply", version=version, file=path.name)
                    return 2
                continue
            async with conn.transaction():
                await conn.execute(sql)
                await conn.execute(
                    "INSERT INTO public.schema_migrations (version, name, checksum) VALUES ($1, $2, $3)",
                    version, name, checksum,
                )
            count += 1
            log.info("migration_applied", version=version, name=name)
        log.info("migrations_complete", applied_now=count, total=len(files))
        return 0
    finally:
        await conn.close()


if __name__ == "__main__":
    configure_logging("db-migrate", os.environ.get("SERVICE_VERSION", "1.0.0"))
    sys.exit(asyncio.run(main()))
