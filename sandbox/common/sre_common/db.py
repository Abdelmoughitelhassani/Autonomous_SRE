"""asyncpg connection pool wrapper with metrics, tracing-friendly timing and
fault hooks.

Every query goes through a *logical operation name* (``orders.insert``,
``products.list``...) which becomes the ``operation`` label of
``db_query_duration_seconds`` / ``db_queries_total`` - low cardinality, yet
precise enough to locate a slow query.  The actual SQL text is carried by the
asyncpg OpenTelemetry span (``db.statement``), so traces show the statement.

Faults implemented here (registered on the service's ``FaultRegistry``):

* ``db_slow_query`` - runs ``SELECT pg_sleep(..)`` on the *same connection*
  before matching operations, so the slowness is real from the database's
  point of view (asyncpg span, Postgres slow-query log, ``pg_stat_activity``,
  longer connection hold time).
* ``db_pool_exhaustion`` - holds N pooled connections busy with a sleeping
  query until the fault is disabled; other requests time out on acquire.
"""

from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import asyncpg

from .config import BaseServiceSettings
from .errors import DependencyUnavailable
from .faults import FaultRegistry, FaultSpec
from .logging import get_logger
from .metrics import (
    DB_POOL_ACQUIRE_DURATION,
    DB_POOL_ACQUIRE_TIMEOUTS_TOTAL,
    DB_QUERIES_TOTAL,
    DB_QUERY_DURATION,
    register_pool_gauges,
)

log = get_logger(__name__)


async def _no_hook(spec: FaultSpec, context: dict[str, Any]) -> None:  # stateful fault: no hook behaviour
    return None


class DatabaseUnavailable(DependencyUnavailable):
    """Raised when a pooled connection cannot be obtained (pool exhausted / DB down) -> HTTP 503."""

    code = "DATABASE_UNAVAILABLE"


class _Executor:
    """Timed query helpers bound to either the pool or a single connection."""

    def __init__(self, service: str, faults: FaultRegistry | None) -> None:
        self._service = service
        self._faults = faults

    async def _timed(self, conn: asyncpg.Connection, operation: str, fn, *args, **kwargs):
        start = time.perf_counter()
        status = "ok"
        try:
            if self._faults is not None:
                await self._faults.before_db(operation, conn)
            return await fn(*args, **kwargs)
        except asyncpg.PostgresError as exc:
            status = "error"
            log.warning("db_query_failed", operation=operation, error=str(exc),
                        sqlstate=getattr(exc, "sqlstate", None))
            raise
        except (asyncio.TimeoutError, asyncpg.InterfaceError, OSError) as exc:
            status = "error"
            log.error("db_query_failed", operation=operation, error=str(exc), error_type=type(exc).__name__)
            raise
        finally:
            elapsed = time.perf_counter() - start
            DB_QUERY_DURATION.labels(service=self._service, operation=operation).observe(elapsed)
            DB_QUERIES_TOTAL.labels(service=self._service, operation=operation, status=status).inc()


class Transaction(_Executor):
    """A single connection inside a transaction; created by ``Database.transaction``."""

    def __init__(self, conn: asyncpg.Connection, service: str, faults: FaultRegistry | None) -> None:
        super().__init__(service, faults)
        self.conn = conn

    async def fetch(self, operation: str, sql: str, *args) -> list[asyncpg.Record]:
        return await self._timed(self.conn, operation, self.conn.fetch, sql, *args)

    async def fetchrow(self, operation: str, sql: str, *args) -> asyncpg.Record | None:
        return await self._timed(self.conn, operation, self.conn.fetchrow, sql, *args)

    async def fetchval(self, operation: str, sql: str, *args) -> Any:
        return await self._timed(self.conn, operation, self.conn.fetchval, sql, *args)

    async def execute(self, operation: str, sql: str, *args) -> str:
        return await self._timed(self.conn, operation, self.conn.execute, sql, *args)

    async def executemany(self, operation: str, sql: str, args: list[tuple]) -> None:
        return await self._timed(self.conn, operation, self.conn.executemany, sql, args)


class Database(_Executor):
    def __init__(self, settings: BaseServiceSettings, faults: FaultRegistry | None = None) -> None:
        super().__init__(settings.service_name, faults)
        self._settings = settings
        self._pool: asyncpg.Pool | None = None
        register_pool_gauges(settings.service_name, self.stats)
        if faults is not None:
            faults.register_handler("db_slow_query", self._fault_slow_query)
            faults.register_handler("db_pool_exhaustion", _no_hook,
                                    on_enable=self._fault_hold_connections, on_disable=self._fault_release_connections)

    # --- lifecycle --------------------------------------------------------------------
    async def connect(self) -> None:
        s = self._settings

        async def _init(conn: asyncpg.Connection) -> None:
            await conn.execute(f"SET search_path TO {s.db_schema}, public")
            await conn.execute(f"SET statement_timeout TO {int(s.db_statement_timeout_ms)}")

        async def _reset(conn: asyncpg.Connection) -> None:
            # asyncpg's default reset runs "SELECT pg_advisory_unlock_all(); CLOSE ALL; UNLISTEN *"
            # on every release - one extra round-trip and DB span per query.  We use none of
            # those features, so releasing is a no-op.
            return None

        attempt = 0
        while True:
            attempt += 1
            try:
                self._pool = await asyncpg.create_pool(
                    dsn=s.db_dsn,
                    min_size=s.db_pool_min,
                    max_size=s.db_pool_max,
                    max_inactive_connection_lifetime=300,
                    command_timeout=s.db_statement_timeout_ms / 1000,
                    init=_init,
                    reset=_reset,
                    server_settings={"application_name": s.service_name},
                )
                log.info("db_pool_ready", host=s.db_host, database=s.db_name, schema=s.db_schema,
                         pool_min=s.db_pool_min, pool_max=s.db_pool_max)
                return
            except (OSError, asyncpg.PostgresError, asyncio.TimeoutError) as exc:
                if attempt >= s.db_connect_max_retries:
                    log.error("db_connect_failed", attempts=attempt, error=str(exc))
                    raise
                log.warning("db_connect_retry", attempt=attempt, error=str(exc))
                await asyncio.sleep(min(1.0 * attempt, 5.0))

    async def close(self) -> None:
        if self._pool is not None:
            await asyncio.wait_for(self._pool.close(), timeout=5)
            self._pool = None
            log.info("db_pool_closed")

    def stats(self) -> dict[str, int]:
        p = self._pool
        if p is None:
            return {"size": 0, "idle": 0, "in_use": 0, "min": self._settings.db_pool_min,
                    "max": self._settings.db_pool_max}
        size, idle = p.get_size(), p.get_idle_size()
        return {"size": size, "idle": idle, "in_use": size - idle,
                "min": p.get_min_size(), "max": p.get_max_size()}

    async def ping(self) -> bool:
        try:
            await self.fetchval("health.ping", "SELECT 1")
            return True
        except Exception:  # noqa: BLE001 - readiness must never raise
            return False

    # --- faults --------------------------------------------------------------------------
    async def _fault_slow_query(self, spec: FaultSpec, context: dict[str, Any]) -> None:
        prefix = spec.params.get("operation")
        if prefix and not str(context.get("operation", "")).startswith(prefix):
            return
        if not spec.roll(spec.params.get("probability", 1.0)):
            return
        conn = context.get("conn")
        if conn is None:
            return
        spec.state["injected"] = spec.state.get("injected", 0) + 1
        await conn.execute("SELECT pg_sleep($1)", spec.params.get("delay_ms", 500) / 1000)

    async def _fault_hold_connections(self, spec: FaultSpec) -> None:
        if self._pool is None:
            raise RuntimeError("pool not initialised")
        wanted = spec.params.get("held_connections") or self._pool.get_max_size()
        wanted = min(int(wanted), self._pool.get_max_size())
        stop = asyncio.Event()
        held = 0

        async def hold() -> None:
            nonlocal held
            # Behaves like a leaked / runaway session: the connection stays checked out and
            # busy on the server side until the fault is disabled.
            async with self.acquire() as conn:
                held += 1
                spec.state["held"] = held
                try:
                    while not stop.is_set():
                        await conn.execute("SELECT pg_sleep($1)", 2.0)
                        await asyncio.sleep(0)
                finally:
                    held -= 1
                    spec.state["held"] = held

        tasks = []
        for _ in range(wanted):
            tasks.append(asyncio.create_task(hold(), name="fault:db_pool_exhaustion"))
        spec.state["_stop"], spec.state["_tasks"], spec.state["requested"] = stop, tasks, wanted
        # Wait until the connections are actually taken (bounded), so the caller sees the effect.
        deadline = time.monotonic() + self._settings.db_pool_acquire_timeout_s + 1
        while held < wanted and time.monotonic() < deadline and not all(t.done() for t in tasks):
            await asyncio.sleep(0.05)

    async def _fault_release_connections(self, spec: FaultSpec) -> None:
        stop: asyncio.Event | None = spec.state.get("_stop")
        if stop is not None:
            stop.set()
        tasks = spec.state.get("_tasks", [])
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    # --- connections --------------------------------------------------------------------
    @asynccontextmanager
    async def acquire(self) -> AsyncIterator[asyncpg.Connection]:
        if self._pool is None:
            raise DatabaseUnavailable("pool not initialised")
        start = time.perf_counter()
        try:
            conn = await self._pool.acquire(timeout=self._settings.db_pool_acquire_timeout_s)
        except asyncio.TimeoutError as exc:
            DB_POOL_ACQUIRE_TIMEOUTS_TOTAL.labels(service=self._service).inc()
            DB_POOL_ACQUIRE_DURATION.labels(service=self._service).observe(time.perf_counter() - start)
            log.error("db_pool_acquire_timeout", **self.stats())
            raise DatabaseUnavailable("timed out waiting for a database connection") from exc
        DB_POOL_ACQUIRE_DURATION.labels(service=self._service).observe(time.perf_counter() - start)
        try:
            yield conn
        finally:
            await self._pool.release(conn)

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[Transaction]:
        async with self.acquire() as conn:
            async with conn.transaction():
                yield Transaction(conn, self._service, self._faults)

    # --- one-shot queries (auto-acquire) ----------------------------------------------------
    async def fetch(self, operation: str, sql: str, *args) -> list[asyncpg.Record]:
        async with self.acquire() as conn:
            return await self._timed(conn, operation, conn.fetch, sql, *args)

    async def fetchrow(self, operation: str, sql: str, *args) -> asyncpg.Record | None:
        async with self.acquire() as conn:
            return await self._timed(conn, operation, conn.fetchrow, sql, *args)

    async def fetchval(self, operation: str, sql: str, *args) -> Any:
        async with self.acquire() as conn:
            return await self._timed(conn, operation, conn.fetchval, sql, *args)

    async def execute(self, operation: str, sql: str, *args) -> str:
        async with self.acquire() as conn:
            return await self._timed(conn, operation, conn.execute, sql, *args)
