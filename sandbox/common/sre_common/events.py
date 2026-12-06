"""Domain events over Redis Streams (at-least-once, consumer groups).

Producer side: ``EventBus.publish`` appends to the stream with the W3C trace
context so that the consumer's span is linked to the originating request.

Consumer side: ``EventConsumer`` runs a ``XREADGROUP`` loop with
acknowledgements, re-delivery of stale pending messages (``XAUTOCLAIM``) and
a dead-letter stream after ``max_delivery_attempts``.  Handlers must be
idempotent - the same event may be delivered more than once.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

import redis.asyncio as aioredis
from opentelemetry import trace
from opentelemetry.propagate import extract, inject
from opentelemetry.trace import Link, SpanKind

from .faults import FaultRegistry
from .logging import get_logger
from .metrics import (
    EVENT_CONSUMER_LAG,
    EVENT_CONSUMER_PENDING,
    EVENT_PROCESSING_DURATION,
    EVENTS_CONSUMED_TOTAL,
    EVENTS_PUBLISHED_TOTAL,
)

log = get_logger(__name__)
tracer = trace.get_tracer("sre_common.events")

Handler = Callable[[dict[str, Any]], Awaitable[None]]


class EventBus:
    def __init__(self, service: str, redis_url: str, stream: str, maxlen: int = 100_000) -> None:
        self.service = service
        self.stream = stream
        self.maxlen = maxlen
        self._redis = aioredis.from_url(redis_url, decode_responses=True, socket_timeout=3,
                                        socket_connect_timeout=3)

    @property
    def redis(self) -> aioredis.Redis:
        return self._redis

    async def close(self) -> None:
        await self._redis.aclose()

    async def ping(self) -> bool:
        try:
            return bool(await self._redis.ping())
        except Exception:  # noqa: BLE001
            return False

    async def publish(self, event_type: str, payload: dict[str, Any], key: str | None = None) -> str:
        carrier: dict[str, str] = {}
        inject(carrier)
        fields = {
            "event_id": str(uuid.uuid4()),
            "event_type": event_type,
            "key": key or "",
            "producer": self.service,
            "occurred_at": datetime.now(timezone.utc).isoformat(),
            "payload": json.dumps(payload, default=str),
            **{f"ctx_{k}": v for k, v in carrier.items()},
        }
        with tracer.start_as_current_span(f"{self.stream} publish", kind=SpanKind.PRODUCER,
                                          attributes={"messaging.system": "redis",
                                                      "messaging.destination.name": self.stream,
                                                      "messaging.operation": "publish",
                                                      "event.type": event_type}):
            msg_id = await self._redis.xadd(self.stream, fields, maxlen=self.maxlen, approximate=True)
        EVENTS_PUBLISHED_TOTAL.labels(service=self.service, event_type=event_type).inc()
        log.info("event_published", event_type=event_type, event_id=fields["event_id"], key=key,
                 stream=self.stream, message_id=msg_id)
        return msg_id


class EventConsumer:
    def __init__(self, bus: EventBus, group: str, consumer_name: str, handlers: dict[str, Handler],
                 dlq_stream: str, max_delivery_attempts: int = 5, batch_size: int = 10,
                 block_ms: int = 2000, faults: FaultRegistry | None = None) -> None:
        self.bus = bus
        self.group = group
        self.consumer_name = consumer_name
        self.handlers = handlers
        self.dlq_stream = dlq_stream
        self.max_delivery_attempts = max_delivery_attempts
        self.batch_size = batch_size
        self.block_ms = block_ms
        self._faults = faults
        self._task: asyncio.Task | None = None
        self._stopping = asyncio.Event()
        self._last_claim = 0.0
        self._last_lag_probe = 0.0

    # --- lifecycle ----------------------------------------------------------------------
    async def start(self) -> None:
        await self._ensure_group()
        self._task = asyncio.create_task(self._run(), name=f"consumer:{self.bus.stream}:{self.group}")
        log.info("event_consumer_started", stream=self.bus.stream, group=self.group,
                 consumer=self.consumer_name, handlers=sorted(self.handlers))

    async def stop(self) -> None:
        self._stopping.set()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=self.block_ms / 1000 + 2)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self._task.cancel()
        log.info("event_consumer_stopped", stream=self.bus.stream, group=self.group)

    async def _ensure_group(self) -> None:
        for attempt in range(30):
            try:
                await self.bus.redis.xgroup_create(self.bus.stream, self.group, id="0", mkstream=True)
                return
            except aioredis.ResponseError as exc:
                if "BUSYGROUP" in str(exc):
                    return
                raise
            except (OSError, aioredis.ConnectionError) as exc:
                log.warning("redis_connect_retry", attempt=attempt + 1, error=str(exc))
                await asyncio.sleep(min(1.0 * (attempt + 1), 5.0))
        raise RuntimeError("redis unavailable")

    # --- main loop ------------------------------------------------------------------------
    async def _run(self) -> None:
        r = self.bus.redis
        while not self._stopping.is_set():
            try:
                now = time.monotonic()
                if now - self._last_claim > 15:
                    await self._reclaim_stale()
                    self._last_claim = now
                if now - self._last_lag_probe > 5:
                    await self._probe_lag()
                    self._last_lag_probe = now

                batches = await r.xreadgroup(self.group, self.consumer_name,
                                             {self.bus.stream: ">"}, count=self.batch_size,
                                             block=self.block_ms)
                for _stream, messages in batches or []:
                    for msg_id, fields in messages:
                        await self._handle(msg_id, fields, delivery_count=1)
            except asyncio.CancelledError:
                raise
            except (OSError, aioredis.ConnectionError, aioredis.TimeoutError) as exc:
                log.error("event_consumer_redis_error", error=str(exc))
                await asyncio.sleep(2)
            except Exception as exc:  # noqa: BLE001 - loop must survive
                log.exception("event_consumer_loop_error", error=str(exc))
                await asyncio.sleep(1)

    async def _reclaim_stale(self) -> None:
        r = self.bus.redis
        # Messages delivered to a (possibly dead) consumer but idle for > 30s.
        next_id, claimed, _deleted = await r.xautoclaim(self.bus.stream, self.group, self.consumer_name,
                                                        min_idle_time=30_000, start_id="0-0", count=50)
        if not claimed:
            return
        pending = {p["message_id"]: p["times_delivered"]
                   for p in await r.xpending_range(self.bus.stream, self.group, min="-", max="+", count=200)}
        for msg_id, fields in claimed:
            await self._handle(msg_id, fields, delivery_count=pending.get(msg_id, 2))

    async def _probe_lag(self) -> None:
        try:
            for g in await self.bus.redis.xinfo_groups(self.bus.stream):
                if g.get("name") == self.group:
                    EVENT_CONSUMER_LAG.labels(self.bus.service, self.bus.stream, self.group).set(g.get("lag") or 0)
                    EVENT_CONSUMER_PENDING.labels(self.bus.service, self.bus.stream, self.group).set(g.get("pending") or 0)
        except aioredis.ResponseError:
            pass

    async def _handle(self, msg_id: str, fields: dict[str, str], delivery_count: int) -> None:
        event_type = fields.get("event_type", "unknown")
        handler = self.handlers.get(event_type)
        if handler is None:
            # Not ours: acknowledge so it does not stay pending forever.
            await self.bus.redis.xack(self.bus.stream, self.group, msg_id)
            EVENTS_CONSUMED_TOTAL.labels(self.bus.service, event_type, "ignored").inc()
            return

        carrier = {k[4:]: v for k, v in fields.items() if k.startswith("ctx_")}
        parent_ctx = extract(carrier)
        links = []
        parent_span = trace.get_current_span(parent_ctx)
        if parent_span.get_span_context().is_valid:
            links = [Link(parent_span.get_span_context())]

        payload = json.loads(fields.get("payload") or "{}")
        start = time.perf_counter()
        with tracer.start_as_current_span(f"{self.bus.stream} process", kind=SpanKind.CONSUMER, links=links,
                                          attributes={"messaging.system": "redis",
                                                      "messaging.destination.name": self.bus.stream,
                                                      "messaging.operation": "process",
                                                      "messaging.message.id": msg_id,
                                                      "event.type": event_type,
                                                      "event.delivery_count": delivery_count}):
            try:
                if self._faults is not None:
                    await self._faults.consumer(event_type)
                await handler(payload)
                await self.bus.redis.xack(self.bus.stream, self.group, msg_id)
                EVENTS_CONSUMED_TOTAL.labels(self.bus.service, event_type, "ok").inc()
                log.info("event_consumed", event_type=event_type, event_id=fields.get("event_id"),
                         key=fields.get("key"), message_id=msg_id, delivery_count=delivery_count)
            except Exception as exc:  # noqa: BLE001
                if delivery_count >= self.max_delivery_attempts:
                    await self.bus.redis.xadd(self.dlq_stream, {**fields, "error": str(exc)[:500]},
                                              maxlen=10_000, approximate=True)
                    await self.bus.redis.xack(self.bus.stream, self.group, msg_id)
                    EVENTS_CONSUMED_TOTAL.labels(self.bus.service, event_type, "dead_lettered").inc()
                    log.error("event_dead_lettered", event_type=event_type, message_id=msg_id,
                              delivery_count=delivery_count, error=str(exc))
                else:
                    EVENTS_CONSUMED_TOTAL.labels(self.bus.service, event_type, "error").inc()
                    log.warning("event_processing_failed", event_type=event_type, message_id=msg_id,
                                delivery_count=delivery_count, error=str(exc))
            finally:
                EVENT_PROCESSING_DURATION.labels(self.bus.service, event_type).observe(time.perf_counter() - start)
