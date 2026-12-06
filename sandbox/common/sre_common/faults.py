"""Fault-injection primitives (Phase 2 - Incident Simulator).

Every service owns one :class:`FaultRegistry`.  Business code already calls
four async **hook points** - ``inbound`` (per HTTP request), ``before_db``
(per query), ``outbound`` (per service-to-service call) and ``consumer``
(per event) - and the wrappers that own a resource register the faults they
can implement on it (``Database`` registers the DB faults, the payment
service registers the provider fault...).  Common, process-level faults
(latency, errors, CPU burn, crash) are registered by the app factory.

A *fault* is a small, allowlisted, parameter-validated behaviour:

==================== ============ ===========================================
name                 hook         effect
==================== ============ ===========================================
latency              inbound      sleep before handling a request
error_rate           inbound      answer a share of requests with 5xx
db_slow_query        before_db    ``pg_sleep`` on the connection before the query
db_pool_exhaustion   (stateful)   hold N pooled connections busy
dependency_timeout   outbound     delay an outbound call (deadline enforced)
consumer_stall       consumer     delay event processing
cpu_burn             (stateful)   busy threads compete for the GIL / CPU
process_crash        (one-shot)   the process exits (Docker restarts it)
==================== ============ ===========================================

The *scenario* layer (which faults, on which service, with which parameters,
and the ground-truth root cause) lives in the Incident Simulator service, not
here.  The admin router (``/internal/faults``) is mounted only when
``INTERNAL_ADMIN_ENABLED=true`` and always requires the bearer token.  Faults
are never enabled by default and only reach the process that hosts them.
"""

from __future__ import annotations

import asyncio
import hmac
import os
import random
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Any, Awaitable, Callable

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .errors import AppError
from .logging import get_logger
from .metrics import FAULTS_ACTIVE

log = get_logger(__name__)

HookName = str  # "inbound" | "before_db" | "outbound" | "consumer"
Handler = Callable[["FaultSpec", dict[str, Any]], Awaitable[None]]
Lifecycle = Callable[["FaultSpec"], Awaitable[None]]

MAX_DELAY_MS = 30_000
_exit = os._exit  # indirection so tests can intercept the crash


# --- parameter schemas ---------------------------------------------------------------------
# Every fault validates its parameters (bounds included) so that a caller can never
# request an unbounded sleep, an unlimited number of threads, etc.

class FaultParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seed: int | None = Field(default=None, description="Seed for probabilistic faults (reproducibility).")


class LatencyParams(FaultParams):
    delay_ms: int = Field(default=1000, ge=0, le=MAX_DELAY_MS)
    jitter_ms: int = Field(default=0, ge=0, le=MAX_DELAY_MS)
    route: str | None = Field(default=None, max_length=128, description="Route template prefix, e.g. '/reservations'.")
    method: str | None = Field(default=None, max_length=8)
    probability: float = Field(default=1.0, ge=0.0, le=1.0)


class ErrorRateParams(FaultParams):
    status_code: int = Field(default=503, ge=500, le=599)
    route: str | None = Field(default=None, max_length=128)
    method: str | None = Field(default=None, max_length=8)
    probability: float = Field(default=1.0, ge=0.0, le=1.0)


class DbSlowQueryParams(FaultParams):
    delay_ms: int = Field(default=500, ge=1, le=10_000)
    operation: str | None = Field(default=None, max_length=64, description="Logical operation prefix, e.g. 'products.'")
    probability: float = Field(default=1.0, ge=0.0, le=1.0)


class DbPoolExhaustionParams(FaultParams):
    held_connections: int | None = Field(default=None, ge=1, le=100,
                                         description="Connections to hold busy; default = the whole pool.")


class DependencyTimeoutParams(FaultParams):
    target: str | None = Field(default=None, max_length=64, description="Only this outbound target.")
    delay_ms: int = Field(default=5000, ge=0, le=MAX_DELAY_MS)
    probability: float = Field(default=1.0, ge=0.0, le=1.0)


class ConsumerStallParams(FaultParams):
    delay_ms: int = Field(default=5000, ge=0, le=MAX_DELAY_MS)
    event_type: str | None = Field(default=None, max_length=64)


class CpuBurnParams(FaultParams):
    workers: int = Field(default=2, ge=1, le=4)


class ProcessCrashParams(FaultParams):
    delay_ms: int = Field(default=250, ge=0, le=10_000, description="Grace period so the HTTP response is sent.")
    exit_code: int = Field(default=1, ge=1, le=255)


# --- definitions / specs --------------------------------------------------------------------

@dataclass
class FaultDefinition:
    name: str
    hook: HookName | None            # None: stateful or one-shot (lifecycle only)
    params: type[FaultParams]
    description: str
    handler: Handler | None = None   # called at the hook point
    on_enable: Lifecycle | None = None
    on_disable: Lifecycle | None = None
    one_shot: bool = False           # the fault is consumed when it fires (crash)

    def describe(self) -> dict[str, Any]:
        fields = {n: {"type": str(f.annotation).replace("typing.", ""), "default": f.default,
                      "description": f.description or ""}
                  for n, f in self.params.model_fields.items()}
        return {"hook": self.hook, "params": fields, "description": self.description,
                "stateful": self.on_enable is not None, "one_shot": self.one_shot}


@dataclass
class FaultSpec:
    name: str
    enabled: bool = False
    params: dict[str, Any] = field(default_factory=dict)
    enabled_at: float = field(default_factory=time.time)
    state: dict[str, Any] = field(default_factory=dict)   # live data owned by the handler
    _rng: random.Random | None = field(default=None, repr=False)

    def roll(self, probability: float) -> bool:
        if probability >= 1.0:
            return True
        if probability <= 0.0:
            return False
        if self._rng is None:
            self._rng = random.Random(self.params.get("seed"))
        return self._rng.random() < probability

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "enabled": self.enabled, "params": self.params,
                "enabled_at": self.enabled_at,
                "state": {k: v for k, v in self.state.items() if not k.startswith("_")}}


# --- common handlers ------------------------------------------------------------------------

def _route_matches(spec: FaultSpec, context: dict[str, Any]) -> bool:
    route = spec.params.get("route")
    method = spec.params.get("method")
    if route and not str(context.get("route", "")).startswith(route):
        return False
    if method and str(context.get("method", "")).upper() != method.upper():
        return False
    return True


async def _latency(spec: FaultSpec, context: dict[str, Any]) -> None:
    if not _route_matches(spec, context) or not spec.roll(spec.params.get("probability", 1.0)):
        return
    delay = spec.params.get("delay_ms", 0) / 1000
    jitter = spec.params.get("jitter_ms", 0)
    if jitter:
        if spec._rng is None:
            spec._rng = random.Random(spec.params.get("seed"))
        delay += spec._rng.uniform(0, jitter / 1000)
    spec.state["injected"] = spec.state.get("injected", 0) + 1
    await asyncio.sleep(delay)


class InjectedFailure(AppError):
    """Raised by the ``error_rate`` fault; rendered with the standard error contract."""

    code = "SERVICE_UNAVAILABLE"


async def _error_rate(spec: FaultSpec, context: dict[str, Any]) -> None:
    if not _route_matches(spec, context) or not spec.roll(spec.params.get("probability", 1.0)):
        return
    spec.state["injected"] = spec.state.get("injected", 0) + 1
    code = int(spec.params.get("status_code", 503))
    raise InjectedFailure("service temporarily unavailable", status_code=code,
                          code="SERVICE_UNAVAILABLE" if code == 503 else "INTERNAL_ERROR")


async def _dependency_timeout(spec: FaultSpec, context: dict[str, Any]) -> None:
    target = spec.params.get("target")
    if target and context.get("target") != target:
        return
    if not spec.roll(spec.params.get("probability", 1.0)):
        return
    spec.state["injected"] = spec.state.get("injected", 0) + 1
    # The HTTP client enforces its deadline across this delay + the real call, so a delay
    # longer than the client timeout becomes a genuine timeout (request never sent).
    context["delay_s"] = spec.params.get("delay_ms", 0) / 1000


async def _consumer_stall(spec: FaultSpec, context: dict[str, Any]) -> None:
    et = spec.params.get("event_type")
    if et and context.get("event_type") != et:
        return
    spec.state["injected"] = spec.state.get("injected", 0) + 1
    await asyncio.sleep(spec.params.get("delay_ms", 0) / 1000)


def _burn(stop: threading.Event) -> None:
    x = 1.0001
    while not stop.is_set():
        for _ in range(20_000):
            x = (x * 1.000001) % 1_000_003 + 1.0


async def _cpu_burn_enable(spec: FaultSpec) -> None:
    stop = threading.Event()
    threads = [threading.Thread(target=_burn, args=(stop,), name=f"cpu-burn-{i}", daemon=True)
               for i in range(int(spec.params.get("workers", 2)))]
    for t in threads:
        t.start()
    spec.state["_stop"] = stop
    spec.state["_threads"] = threads
    spec.state["workers"] = len(threads)
    log.debug("cpu_burn_started", workers=len(threads))


async def _cpu_burn_disable(spec: FaultSpec) -> None:
    stop: threading.Event | None = spec.state.get("_stop")
    if stop is not None:
        stop.set()
    for t in spec.state.get("_threads", []):
        t.join(timeout=2.0)
    log.debug("cpu_burn_stopped", workers=spec.state.get("workers", 0))


async def _process_crash_enable(spec: FaultSpec) -> None:
    delay = spec.params.get("delay_ms", 250) / 1000
    code = int(spec.params.get("exit_code", 1))
    # What a real crash looks like from the outside: a fatal log line, no graceful shutdown.
    log.critical("fatal_error", message="unrecoverable internal error, process exiting", exit_code=code)
    asyncio.get_running_loop().call_later(delay, _exit, code)


_COMMON_DEFINITIONS: dict[str, FaultDefinition] = {
    "latency": FaultDefinition("latency", "inbound", LatencyParams, "Delay inbound requests.", handler=_latency),
    "error_rate": FaultDefinition("error_rate", "inbound", ErrorRateParams, "Fail inbound requests with a 5xx.",
                                  handler=_error_rate),
    "db_slow_query": FaultDefinition("db_slow_query", "before_db", DbSlowQueryParams,
                                     "Run pg_sleep on the connection before matching queries."),
    "db_pool_exhaustion": FaultDefinition("db_pool_exhaustion", None, DbPoolExhaustionParams,
                                          "Hold pooled connections busy so requests cannot acquire one."),
    "dependency_timeout": FaultDefinition("dependency_timeout", "outbound", DependencyTimeoutParams,
                                          "Delay outbound calls; the client deadline still applies.",
                                          handler=_dependency_timeout),
    "consumer_stall": FaultDefinition("consumer_stall", "consumer", ConsumerStallParams,
                                      "Delay event processing (consumer lag grows).", handler=_consumer_stall),
    "cpu_burn": FaultDefinition("cpu_burn", None, CpuBurnParams, "Busy threads saturate the CPU / GIL.",
                                on_enable=_cpu_burn_enable, on_disable=_cpu_burn_disable),
    "process_crash": FaultDefinition("process_crash", None, ProcessCrashParams,
                                     "Exit the process; the container restarts.",
                                     on_enable=_process_crash_enable, one_shot=True),
}

# Backwards-compatible catalogue view (name -> hook/params) used by docs and tests.
KNOWN_FAULTS: dict[str, dict[str, Any]] = {
    n: {"hook": d.hook, "params": list(d.params.model_fields)} for n, d in _COMMON_DEFINITIONS.items()
}


class FaultRegistry:
    """Per-service registry: definitions + active specs + hook dispatch."""

    def __init__(self, service_name: str) -> None:
        self.service_name = service_name
        # Each registry owns its definitions: registering a handler must never leak into another process/registry.
        self._definitions: dict[str, FaultDefinition] = {n: replace(d) for n, d in _COMMON_DEFINITIONS.items()}
        self._faults: dict[str, FaultSpec] = {}
        for name in self._definitions:
            FAULTS_ACTIVE.labels(service=service_name, fault=name).set(0)

    # --- definitions ---------------------------------------------------------------------
    def register(self, definition: FaultDefinition) -> None:
        """Add a service-specific fault (or replace the implementation of a common one)."""
        self._definitions[definition.name] = definition
        FAULTS_ACTIVE.labels(service=self.service_name, fault=definition.name).set(0)

    def register_handler(self, fault_name: str, handler: Handler, *, on_enable: Lifecycle | None = None,
                         on_disable: Lifecycle | None = None) -> None:
        """Attach a behaviour to a known fault name (used by resource wrappers such as ``Database``)."""
        d = self._definitions[fault_name]
        d.handler = handler
        if on_enable is not None:
            d.on_enable = on_enable
        if on_disable is not None:
            d.on_disable = on_disable

    def definition(self, name: str) -> FaultDefinition:
        return self._definitions[name]

    def known(self) -> dict[str, dict[str, Any]]:
        return {n: d.describe() for n, d in self._definitions.items()}

    # --- validation --------------------------------------------------------------------------
    def validate(self, name: str, params: dict[str, Any] | None) -> dict[str, Any]:
        """Return validated, defaulted params; ``KeyError`` if unknown, ``ValueError`` if invalid."""
        d = self._definitions.get(name)
        if d is None:
            raise KeyError(name)
        try:
            return d.params(**(params or {})).model_dump(exclude_none=True)
        except ValidationError as exc:
            raise ValueError(str(exc)) from exc

    # --- enable / disable (sync: hook faults take effect immediately) -------------------------
    def enable(self, name: str, params: dict[str, Any] | None = None) -> FaultSpec:
        """Enable a fault.  Stateful faults start their lifecycle in the background; use
        :meth:`aenable` when you need to wait for (and surface errors from) that start."""
        clean = self.validate(name, params)
        existing = self._faults.get(name)
        if existing is not None and existing.params == clean:
            return existing  # idempotent
        if existing is not None:
            self.disable(name)
        spec = FaultSpec(name=name, enabled=True, params=clean)
        self._faults[name] = spec
        FAULTS_ACTIVE.labels(service=self.service_name, fault=name).set(1)
        log.debug("fault_enabled", fault=name, params=clean)
        d = self._definitions[name]
        if d.on_enable is not None:
            spec.state["_setup"] = self._schedule(d.on_enable(spec))
        return spec

    async def aenable(self, name: str, params: dict[str, Any] | None = None) -> FaultSpec:
        spec = self.enable(name, params)
        setup = spec.state.pop("_setup", None)
        if setup is not None:
            try:
                await setup
            except Exception:
                self.disable(name)
                raise
        return spec

    def disable(self, name: str) -> asyncio.Task | None:
        spec = self._faults.pop(name, None)
        FAULTS_ACTIVE.labels(service=self.service_name, fault=name).set(0)
        if spec is None:
            return None
        spec.enabled = False
        log.debug("fault_disabled", fault=name)
        d = self._definitions.get(name)
        if d is not None and d.on_disable is not None:
            return self._schedule(d.on_disable(spec))
        return None

    async def adisable(self, name: str) -> None:
        teardown = self.disable(name)
        if teardown is not None:
            await teardown

    def clear(self) -> None:
        for name in list(self._faults):
            self.disable(name)

    async def aclear(self) -> None:
        for name in list(self._faults):
            await self.adisable(name)

    def active(self) -> list[FaultSpec]:
        return [f for f in self._faults.values() if f.enabled]

    def get(self, name: str) -> FaultSpec | None:
        return self._faults.get(name)

    @staticmethod
    def _schedule(coro: Awaitable[None]) -> asyncio.Task | None:
        """Run a lifecycle coroutine: as a task inside a running loop, synchronously otherwise."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:  # no loop (sync unit tests): run to completion now
            asyncio.run(coro)  # type: ignore[arg-type]
            return None
        return loop.create_task(coro)  # type: ignore[arg-type]

    # --- hook points (called by business code) ------------------------------------------------
    async def _run(self, hook: HookName, context: dict[str, Any]) -> dict[str, Any]:
        for spec in list(self._faults.values()):
            if not spec.enabled:
                continue
            d = self._definitions.get(spec.name)
            if d is None or d.hook != hook or d.handler is None:
                continue
            await d.handler(spec, context)
        return context

    async def inbound(self, route: str, method: str) -> dict[str, Any]:
        context = {"route": route, "method": method}
        if self._faults:
            await self._run("inbound", context)
        return context

    async def before_db(self, operation: str, conn: Any = None) -> dict[str, Any]:
        context = {"operation": operation}
        if self._faults:
            if conn is not None:
                context["conn"] = conn
            await self._run("before_db", context)
        return context

    async def outbound(self, target: str, method: str) -> dict[str, Any]:
        context = {"target": target, "method": method}
        if self._faults:
            await self._run("outbound", context)
        return context

    async def consumer(self, event_type: str) -> dict[str, Any]:
        context = {"event_type": event_type}
        if self._faults:
            await self._run("consumer", context)
        return context


# --- Admin API ---------------------------------------------------------------------------------

class FaultIn(BaseModel):
    params: dict[str, Any] = Field(default_factory=dict)


def build_internal_router(registry: FaultRegistry, token: str) -> APIRouter:
    router = APIRouter(prefix="/internal", tags=["internal"])

    async def require_token(request: Request) -> None:
        auth = request.headers.get("authorization", "")
        # constant-time comparison: the response time must not reveal how much of the token matched
        if not token or not hmac.compare_digest(auth.encode(), f"Bearer {token}".encode()):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid admin token")

    @router.get("/faults", dependencies=[Depends(require_token)])
    async def list_faults() -> dict:
        return {"service": registry.service_name, "known": registry.known(),
                "active": [f.as_dict() for f in registry.active()]}

    @router.put("/faults/{name}", dependencies=[Depends(require_token)])
    async def enable_fault(name: str, body: FaultIn) -> dict:
        try:
            spec = await registry.aenable(name, body.params)
        except KeyError:
            raise HTTPException(status_code=404, detail=f"unknown fault '{name}'")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"invalid params for '{name}': {exc}")
        except Exception as exc:  # noqa: BLE001 - lifecycle failed (e.g. pool not ready)
            raise HTTPException(status_code=500, detail=f"could not enable '{name}': {exc}")
        return spec.as_dict()

    @router.delete("/faults/{name}", dependencies=[Depends(require_token)])
    async def disable_fault(name: str) -> dict:
        if name not in registry.known():
            raise HTTPException(status_code=404, detail=f"unknown fault '{name}'")
        await registry.adisable(name)
        return {"name": name, "enabled": False}

    @router.delete("/faults", dependencies=[Depends(require_token)])
    async def clear_faults() -> dict:
        await registry.aclear()
        return {"active": []}

    return router
