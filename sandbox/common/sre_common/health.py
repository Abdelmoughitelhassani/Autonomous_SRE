"""Liveness and readiness endpoints.

* ``GET /health`` - liveness: the process is up and serving HTTP. Always 200
  unless the service is shutting down.  Used by the Docker healthcheck.
* ``GET /ready`` - readiness: every registered dependency (database, broker,
  downstream services...) answers.  200 when all pass, 503 otherwise, with a
  per-dependency breakdown so that "running / healthy / ready / dependency
  unavailable" are four distinguishable states.
"""

from __future__ import annotations

import asyncio
import time
from typing import Awaitable, Callable

from fastapi import APIRouter, Response

from .metrics import DEPENDENCY_UP, SERVICE_READY

Check = Callable[[], Awaitable[bool]]


class HealthRegistry:
    def __init__(self, service: str, version: str) -> None:
        self.service = service
        self.version = version
        self.started_at = time.time()
        self.shutting_down = False
        self._checks: dict[str, tuple[Check, bool]] = {}  # name -> (check, critical)

    def add_dependency(self, name: str, check: Check, critical: bool = True) -> None:
        self._checks[name] = (check, critical)

    async def run_checks(self) -> tuple[bool, dict[str, dict]]:
        async def _one(name: str, check: Check, critical: bool):
            start = time.perf_counter()
            try:
                ok = bool(await asyncio.wait_for(check(), timeout=3.0))
            except Exception:  # noqa: BLE001
                ok = False
            DEPENDENCY_UP.labels(self.service, name).set(1 if ok else 0)
            return name, {"status": "up" if ok else "down", "critical": critical,
                          "latency_ms": round((time.perf_counter() - start) * 1000, 1)}

        results = await asyncio.gather(*(_one(n, c, crit) for n, (c, crit) in self._checks.items()))
        details = dict(results)
        ready = all(d["status"] == "up" or not d["critical"] for d in details.values())
        SERVICE_READY.labels(self.service).set(1 if ready else 0)
        return ready, details


def build_health_router(registry: HealthRegistry) -> APIRouter:
    router = APIRouter(tags=["health"])

    @router.get("/health")
    async def health(response: Response) -> dict:
        if registry.shutting_down:
            response.status_code = 503
            return {"status": "shutting_down", "service": registry.service}
        return {"status": "ok", "service": registry.service, "version": registry.version,
                "uptime_s": round(time.time() - registry.started_at, 1)}

    @router.get("/ready")
    async def ready(response: Response) -> dict:
        if registry.shutting_down:
            response.status_code = 503
            return {"status": "shutting_down", "service": registry.service}
        ok, details = await registry.run_checks()
        if not ok:
            response.status_code = 503
        return {"status": "ready" if ok else "not_ready", "service": registry.service,
                "version": registry.version, "dependencies": details}

    return router
