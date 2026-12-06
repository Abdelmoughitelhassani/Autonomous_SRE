"""Pure-ASGI request middleware: request id, structured access log, RED
metrics and the ``inbound`` fault hook.

The metrics ``route`` label is the matched route *template*
(``/orders/{order_id}``), resolved after routing, so cardinality stays flat.

Probes (``/health``, ``/ready``, ``/metrics``) and the fault-injection control
surface (``/internal/*``) are *quiet*: no RED metrics, no access log, no fault
hooks.  The control plane must not show up in the signals it perturbs.
"""

from __future__ import annotations

import time
import uuid

import structlog
from starlette.responses import JSONResponse
from starlette.routing import Match
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .errors import AppError
from .faults import FaultRegistry
from .logging import get_logger
from .metrics import (
    HTTP_REQUEST_DURATION,
    HTTP_REQUEST_ERRORS_TOTAL,
    HTTP_REQUESTS_IN_PROGRESS,
    HTTP_REQUESTS_TOTAL,
)

log = get_logger("http")
_QUIET_PATHS = {"/health", "/ready", "/metrics"}
_QUIET_PREFIXES = ("/internal/",)


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp, service: str, faults: FaultRegistry | None = None,
                 router=None) -> None:
        self.app = app
        self.service = service
        self.faults = faults
        self.router = router  # the FastAPI app itself (has .routes) - used to resolve the template

    def _route_template(self, scope: Scope) -> str:
        route = scope.get("route")
        if route is not None and getattr(route, "path", None):
            return route.path
        if self.router is not None:  # resolve for requests that errored before routing recorded it
            for r in self.router.routes:
                match, _ = r.matches(scope)
                if match == Match.FULL:
                    return getattr(r, "path", scope["path"])
        return "unmatched"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        request_id = headers.get("x-request-id") or str(uuid.uuid4())
        method = scope["method"]
        path = scope["path"]
        quiet = path in _QUIET_PATHS or path.startswith(_QUIET_PREFIXES)

        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=request_id)
        scope.setdefault("state", {})["request_id"] = request_id

        status_code = 500
        start = time.perf_counter()
        if not quiet:
            HTTP_REQUESTS_IN_PROGRESS.labels(self.service).inc()

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                raw = list(message.get("headers", []))
                raw.append((b"x-request-id", request_id.encode()))
                message["headers"] = raw
            await send(message)

        error_type: str | None = None
        try:
            if self.faults is not None and not quiet:
                try:
                    await self.faults.inbound(self._route_template(scope), method)
                except AppError as exc:  # injected failure -> standard error contract
                    log.error("request_failed", code=exc.code, message=exc.message)
                    response = JSONResponse(status_code=exc.status_code, content={"error": {
                        "code": exc.code, "message": exc.message, "details": exc.details, "request_id": request_id}})
                    await response(scope, receive, send_wrapper)
                    return
            await self.app(scope, receive, send_wrapper)
        except Exception as exc:  # noqa: BLE001 - re-raised after accounting
            error_type = type(exc).__name__
            status_code = 500
            raise
        finally:
            elapsed = time.perf_counter() - start
            route = self._route_template(scope)
            if not quiet:
                HTTP_REQUESTS_IN_PROGRESS.labels(self.service).dec()
                HTTP_REQUESTS_TOTAL.labels(self.service, method, route, str(status_code)).inc()
                HTTP_REQUEST_DURATION.labels(self.service, method, route).observe(elapsed)
                if status_code >= 500:
                    HTTP_REQUEST_ERRORS_TOTAL.labels(self.service, method, route,
                                                     error_type or f"http_{status_code}").inc()
                level = "error" if status_code >= 500 else "warning" if status_code >= 400 else "info"
                getattr(log, level)(
                    "http_request", method=method, path=path, route=route, status_code=status_code,
                    duration_ms=round(elapsed * 1000, 2), client=headers.get("x-forwarded-for")
                    or (scope.get("client") or ("", 0))[0], error_type=error_type,
                )
            structlog.contextvars.clear_contextvars()
