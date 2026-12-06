"""FastAPI application factory used by every service.

Wires, in order: logging -> tracing -> metrics endpoint -> health endpoints
-> request middleware -> error handlers -> optional internal admin router.
Business routers and lifecycle hooks are supplied by the caller.
"""

from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from typing import Awaitable, Callable

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response

from .config import BaseServiceSettings
from .errors import AppError
from .faults import FaultRegistry, build_internal_router
from .health import HealthRegistry, build_health_router
from .http_client import UpstreamError
from .logging import configure_logging, get_logger
from .metrics import SERVICE_INFO, SERVICE_START_TIME, render_metrics
from .middleware import RequestContextMiddleware
from .tracing import instrument_app, setup_tracing, shutdown_tracing

Hook = Callable[[FastAPI], Awaitable[None]]


class ServiceContext:
    """Everything the factory created, attached to ``app.state.ctx``."""

    def __init__(self, settings: BaseServiceSettings) -> None:
        self.settings = settings
        self.health = HealthRegistry(settings.service_name, settings.service_version)
        self.faults = FaultRegistry(settings.service_name)
        self.log = get_logger(settings.service_name)


def create_app(settings: BaseServiceSettings, *, title: str, on_startup: Hook | None = None,
               on_shutdown: Hook | None = None) -> FastAPI:
    configure_logging(settings.service_name, settings.service_version, settings.log_level, settings.log_format)
    setup_tracing(settings)
    ctx = ServiceContext(settings)

    SERVICE_INFO.info({"service": settings.service_name, "version": settings.service_version,
                       "environment": settings.environment})
    SERVICE_START_TIME.labels(settings.service_name).set(time.time())

    async def _readiness_probe() -> None:
        # Keeps service_ready / service_dependency_up fresh in Prometheus even when nobody
        # calls /ready, so a broken dependency is visible as a metric within ~15s.
        previous: bool | None = None
        while True:
            try:
                ready, details = await ctx.health.run_checks()
                if ready != previous:
                    (ctx.log.info if ready else ctx.log.error)("readiness_changed", ready=ready, dependencies=details)
                    previous = ready
            except Exception as exc:  # noqa: BLE001
                ctx.log.warning("readiness_probe_failed", error=str(exc))
            await asyncio.sleep(settings.readiness_probe_interval_s)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        ctx.log.info("service_starting", config=settings.safe_dict())
        if on_startup is not None:
            await on_startup(app)
        probe = asyncio.create_task(_readiness_probe(), name="readiness-probe")
        ctx.log.info("service_started", port=settings.http_port)
        try:
            yield
        finally:
            probe.cancel()
            ctx.health.shutting_down = True
            ctx.log.info("service_stopping")
            if on_shutdown is not None:
                try:
                    await on_shutdown(app)
                except Exception as exc:  # noqa: BLE001
                    ctx.log.error("shutdown_hook_failed", error=str(exc))
            shutdown_tracing()
            ctx.log.info("service_stopped")

    app = FastAPI(title=title, version=settings.service_version, lifespan=lifespan,
                  docs_url="/docs", redoc_url=None, openapi_url="/openapi.json")
    app.state.ctx = ctx

    # --- operational endpoints -------------------------------------------------------
    app.include_router(build_health_router(ctx.health))

    @app.get("/metrics", include_in_schema=False)
    async def metrics() -> Response:
        body, content_type = render_metrics()
        return Response(content=body, media_type=content_type)

    if settings.internal_admin_enabled:
        app.include_router(build_internal_router(ctx.faults, settings.internal_admin_token))
        ctx.log.warning("internal_admin_enabled", message="/internal/* endpoints are exposed")

    # --- error handling -----------------------------------------------------------------
    @app.exception_handler(AppError)
    async def _app_error(request: Request, exc: AppError) -> JSONResponse:
        rid = request.scope.get("state", {}).get("request_id")
        if exc.status_code >= 500:
            ctx.log.error("request_failed", code=exc.code, message=exc.message, details=exc.details)
        return JSONResponse(status_code=exc.status_code,
                            content={"error": {"code": exc.code, "message": exc.message,
                                               "details": exc.details, "request_id": rid}})

    @app.exception_handler(UpstreamError)
    async def _upstream_error(request: Request, exc: UpstreamError) -> JSONResponse:
        rid = request.scope.get("state", {}).get("request_id")
        # Client errors from a dependency are passed through (e.g. 404 product), the rest is a 503.
        if exc.status_code and 400 <= exc.status_code < 500 and isinstance(exc.body, dict) and "error" in exc.body:
            return JSONResponse(status_code=exc.status_code, content=exc.body)
        ctx.log.error("dependency_failed", target=exc.target, error_type=exc.error_type,
                      status_code=exc.status_code, message=str(exc))
        return JSONResponse(status_code=503, content={"error": {
            "code": "DEPENDENCY_UNAVAILABLE", "message": str(exc), "request_id": rid,
            "details": {"target": exc.target, "error_type": exc.error_type}}})

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        rid = request.scope.get("state", {}).get("request_id")
        return JSONResponse(status_code=422, content={"error": {
            "code": "VALIDATION_FAILED", "message": "invalid request", "request_id": rid,
            "details": {"errors": exc.errors()}}})

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        rid = request.scope.get("state", {}).get("request_id")
        ctx.log.exception("unhandled_exception", error=str(exc), error_type=type(exc).__name__)
        return JSONResponse(status_code=500, content={"error": {
            "code": "INTERNAL_ERROR", "message": "internal server error", "request_id": rid}})

    # --- middleware / tracing ------------------------------------------------------------------
    # Starlette: the last middleware added is the outermost.  The OpenTelemetry middleware must wrap
    # the request-context middleware so that the access log (emitted when the request finishes)
    # still runs inside the server span and carries trace_id / span_id.
    app.add_middleware(RequestContextMiddleware, service=settings.service_name, faults=ctx.faults, router=app)
    instrument_app(app)
    return app


def run(app: FastAPI, settings: BaseServiceSettings) -> None:
    import uvicorn

    uvicorn.run(app, host=settings.http_host, port=settings.http_port, log_config=None,
                access_log=False, timeout_graceful_shutdown=settings.shutdown_grace_seconds)
