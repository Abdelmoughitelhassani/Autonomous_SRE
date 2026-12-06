"""HTTP API.

    POST /investigations                          submit an incident        (bearer ORCHESTRATOR_API_TOKEN)
    GET  /investigations                          latest investigations     (bearer)
    GET  /investigations/{id}                     status + structured result (bearer)
    GET  /investigations/{id}/evidence/{ev_id}    filtered raw Prometheus response kept as proof (bearer)
    GET  /health  /ready  /metrics                open (no data)

``/ready`` reports Loki (functional probe: one catalogue query) when the Logs agent is enabled.  Loki is
never required: its absence only disables the Logs agent's data, not the service or the Metrics agent.
"""

from __future__ import annotations

import hmac
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from . import __version__
from .contracts.incident import IncidentInput
from .contracts.report import InvestigationReport, InvestigationSummary
from .llm.base import LLMProvider
from .llm.factory import build_provider
from .llm.offline_logs import OfflineLogsLLM
from .logs import configure_logging, get_logger
from .service import InvestigationService, QueueFull
from .settings import Settings
from .store import ReportStore
from .tools.loki.client import LokiReadClient
from .tools.prometheus.client import PrometheusReadClient

log = get_logger(__name__)


def create_app(settings: Settings | None = None, *, llm: LLMProvider | None = None,
               prometheus: PrometheusReadClient | None = None, loki: LokiReadClient | None = None,
               logs_llm: LLMProvider | None = None) -> FastAPI:
    settings = settings or Settings()
    settings.check_logs()
    configure_logging(settings.service_name, settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        provider = llm or build_provider(settings)
        prom = prometheus or PrometheusReadClient(settings.prometheus_url, settings.prom_query_timeout_s)
        loki_client = None
        if settings.logs_agent_enabled:
            loki_client = loki or LokiReadClient(settings.loki_url, settings.loki_query_timeout_s)
        logs_provider = logs_llm or (OfflineLogsLLM() if settings.llm_provider == "offline" else provider)
        app.state.service = InvestigationService(settings, provider, prom, ReportStore(settings.data_dir),
                                                 loki=loki_client, logs_llm=logs_provider)
        app.state.prometheus = prom
        if not settings.orchestrator_api_token.get_secret_value():
            log.error("api_token_missing", message="set ORCHESTRATOR_API_TOKEN; protected endpoints refuse requests")
        log.info("orchestrator_started", version=__version__, llm_provider=provider.name, llm_model=provider.model,
                 prometheus_url=settings.prometheus_url)
        try:
            yield
        finally:
            await app.state.service.aclose()
            await provider.aclose()
            await prom.aclose()
            if loki_client is not None:
                await loki_client.aclose()

    app = FastAPI(title="Autonomous SRE - agent orchestrator", version=__version__, lifespan=lifespan)

    async def require_token(request: Request) -> None:
        expected = settings.orchestrator_api_token.get_secret_value()
        given = request.headers.get("authorization", "")
        if not expected or not hmac.compare_digest(given.encode(), f"Bearer {expected}".encode()):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or missing API token")

    def service(request: Request) -> InvestigationService:
        return request.app.state.service

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.get("/ready")
    async def ready(request: Request) -> JSONResponse:
        prom_ok = await request.app.state.prometheus.ready()
        token_ok = bool(settings.orchestrator_api_token.get_secret_value())
        ok = prom_ok and token_ok
        body = {"ready": ok, "prometheus": prom_ok, "api_token_configured": token_ok,
                "llm_provider": settings.llm_provider}
        collector = request.app.state.service.loki_collector
        if collector is None:
            body["loki"] = {"enabled": False}
        else:                                  # informative only: never makes the service unready
            loki_ok, detail = await collector.probe()
            body["loki"] = {"enabled": True, "available": loki_ok, "detail": detail}
        return JSONResponse(body, status_code=200 if ok else 503)

    @app.get("/metrics")
    async def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.post("/investigations", status_code=202, dependencies=[Depends(require_token)])
    async def submit(incident: IncidentInput, svc: InvestigationService = Depends(service)) -> dict:
        try:
            report = svc.submit(incident)
        except QueueFull:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many investigations in progress") from None
        return {"investigation_id": report.investigation_id, "status": report.status,
                "window": report.window.model_dump(mode="json")}

    @app.get("/investigations", dependencies=[Depends(require_token)])
    async def list_investigations(svc: InvestigationService = Depends(service)) -> list[InvestigationSummary]:
        return svc.list()

    @app.get("/investigations/{investigation_id}", dependencies=[Depends(require_token)])
    async def get_investigation(investigation_id: str, svc: InvestigationService = Depends(service),
                                include_transcript: bool = False) -> InvestigationReport:
        report = svc.get(investigation_id)
        if report is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown investigation")
        if not include_transcript:
            report = report.model_copy(update={"agent_runs": [r.model_copy(update={"transcript": []})
                                                              for r in report.agent_runs]})
        return report

    @app.get("/investigations/{investigation_id}/evidence/{evidence_id}", dependencies=[Depends(require_token)])
    async def get_evidence(investigation_id: str, evidence_id: str,
                           svc: InvestigationService = Depends(service)) -> Response:
        raw = svc.store.load_raw(investigation_id, evidence_id)
        if raw is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown evidence")
        return Response(raw, media_type="application/json")

    return app
