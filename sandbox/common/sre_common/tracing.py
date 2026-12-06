"""OpenTelemetry tracing set-up.

Every service exports spans over OTLP/gRPC to the collector, which forwards
them to Tempo.  W3C ``traceparent`` propagation is automatic for FastAPI
(inbound), httpx (outbound), asyncpg (DB spans carry the SQL statement) and
redis.  A single business request therefore yields one trace:

    api-gateway -> order-service -> inventory-service -> postgres
                                 -> payment-service   -> postgres
                                 -> redis (publish)   -> inventory-service (consumer, linked)
"""

from __future__ import annotations

import socket

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.asyncpg import AsyncPGInstrumentor
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from opentelemetry.instrumentation.redis import RedisInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased

from .config import BaseServiceSettings

_EXCLUDED_URLS = "health,ready,metrics,internal/"  # no spans for probes / scrapes / fault control


def setup_tracing(settings: BaseServiceSettings) -> None:
    if not settings.otel_enabled:
        return

    resource = Resource.create(
        {
            "service.name": settings.service_name,
            "service.version": settings.service_version,
            "service.namespace": "ecommerce",
            "service.instance.id": socket.gethostname(),
            "deployment.environment": settings.environment,
        }
    )
    provider = TracerProvider(
        resource=resource,
        sampler=ParentBased(TraceIdRatioBased(settings.otel_traces_sampler_ratio)),
    )
    exporter = OTLPSpanExporter(endpoint=settings.otel_exporter_otlp_endpoint, insecure=True)
    provider.add_span_processor(
        BatchSpanProcessor(exporter, max_queue_size=2048, schedule_delay_millis=2000)
    )
    trace.set_tracer_provider(provider)

    HTTPXClientInstrumentor().instrument()
    AsyncPGInstrumentor().instrument()
    RedisInstrumentor().instrument()


def instrument_app(app) -> None:
    FastAPIInstrumentor.instrument_app(app, excluded_urls=_EXCLUDED_URLS)


def shutdown_tracing() -> None:
    provider = trace.get_tracer_provider()
    if isinstance(provider, TracerProvider):
        provider.force_flush(timeout_millis=3000)
        provider.shutdown()


def get_tracer(name: str) -> trace.Tracer:
    return trace.get_tracer(name)


def current_trace_id() -> str | None:
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else None
