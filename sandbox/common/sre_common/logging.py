"""Structured JSON logging for every service.

Every log line is a single JSON object on stdout with at least::

    timestamp, level, service, event, message?, request_id?, trace_id?, span_id?

``event`` is a short machine-readable name (``order_created``,
``db_query_failed``); ``message`` is optional free text.  Trace/span ids are
pulled from the active OpenTelemetry span so that logs and traces correlate in
Grafana (Loki <-> Tempo).  Stdlib loggers (uvicorn, asyncpg, httpx...) are
routed through the same formatter so *all* output is JSON.
"""

from __future__ import annotations

import logging
import sys
from typing import Any

import structlog
from opentelemetry import trace

from .redaction import redact

_SERVICE_NAME = "unknown-service"
_SERVICE_VERSION = "0.0.0"


def _add_service_context(_logger: Any, _method: str, event_dict: dict) -> dict:
    event_dict.setdefault("service", _SERVICE_NAME)
    event_dict.setdefault("version", _SERVICE_VERSION)
    return event_dict


def _add_trace_context(_logger: Any, _method: str, event_dict: dict) -> dict:
    span = trace.get_current_span()
    ctx = span.get_span_context() if span is not None else None
    if ctx is not None and ctx.is_valid:
        event_dict["trace_id"] = format(ctx.trace_id, "032x")
        event_dict["span_id"] = format(ctx.span_id, "016x")
    return event_dict


def _rename_level(_logger: Any, _method: str, event_dict: dict) -> dict:
    # structlog emits "level" already; normalise to upper-case (Loki-friendly).
    if "level" in event_dict:
        event_dict["level"] = str(event_dict["level"]).upper()
    return event_dict


def _redact_credentials(_logger: Any, _method: str, event_dict: dict) -> dict:
    """Last line of defence: no credential embedded in a URL / query string, nor any secret-named field,
    leaves the process (error messages, dependency details, stdlib loggers included)."""
    return redact(event_dict)


_FIRST_KEYS =("timestamp", "level", "service", "version", "event", "message", "request_id", "trace_id", "span_id")


def _order_keys(_logger: Any, _method: str, event_dict: dict) -> dict:
    ordered = {k: event_dict[k] for k in _FIRST_KEYS if k in event_dict}
    ordered.update({k: v for k, v in event_dict.items() if k not in ordered})
    return ordered


def configure_logging(service_name: str, service_version: str, level: str = "INFO",
                      fmt: str = "json") -> None:
    global _SERVICE_NAME, _SERVICE_VERSION
    _SERVICE_NAME = service_name
    _SERVICE_VERSION = service_version

    shared_processors = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        _rename_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True, key="timestamp"),
        _add_service_context,
        _add_trace_context,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
        _redact_credentials,
        _order_keys,
    ]

    if fmt == "console":
        renderer: Any = structlog.dev.ConsoleRenderer()
    else:
        renderer = structlog.processors.JSONRenderer(sort_keys=False)

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            renderer,
        ],
    )
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level.upper())

    # Uvicorn: keep error/lifecycle logs (as JSON), drop its access log - the
    # request middleware emits a richer ``http_request`` event instead.
    for name in ("uvicorn", "uvicorn.error"):
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.propagate = True
    logging.getLogger("uvicorn.access").disabled = True
    # Noisy libraries.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("opentelemetry").setLevel(logging.WARNING)


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)  # type: ignore[return-value]
