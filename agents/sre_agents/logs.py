"""JSON logs (same shape as the sandbox, so Loki parses them) with secret redaction.

Redaction is applied to every event, recursively: keys that look like secrets
are masked, and values that look like bearer tokens / API keys are masked
wherever they appear.  It is a safety net: secrets are ``SecretStr`` and are
never passed to the logger in the first place.
"""

from __future__ import annotations

import logging
import re
import sys
from typing import Any

import structlog

REDACTED = "[REDACTED]"
_SECRET_KEY = re.compile(r"(authorization|api[_-]?key|token|secret|password|passwd|cookie)", re.IGNORECASE)
_SECRET_VALUE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._~+/=-]+|gsk_[A-Za-z0-9]{8,}|sk-[A-Za-z0-9_-]{8,}|xai-[A-Za-z0-9]{8,})")


def redact_text(text: str) -> str:
    return _SECRET_VALUE.sub(REDACTED, text)


def redact(value: Any, _depth: int = 0) -> Any:
    if _depth > 8:
        return value
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: (REDACTED if isinstance(k, str) and _SECRET_KEY.search(k) and not _is_budget_key(k)
                    else redact(v, _depth + 1)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(redact(v, _depth + 1) for v in value)
    return value


def _is_budget_key(key: str) -> bool:
    # "input_tokens", "max_output_tokens" ... are usage counters, not secrets.
    return key.lower().endswith("tokens") or key.lower().startswith("max_tokens")


def _redact_processor(_logger: Any, _name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    return redact(event_dict)


def configure_logging(service_name: str, level: str = "INFO") -> None:
    logging.basicConfig(format="%(message)s", stream=sys.stdout, level=level)
    # httpx/httpcore log request lines at INFO/DEBUG; keep them quiet (never headers, but no need for noise).
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True, key="timestamp"),
            structlog.processors.format_exc_info,
            lambda _l, _n, ed: {**ed, "service": service_name},
            _redact_processor,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.getLevelName(level)),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=False,
    )


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)
