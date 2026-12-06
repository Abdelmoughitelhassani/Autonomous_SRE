"""The Loki query catalogue: the only LogQL that can ever be sent.

An agent picks a tool and typed arguments; the tool renders one of these templates.  Parameters are
re-validated at render time (``render``) and the rendered query is re-checked by ``guard.check_logql``.

Streams: ``service_name`` is the compose service (OTel resource ``service.name``, an index label).  Fields
used in filters and groupings (``event``, ``level``, ``request_id``, ``trace_id``, ``status_code``, ``code``,
``target``, ``error_type``) are OTLP log attributes stored as Loki structured metadata
(``observability/loki/loki.yaml``); filtering on them needs no parser stage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from ...topology import APP_SERVICES
from .guard import (
    APP_SELECTOR_REGEX, DB_STREAM, IDENT, QUALIFIER_VALUE, TRACE_ID, UUID, LogQueryDenied, check_logql,
)

QueryKind = Literal["count", "count_range", "lines"]
SIGNATURE_GROUPING = "service_name, event, level, status_code, code, target, error_type"
QUALIFIER_LABELS = {"status": "status_code", "code": "code", "target": "target", "error_type": "error_type"}
LEVEL = re.compile(r"^[A-Z]{3,10}$")


@dataclass(frozen=True)
class LogQueryTemplate:
    id: str
    description: str
    kind: QueryKind
    template: str


SIGNATURE_COUNTS = LogQueryTemplate(
    "logs.signature_counts", "Log lines per signature (service, event, level, qualifiers) over a window", "count",
    f"sum by ({SIGNATURE_GROUPING}) (count_over_time({{{{service_name=\"{{service}}\"}}}}[{{range_s}}s]))")
SIGNATURE_TIMELINE = LogQueryTemplate(
    "logs.signature_timeline", "Lines of one signature per time bucket", "count_range",
    "sum by (level) (count_over_time({{service_name=\"{service}\"}}{filters} [{step_s}s]))")
SIGNATURE_SAMPLES = LogQueryTemplate(
    "logs.signature_samples", "Most recent entries of one signature (allowlisted fields)", "lines",
    "{{service_name=\"{service}\"}}{filters}")
REQUEST_LOGS = LogQueryTemplate(
    "logs.request", "Entries of one request_id across the application services", "lines",
    f"{{{{service_name=~\"{APP_SELECTOR_REGEX}\"}}}} | request_id=\"{{request_id}}\"")
TRACE_LOGS = LogQueryTemplate(
    "logs.trace", "Entries of one trace_id across the application services", "lines",
    f"{{{{service_name=~\"{APP_SELECTOR_REGEX}\"}}}} | trace_id=\"{{trace_id}}\"")
DATABASE_LOGS = LogQueryTemplate(
    "logs.database", "PostgreSQL log lines (slow statements >= 500 ms, errors, lock waits, maintenance)", "lines",
    f"{{{{service_name=\"{DB_STREAM}\"}}}} |= \" app=\"")

ALL_TEMPLATES: dict[str, LogQueryTemplate] = {t.id: t for t in (
    SIGNATURE_COUNTS, SIGNATURE_TIMELINE, SIGNATURE_SAMPLES, REQUEST_LOGS, TRACE_LOGS, DATABASE_LOGS)}


def signature_filters(event: str, level: str | None = None, qualifiers: dict[str, str] | None = None) -> str:
    """`` | event="..." | level="..." | status_code="..."`` with every value re-validated."""
    if not IDENT.match(event):
        raise LogQueryDenied("event must be an identifier")
    parts = [f'event="{event}"']
    if level is not None:
        if not LEVEL.match(level):
            raise LogQueryDenied("invalid level")
        parts.append(f'level="{level}"')
    for name, value in sorted((qualifiers or {}).items()):
        label = QUALIFIER_LABELS.get(name)
        if label is None or not QUALIFIER_VALUE.match(value) or value == "_other":
            raise LogQueryDenied(f"invalid qualifier {name!r}")
        parts.append(f'{label}="{value}"')
    return "".join(f" | {p}" for p in parts)


def render(t: LogQueryTemplate, *, service: str | None = None, range_s: int | None = None,
           step_s: int | None = None, filters: str = "", request_id: str | None = None,
           trace_id: str | None = None) -> str:
    if "{service}" in t.template and service not in APP_SERVICES:
        raise LogQueryDenied("service not allowed")
    if request_id is not None and not UUID.match(request_id):
        raise LogQueryDenied("request_id must be a UUID")
    if trace_id is not None and not TRACE_ID.match(trace_id):
        raise LogQueryDenied("trace_id must be 32 hex digits")
    for n in (range_s, step_s):
        if n is not None and not (isinstance(n, int) and 1 <= n <= 7200):
            raise LogQueryDenied("invalid range")
    q = t.template.format(service=service, range_s=range_s, step_s=step_s, filters=filters,
                          request_id=request_id, trace_id=trace_id)
    check_logql(q)
    return q
