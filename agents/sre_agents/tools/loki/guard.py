"""Loki query and result guard: the ground-truth plane and the injection artefacts never reach an agent.

Independent layers (each is enough to stop a leak; they are all applied):

1. **Query allowlist** - an agent never writes LogQL.  Queries are rendered from ``catalog.py`` with typed,
   pattern-checked arguments, then re-checked here (``check_logql``): every stream selector must select one
   allowlisted stream (the four application services, or ``postgres`` for the database log), only known
   label filters / groupings are allowed, quoted literals are restricted to a safe alphabet, and no
   formatting stage (``line_format``, ``label_format``...) can rewrite what comes back.
2. **Entry filter** (``filter_lines`` / ``filter_counts``) - a returned entry or count series is dropped when
   its stream is not allowlisted, when its ``service`` attribute disagrees with its stream (spoofing), when
   its event is a control-plane event (fault toggles, CPU-burn markers, scenario lifecycle, admin surface),
   or when ANY of its keys, values, labels or raw line mentions a denied component or an injection artefact
   (``DROP_MARKERS``).  The raw JSON line is checked too: it carries fields that are never projected
   (exception tracebacks...).
3. **Projection** - an agent sees an allowlist of structured fields, never the raw line nor the full
   structured metadata (``log_file_name`` = container id, ``client`` = IP, ``observed_timestamp``...
   are discarded).  Identifiers are format-checked, values are bounded.
4. **Masking** (``scrub``) - every string that is kept goes through NFKC normalisation (zero-width and
   compatibility characters removed), then ``pg_sleep`` calls (a fault-injection mechanism of the simulator,
   visible in PostgreSQL's slow-statement log and possibly in error texts), secrets and
   IP addresses are masked.  SQL text itself is never shown: a statement becomes a kind, its tables and a
   fingerprint of the *masked* text.
5. **Fail-closed output check** (``assert_clean``) - the final content handed to a tool caller is scanned
   once more; any remaining marker aborts the call (``LogQueryDenied``) instead of returning it.

Denied (see ``docs/incident-simulator.md`` §8): the simulator, the traffic generator (compose stream
``traffic``), this orchestrator, the test runner, every infrastructure stream other than PostgreSQL, the
``unknown`` stream (containers without a compose label: test output, orchestrator text logs), and the
events ``fault_enabled`` / ``fault_disabled`` / ``cpu_burn_*`` / ``scenario_*`` / ``internal_admin_enabled``.
The only exemption from the marker check is two start-up configuration flags of a recognised
``service_starting`` entry (``startup_flags``); they are never shown.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Any

from ...topology import APP_SERVICES
from ..prometheus.guard import QueryDenied
from .client import LogLine, Sample, reject_duplicate_keys

DB_STREAM = "postgres"
ALLOWED_STREAMS: frozenset[str] = frozenset((*APP_SERVICES, DB_STREAM))
APP_SELECTOR_REGEX = "|".join(APP_SERVICES)        # the only regex matcher a query may contain

_DENIED_COMPONENT = r"incident[\s._-]*simulator|traffic[\s._-]*generator|agent[\s._-]*orchestrator|sre[\s._-]*agent"
DROP_MARKERS = re.compile(
    rf"{_DENIED_COMPONENT}|sre_investigation|ground[\s._-]*truth|fault[\s._-]*injection|inject(ed|ion|or)?"
    r"|/internal/|\bfaults?\b|faults\.py|fault_[a-z_]+|cpu[\s._-]*burn|scenario|internal[\s._-]*admin"
    r"|admin[\s._-]*token|sim[\s._-]*token|chaos",
    re.IGNORECASE)
DENIED_EVENT = re.compile(r"^(fault|cpu_burn|scenario|incident|traffic|internal_admin|chaos|simulat|inject)",
                          re.IGNORECASE)
PG_SLEEP_CALL = re.compile(r"pg_sleep\w*\s*\([^()]*\)", re.IGNORECASE)
PG_SLEEP = re.compile(r"pg[\s_]*sleep\w*", re.IGNORECASE)
BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
SECRET = re.compile(r"(?i)\b(authorization|bearer|password|passwd|pwd|api[_-]?key|secret|token)\b(\s*[:=]\s*|\s+)"
                    r"(\"[^\"]*\"|'[^']*'|\S+)")
IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b")
ZERO_WIDTH = re.compile("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
REDACTED = "[redacted]"

IDENT = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
QUALIFIER_VALUE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
TRACE_ID = re.compile(r"^[0-9a-f]{32}$")
SPAN_ID = re.compile(r"^[0-9a-f]{16}$")

# What an agent may see of an application log entry (structured metadata only, never the raw line).
SHORT_FIELDS = frozenset({
    "level", "event", "method", "route", "status_code", "duration_ms", "code", "error_type", "target",
    "operation", "reason", "attempt", "attempts", "in_use", "max", "min", "idle", "size", "sqlstate", "stage",
    "status", "previous_status", "ready", "job", "delay_ms", "count",
})
TEXT_FIELDS = frozenset({"message", "error"})               # free text: masked, bounded
ID_FIELDS = {"request_id": UUID, "trace_id": TRACE_ID, "span_id": SPAN_ID}
DEPENDENCY_FIELD = re.compile(r"^dependencies_(postgres|redis|order_service|payment_service|inventory_service)"
                              r"_(status|latency_ms|critical)$")
SHORT_MAX, TEXT_MAX = 64, 160

# Label names a query may filter on or group by.
FILTER_LABELS = frozenset({"event", "level", "request_id", "trace_id", "status_code", "code", "target",
                           "error_type"})
GROUP_LABELS = frozenset({"service_name", "event", "level", "status_code", "code", "target", "error_type"})
FORBIDDEN_LOGQL = re.compile(r"line_format|label_format|label_replace|decolorize|unwrap|\bjson\b|\blogfmt\b"
                             r"|\bregexp\b|\bpattern\b|\bunpack\b|\bkeep\b|\bdrop\b|offset|@", re.IGNORECASE)
SAFE_LITERAL = re.compile(r"^[A-Za-z0-9_.:|= /-]{0,120}$")


class LogQueryDenied(QueryDenied):
    """A Loki query (or what it returned) touched something an agent must not see."""


# --- text -----------------------------------------------------------------------------------------------
def normalise_text(value: str) -> str:
    return ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", value))


def mentions_denied(value: str) -> bool:
    return bool(DROP_MARKERS.search(normalise_text(value)))


def scrub(value: object, max_len: int = TEXT_MAX) -> str:
    """Mask pg_sleep calls, secrets and IP addresses; bound the length."""
    text = normalise_text(str(value))
    text = PG_SLEEP_CALL.sub(REDACTED, text)
    text = PG_SLEEP.sub(REDACTED, text)
    text = BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    text = SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    text = IPV4.sub("[ip]", text)
    return text if len(text) <= max_len else text[: max_len - 1] + "…"


# --- queries --------------------------------------------------------------------------------------------
def check_logql(logql: str) -> None:
    """Raise ``LogQueryDenied`` unless a rendered query only reads allowlisted streams with known filters."""
    q = normalise_text(logql)
    if q != logql or "\\" in q or "`" in q or "\n" in q:
        raise LogQueryDenied("query contains escapes or non-canonical characters")
    if mentions_denied(q) or PG_SLEEP.search(q):
        raise LogQueryDenied("query mentions a denied component or artefact")
    if FORBIDDEN_LOGQL.search(q):
        raise LogQueryDenied("query uses a stage or modifier that is not allowed")
    for lit in re.findall(r'"([^"]*)"', q):
        if not SAFE_LITERAL.fullmatch(lit):
            raise LogQueryDenied(f"query literal not allowed: {lit[:40]!r}")
    selectors = re.findall(r"\{([^{}]*)\}", q)
    if not selectors:
        raise LogQueryDenied("query has no stream selector")
    for sel in selectors:
        m = re.fullmatch(r'\s*service_name\s*(=~|=)\s*"([^"]*)"\s*', sel)
        if m is None:
            raise LogQueryDenied(f"stream selector not allowed: {{{sel[:60]}}}")
        op, value = m.groups()
        if (op == "=" and value not in ALLOWED_STREAMS) or (op == "=~" and value != APP_SELECTOR_REGEX):
            raise LogQueryDenied(f"stream not allowed: {value[:60]}")
    pipeline = re.sub(r"\{[^{}]*\}", "{}", q)
    if re.search(r"=~|!~|\|~", pipeline):
        raise LogQueryDenied("regex filters are only allowed in the fixed stream selector")
    for label in re.findall(r"\|\s*([A-Za-z_][A-Za-z0-9_]*)", pipeline):
        if label not in FILTER_LABELS:
            raise LogQueryDenied(f"pipeline stage or filter on '{label}' is not allowed")
    for m in re.finditer(r"\|\s*([A-Za-z_][A-Za-z0-9_]*)\s*(\S{1,2})", pipeline):
        if not m.group(2).startswith(("=\"", "!=")) and m.group(2) != "=":
            raise LogQueryDenied(f"only string equality filters are allowed (on '{m.group(1)}')")
    for group in re.findall(r"\bby\s*\(([^)]*)\)", q):
        for label in (x.strip() for x in group.split(",")):
            if label and label not in GROUP_LABELS:
                raise LogQueryDenied(f"grouping by '{label}' is not allowed")
    if re.search(r"\b(without|by)\b", q) and not re.search(r"\bby\s*\(", q):
        raise LogQueryDenied("only 'by (...)' grouping is allowed")


# --- application entries --------------------------------------------------------------------------------
def denied_reason(e: LogLine) -> str | None:
    """Why an entry must not reach an agent (None = it may, after projection)."""
    stream = e.stream.get("service_name", "")
    if stream not in ALLOWED_STREAMS:
        return "stream"
    if any(mentions_denied(f"{k}={v}") for k, v in e.stream.items()):
        return "stream_label"
    if stream != DB_STREAM:
        declared = e.metadata.get("service")
        if declared is not None and declared != stream:
            return "service_mismatch"
        event = e.metadata.get("event", "")
        if DENIED_EVENT.match(normalise_text(event)):
            return "event"
    flags = startup_flags(e)
    exempt = {STARTUP_FLAG_METADATA[k] for k in flags}
    if any(mentions_denied(k) or mentions_denied(v) for k, v in e.metadata.items() if k not in exempt):
        return "metadata"
    if _line_mentions_denied(e.line, flags):
        return "line"
    return None


# --- start-up configuration flags ---------------------------------------------------------------------
# Every application service logs ``service_starting`` with its whole configuration (secrets already
# redacted to "***" by ``sre_common.config.Settings.safe_dict``).  Two of those settings name the
# fault-injection admin surface, which would drop every start-up entry - and with it the restart signal.
# Real shape (Loki 3.5.1, observed on the four services): the JSON line has a top-level ``config`` object of
# scalar values, and OTLP flattens it into structured metadata ``config_<name>``, one key per setting, same
# values (bool ``true`` in the line, string ``"true"`` in the metadata).
#
# The exemption covers exactly those two settings, and only for an entry recognised without ambiguity:
# event exactly ``service_starting`` in the metadata AND in the line, the line a JSON object without
# duplicate keys whose top-level ``config`` object carries the same flags with the same value as the
# metadata, every value in ``true`` / ``false`` / ``***``.  Anything else - another event, a nested or
# differently spelled key, an extra key, another value, a disagreement - gets no exemption, so the usual
# marker check drops the entry.  The flags are never projected (not in the field allowlist) and
# ``assert_clean`` would refuse them anyway.
STARTUP_EVENT = "service_starting"
STARTUP_FLAG_METADATA = {"internal_admin_enabled": "config_internal_admin_enabled",
                         "internal_admin_token": "config_internal_admin_token"}
STARTUP_FLAG_VALUES = frozenset({"true", "false", "***"})


def _json_object(line: str) -> dict[str, Any] | None:
    try:
        body = json.loads(line, object_pairs_hook=reject_duplicate_keys)
    except (ValueError, RecursionError):
        return None
    return body if isinstance(body, dict) else None


def _flag_value(value: object) -> str | None:
    """``true`` / ``false`` / ``***`` after NFKC + zero-width normalisation (no case folding), else None."""
    if isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, str):
        text = normalise_text(value)
    else:
        return None
    return text if text in STARTUP_FLAG_VALUES else None


def startup_flags(e: LogLine) -> frozenset[str]:
    """The start-up flags exempted for this entry (``config`` names); empty = no exemption at all."""
    if e.stream.get("service_name") == DB_STREAM or e.metadata.get("event") != STARTUP_EVENT:
        return frozenset()
    body = _json_object(e.line)
    if body is None or body.get("event") != STARTUP_EVENT or not isinstance(body.get("config"), dict):
        return frozenset()
    config = body["config"]
    in_metadata = {name for name, key in STARTUP_FLAG_METADATA.items() if key in e.metadata}
    in_line = {name for name in STARTUP_FLAG_METADATA if name in config}
    if not in_metadata or in_metadata != in_line:
        return frozenset()
    for name in in_metadata:
        value = _flag_value(e.metadata[STARTUP_FLAG_METADATA[name]])
        if value is None or value != _flag_value(config[name]):
            return frozenset()
    return frozenset(in_metadata)


def _mentions_denied_json(value: object) -> bool:
    return mentions_denied(json.dumps(value, ensure_ascii=False, default=str))


def _line_mentions_denied(line: str, flags: frozenset[str] = frozenset()) -> bool:
    """Marker check of the raw line.  Without exempted flags: the raw text and, for a JSON object, its decoded
    keys and values (escapes resolved).  With flags (``startup_flags`` validated the line): every decoded key
    and value except exactly ``config.<flag>``."""
    body = _json_object(line)
    if not flags:
        return mentions_denied(line) or (body is not None and _mentions_denied_json(body))
    if body is None:                         # cannot happen after startup_flags; fail closed regardless
        return True
    for key, value in body.items():
        if key != "config":
            if mentions_denied(str(key)) or _mentions_denied_json(value):
                return True
            continue
        if any(mentions_denied(str(k)) or _mentions_denied_json(v) for k, v in value.items() if k not in flags):
            return True
    return False


def event_name(raw: str | None) -> str:
    """Event identifier, or ``_stdlib_text`` for free-text lines (uvicorn, tracebacks): their text is never shown."""
    value = normalise_text(raw or "")
    return value if IDENT.match(value) else "_stdlib_text"


def qualifier(value: object) -> str | None:
    if value is None or value == "":
        return None
    text = normalise_text(str(value))
    return text if QUALIFIER_VALUE.match(text) else "_other"


def project_app(e: LogLine) -> dict[str, Any]:
    """The allowlisted structured fields of an application entry."""
    md = e.metadata
    out: dict[str, Any] = {"service": e.stream["service_name"], "event": event_name(md.get("event"))}
    for key, value in sorted(md.items()):
        if key == "event" or value in ("", None):
            continue
        if key in ID_FIELDS:
            if ID_FIELDS[key].match(value):
                out[key] = value
        elif key in SHORT_FIELDS or DEPENDENCY_FIELD.match(key):
            out[key] = scrub(value, SHORT_MAX)
        elif key in TEXT_FIELDS and out["event"] != "_stdlib_text":
            out[key] = scrub(value, TEXT_MAX)
    if "level" in out:
        out["level"] = out["level"].upper()
    return out


# --- PostgreSQL entries ---------------------------------------------------------------------------------
# log_line_prefix = '%m [%p] %q%u@%d app=%a ' (sandbox/db/postgresql.conf)
PG_LINE = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? UTC) \[\d+\] (?:\S*@\S* )?app=(?P<app>\S*) "
                     r"(?P<sev>LOG|ERROR|FATAL|PANIC|WARNING|STATEMENT|DETAIL|HINT|CONTEXT|NOTICE):\s+(?P<msg>.*)$")
PG_DURATION = re.compile(r"^duration: (?P<ms>\d+(?:\.\d+)?) ms\s+(?:(?:execute|parse|bind) [^:]*:|statement:)\s*"
                         r"(?P<sql>.*)$", re.DOTALL)
SQL_KIND = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE|WITH|BEGIN|COMMIT|ROLLBACK|SET|SHOW|COPY|VACUUM|ANALYZE"
                      r"|LOCK|CREATE|ALTER|DROP|TRUNCATE)\b", re.IGNORECASE)
SQL_TABLES = re.compile(r"\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+(?:ONLY\s+)?([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_]"
                        r"[A-Za-z0-9_]*)?)", re.IGNORECASE)


def _sql_view(sql: str) -> dict[str, Any]:
    """A statement as an agent may see it: kind, tables, fingerprint of the masked text - never the text."""
    masked = scrub(sql, 4000)
    kind = SQL_KIND.match(masked)
    canonical = re.sub(r"'(?:[^']|'')*'", "?", masked)
    canonical = re.sub(r"\b\d+(?:\.\d+)?\b|\$\d+", "?", canonical)
    canonical = re.sub(r"\s+", " ", canonical).strip().lower()
    tables = sorted({t.lower() for t in SQL_TABLES.findall(masked)
                     if not t.lower().startswith(("pg_", "information_schema"))})[:5]
    return {"statement_kind": kind.group(1).upper() if kind else "OTHER", "tables": tables,
            "statement_fingerprint": hashlib.sha256(canonical.encode()).hexdigest()[:10]}


def _message_class(msg: str) -> str:
    text = scrub(msg, 400)
    text = re.sub(r'"[^"]*"|\'[^\']*\'', "?", text)
    text = re.sub(r"\b\d+(?:\.\d+)?\b", "N", text)
    return scrub(text, 120)


def project_postgres(e: LogLine) -> dict[str, Any] | None:
    """A parsed PostgreSQL log line, or None for continuation / unparsed lines (multi-line statements)."""
    m = PG_LINE.match(normalise_text(e.line.rstrip("\n")))
    if m is None:
        return None
    app = m.group("app")
    app = app if app in APP_SERVICES else ("unknown" if app in ("", "[unknown]") else "other")
    sev, msg = m.group("sev"), m.group("msg")
    out: dict[str, Any] = {"service": DB_STREAM, "app": app, "severity": sev}
    d = PG_DURATION.match(msg)
    if d:
        out.update(kind="slow_statement", duration_ms=float(d.group("ms")), **_sql_view(d.group("sql")))
    elif sev == "STATEMENT":
        out.update(kind="failed_statement", **_sql_view(msg))
    elif sev in ("DETAIL", "HINT", "CONTEXT"):
        return None                                      # may quote row values: never shown
    elif msg.startswith(("checkpoint ", "automatic vacuum", "automatic analyze")):
        out.update(kind="maintenance", message=_message_class(msg))
    elif "lock" in msg.lower() and "wait" in msg.lower():
        out.update(kind="lock_wait", message=_message_class(msg))
    elif sev in ("ERROR", "FATAL", "PANIC", "WARNING"):
        out.update(kind="error", message=_message_class(msg))
    else:
        out.update(kind="other", message=_message_class(msg))
    return out


# --- results --------------------------------------------------------------------------------------------
def filter_lines(lines: list[LogLine]) -> tuple[list[tuple[LogLine, dict[str, Any]]], int]:
    """Guarded projection of log entries: ``[(entry, projection)]`` and the number of entries dropped."""
    kept, dropped = [], 0
    for e in lines:
        if denied_reason(e) is not None:
            dropped += 1
            continue
        view = project_postgres(e) if e.stream.get("service_name") == DB_STREAM else project_app(e)
        if view is None:
            dropped += 1
            continue
        kept.append((e, view))
    return kept, dropped


def signature_labels(labels: dict[str, str]) -> dict[str, str] | None:
    """Count-series labels -> signature labels (service, event, level + qualifiers), None if denied.

    Qualifiers mirror the offline analysis (``log-signatures-1``): ``status`` for ``http_request``,
    ``code`` / ``target`` / ``error_type`` for every other event.
    """
    service = labels.get("service_name", "")
    if service not in APP_SERVICES or any(mentions_denied(f"{k}={v}") for k, v in labels.items()):
        return None
    raw_event = labels.get("event", "")
    if DENIED_EVENT.match(normalise_text(raw_event)):
        return None
    event = event_name(raw_event)
    out = {"service": service, "event": event, "level": (labels.get("level") or "unknown").upper()[:16]}
    if not QUALIFIER_VALUE.match(out["level"]):
        out["level"] = "_other"
    if event == "http_request":
        if (q := qualifier(labels.get("status_code"))) is not None:
            out["status"] = q
    elif event != "_stdlib_text":
        for name in ("code", "target", "error_type"):
            if (q := qualifier(labels.get(name))) is not None:
                out[name] = q
    return out


def filter_counts(samples: list[Sample]) -> tuple[dict[str, tuple[dict[str, str], float]], int]:
    """Count series -> ``{signature key: (labels, summed last value)}`` and the number of series dropped."""
    out: dict[str, tuple[dict[str, str], float]] = {}
    dropped = 0
    for s in samples:
        sig = signature_labels(s.labels)
        if sig is None:
            dropped += 1
            continue
        key = "|".join(f"{k}={v}" for k, v in sig.items())
        value = s.values[-1][1] if s.values else 0.0
        prev = out.get(key)
        out[key] = (sig, (prev[1] if prev else 0.0) + value)
    return out, dropped


def assert_clean(content: Any) -> None:
    """Last line of defence: refuse to hand over content that still carries a marker."""
    text = normalise_text(json.dumps(content, ensure_ascii=False, sort_keys=True, default=str))
    if DROP_MARKERS.search(text) or PG_SLEEP.search(text) or IPV4.search(text):
        raise LogQueryDenied("tool output still mentioned a denied artefact; it was withheld")
