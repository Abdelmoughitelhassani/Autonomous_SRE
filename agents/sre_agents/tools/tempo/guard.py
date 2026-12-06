"""What a Traces agent may ask Tempo and see of its answers.

Queries: TraceQL is BUILT by the tools from typed arguments (the model never writes TraceQL) and re-checked by
``check_traceql``: only the intrinsics ``name``, ``status``, ``kind``, ``duration`` and the attributes of
``FILTER_ATTRIBUTES``, equality / ordering operators, ``&&`` only, safe literals, no regex, no structural operator,
nothing that names a denied component or a fault-injection artefact.

Answers: a span is shown through ``project_span`` only.

* Spans of a component that is not an application service, or whose name / attributes / events mention a denied
  component or an injection artefact (the Loki ``DROP_MARKERS``) are dropped and counted (``filtered_spans``).
* Attributes are projected by an ALLOWLIST (``SHOWN_ATTRIBUTES``).  Never shown: IP addresses, full URLs, query
  strings, user agents, the database user, amounts, payment references, message ids.
* SQL text is never shown: ``db.statement`` becomes a kind, its tables and a fingerprint of the masked text
  (``loki.guard._sql_view`` - the same rule as the Logs agent, so ``pg_sleep``, a fault-injection mechanism of the
  simulator, is masked identically in both sources).
* Free text (status messages, exception messages) is masked (secrets, IPs, ``pg_sleep``) and bounded.
* ``assert_clean`` (Loki's) refuses any tool answer that still carries a marker, an IP or ``pg_sleep``.
"""

from __future__ import annotations

import re
from typing import Any

from ...topology import APP_SERVICES
from ..loki.guard import (
    IPV4,
    PG_SLEEP,
    LogQueryDenied,
    _sql_view,
    assert_clean,
    mentions_denied,
    normalise_text,
    scrub,
)

__all__ = ["TraceQueryDenied", "assert_clean", "check_traceql", "project_span", "safe_value", "FILTER_ATTRIBUTES",
           "GROUP_KEYS", "SHOWN_ATTRIBUTES"]


class TraceQueryDenied(LogQueryDenied):
    """A Tempo query (or what it returned) touched something an agent must not see."""


# Attributes a query may filter on (model-facing name -> TraceQL name, value kind).
FILTER_ATTRIBUTES: dict[str, tuple[str, str]] = {
    "http.route": ("span.http.route", "str"),
    "http.request.method": ("span.http.request.method", "str"),
    "http.response.status_code": ("span.http.response.status_code", "int"),
    "error.type": ("span.error.type", "str"),
    "peer.service": ("span.peer.service", "str"),
    "db.system": ("span.db.system", "str"),
    "db.name": ("span.db.name", "str"),
    "messaging.system": ("span.messaging.system", "str"),
    "messaging.operation": ("span.messaging.operation", "str"),
    "messaging.destination.name": ("span.messaging.destination.name", "str"),
    "psp.outcome": ("span.psp.outcome", "str"),
    "psp.decline_reason": ("span.psp.decline_reason", "str"),
}
# Group-by keys of the statistics (model-facing name -> TraceQL name).
GROUP_KEYS: dict[str, str] = {
    "service": "resource.service.name", "name": "name", "kind": "kind", "status": "status",
    **{k: v for k, (v, _) in FILTER_ATTRIBUTES.items()},
}
# Attributes shown in a projected span (besides the intrinsics), and how.
SHOWN_ATTRIBUTES = frozenset({
    "http.route", "http.request.method", "http.response.status_code", "error.type", "peer.service", "db.system",
    "db.name", "messaging.system", "messaging.operation", "messaging.destination.name", "psp.outcome",
    "psp.decline_reason", "rpc.system", "rpc.method",
})
# Host-like attributes: shown only when they name a known component (never an address).
HOST_ATTRIBUTES = ("server.address", "net.peer.name", "peer.service")
KNOWN_HOSTS = frozenset({*APP_SERVICES, "postgres", "redis", "synthetic-psp"})
INTRINSICS = frozenset({"name", "status", "kind", "duration"})
SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.:/{} -]{1,80}$")
SPAN_KINDS = ("server", "client", "internal", "producer", "consumer")
STATUSES = ("error", "ok", "unset")
_ALLOWED_TQL_ATTRS = frozenset({"resource.service.name", *(v for v, _ in FILTER_ATTRIBUTES.values())})
_LHS = "|".join(re.escape(a) for a in sorted(_ALLOWED_TQL_ATTRS | INTRINSICS, key=len, reverse=True))
_RHS = r'"[^"\\]*"|[0-9]{1,6}(?:ms)?|' + "|".join((*SPAN_KINDS, *STATUSES))
_COND = re.compile(rf"^\s*(?P<lhs>{_LHS})\s*(?P<op>!=|>=|<=|=|>|<)\s*(?P<rhs>{_RHS})\s*$")
_GROUP_TQL = "|".join(re.escape(v) for v in sorted(set(GROUP_KEYS.values()), key=len, reverse=True))
_STAGE = re.compile(
    rf"^\|\s*(?:select\((?:{_GROUP_TQL})(?:,\s*(?:{_GROUP_TQL}))*\)"
    rf"|(?:count_over_time\(\)|(?:sum|max|avg|histogram)_over_time\(duration\))"
    rf"(?:\s+by\s+\((?:{_GROUP_TQL})(?:,\s*(?:{_GROUP_TQL}))*\))?)\s*$")
TEXT_MAX = 160


def safe_value(value: str) -> str:
    """A literal a query may contain (refused otherwise)."""
    v = normalise_text(value)
    if v != value or not SAFE_VALUE.fullmatch(v) or mentions_denied(v) or PG_SLEEP.search(v) or IPV4.search(v):
        raise TraceQueryDenied(f"value not allowed: {value[:30]!r}")
    return v


def check_traceql(q: str) -> None:
    """Raise ``TraceQueryDenied`` unless a rendered query only uses allowlisted attributes and safe literals."""
    if normalise_text(q) != q or "\n" in q:
        raise TraceQueryDenied("query contains non-canonical characters")
    if mentions_denied(q) or PG_SLEEP.search(q) or IPV4.search(q):
        raise TraceQueryDenied("query mentions a denied component or artefact")
    if q.count('"') % 2:
        raise TraceQueryDenied("unbalanced quotes")
    literals = re.findall(r'"([^"]*)"', q)
    shape = re.sub(r'"[^"]*"', '"#"', q)          # structure checked with literals neutralised (route templates
    m = re.fullmatch(r"\{(?P<sel>[^{}]*)\}(?P<stage>\s*\|.*)?", shape.strip())   # contain braces)
    if m is None:
        raise TraceQueryDenied("query must be one span selector, optionally followed by one stage")
    sel = m.group("sel").strip()
    lit = iter(literals)
    for cond_shape in (sel.split("&&") if sel else []):
        cond = re.sub(r'"#"', lambda _: f'"{next(lit)}"', cond_shape)
        if "&&" in cond or "||" in cond:
            raise TraceQueryDenied("condition not allowed")
        c = _COND.match(cond)
        if c is None:
            raise TraceQueryDenied(f"condition not allowed: {cond.strip()[:60]}")
        rhs = c.group("rhs")
        if rhs.startswith('"') and not SAFE_VALUE.fullmatch(rhs[1:-1]):
            raise TraceQueryDenied("query contains an unsafe literal")
        if c.group("lhs") == "resource.service.name" and rhs.strip('"') not in APP_SERVICES:
            raise TraceQueryDenied("service not allowed")
    stage = (m.group("stage") or "").strip()
    if stage and _STAGE.match(stage) is None:
        raise TraceQueryDenied("pipeline stage not allowed")


# --- answers ---------------------------------------------------------------------------------------------------
def _host(value: str) -> str | None:
    v = value.split(":")[0].strip().lower()
    return v if v in KNOWN_HOSTS else None


def span_denied(service: str, name: str, attributes: dict[str, str], events: tuple[dict[str, str], ...] = (),
                status_message: str = "") -> str | None:
    """Why a span must not be shown at all (None = it may be projected)."""
    if service not in APP_SERVICES:
        return "component"
    # Only what describes the OPERATION is checked (name, message, shown attributes, request path): a fault hook
    # call (``/internal/...``) is dropped.  Attributes that are never shown and only describe the CLIENT (user agent
    # of the load generator, client address) are not grounds to drop a span: otherwise every root span of
    # generated traffic would vanish and the tree could not be rebuilt.
    checked = (SHOWN_ATTRIBUTES | {"url.path", "url.full", "http.target", "http.url"}) - {"db.statement"}
    texts = [name, status_message, *(f"{k}={v}" for k, v in attributes.items() if k in checked)]
    texts += [f"{k}={v}" for e in events for k, v in e.items() if k != "exception.stacktrace"]
    if any(mentions_denied(t) for t in texts):
        return "marker"
    return None


def project_attributes(attributes: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k in sorted(attributes):
        v = attributes[k]
        if k in SHOWN_ATTRIBUTES:
            sv = scrub(v, 64)
            if not mentions_denied(sv):
                out[k] = sv
        elif k in HOST_ATTRIBUTES and (h := _host(v)) is not None:
            out[k] = h
    stmt = attributes.get("db.statement")
    if stmt:
        view = _sql_view(stmt)
        out["db.statement_kind"] = view["statement_kind"]
        if view["tables"]:
            out["db.tables"] = ",".join(view["tables"])
        out["db.statement_fingerprint"] = view["statement_fingerprint"]
    return out


def project_events(events: tuple[dict[str, str], ...]) -> list[dict[str, str]]:
    out = []
    for e in events[:5]:
        row = {"name": scrub(e.get("name", ""), 40)}
        if "exception.type" in e:
            row["exception.type"] = scrub(e["exception.type"], 80)
        if "exception.message" in e:
            row["exception.message"] = scrub(e["exception.message"], TEXT_MAX)
        out.append(row)
    return out


def project_span(service: str, name: str, kind: str, status: str, status_message: str,
                 attributes: dict[str, str], events: tuple[dict[str, str], ...] = ()) -> dict[str, Any] | None:
    """The guarded view of one span's descriptive fields (timing is added by the caller), or None if denied."""
    if span_denied(service, name, attributes, events, status_message) is not None:
        return None
    view: dict[str, Any] = {"service": service, "name": scrub(name, 120), "kind": kind, "status": status}
    if status_message:
        view["status_message"] = scrub(status_message, TEXT_MAX)
    attrs = project_attributes(attributes)
    if attrs:
        view["attributes"] = attrs
    ev = project_events(events)
    if ev:
        view["events"] = ev
    return view


def group_value(key: str, value: str) -> str:
    """A group-by label value as shown (host-like / free values masked, unsafe values collapsed)."""
    v = scrub(value, 64)
    if key == "service" and v not in APP_SERVICES:
        return "_other"
    if mentions_denied(v) or PG_SLEEP.search(v):
        return "_filtered"
    return v
