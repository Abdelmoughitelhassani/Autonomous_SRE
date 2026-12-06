"""Query and result guard: the ground-truth plane never reaches an agent.

Three independent layers (any one of them is enough to stop a leak):

1. **AST check** - every query, even one rendered from our own catalogue, is
   parsed by Prometheus itself (``/api/v1/parse_query``) and walked: each
   selector must use an allowlisted metric name, ``__name__`` regexes and
   label-rewriting functions are refused, and a matcher on an identity label
   (``job``, ``service``...) may not select a denied component.
2. **Result filter** - any returned series whose metric name is denied or whose
   label values mention a denied component is dropped (and counted).
3. **Limits** - window, resolution, number of series.

Denied (see ``docs/incident-simulator.md`` §1.2 and §8): the simulator's own
series, the per-service ``fault_injection_active`` gauge, the traffic
generator (its ``traffic_load_multiplier`` gives away the traffic scenario)
and this orchestrator's own metrics.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from typing import Any

DENIED_METRIC_PREFIXES = ("fault_injection", "incident_", "traffic_", "sre_agent_", "sre_investigation")
DENIED_COMPONENTS = ("incident-simulator", "traffic-generator", "agent-orchestrator")
IDENTITY_LABELS = frozenset({"job", "service", "container_name", "instance", "service_name", "exported_job",
                             "client", "server", "target"})
FORBIDDEN_FUNCTIONS = frozenset({"label_replace", "label_join"})


DenialKind = str   # "security" | "syntax" | "unknown_metric" | "limit"
RECOVERABLE_DENIALS = frozenset({"syntax", "unknown_metric", "limit"})


class QueryDenied(Exception):
    """A query (or a result) touched something an agent must not see.

    ``kind`` (Metrics v3.2, 2026-12-05) classifies the refusal WITHOUT changing it (same message, same refusal):
    ``security`` (default: a denied metric / component, a label-rewriting function, a name regex... - anything
    that could reach data an agent must not see), ``syntax`` (Prometheus could not parse the text),
    ``unknown_metric`` (a metric outside the curated allowlist that is NOT a denied one) and ``limit`` (offset / @,
    range or length limits).  Only the profiles that opt in treat the last three as recoverable formal errors.
    """

    def __init__(self, message: str, kind: DenialKind = "security") -> None:
        super().__init__(message)
        self.kind = kind


def text_mentions_denied(text: str) -> bool:
    """Conservative: does a query TEXT name a denied component or a denied metric prefix?"""
    return _mentions_denied(text) or re.search(
        r"(?<![a-zA-Z0-9_:])(" + "|".join(re.escape(p) for p in DENIED_METRIC_PREFIXES) + ")", text) is not None


_NAME_NOT_EQUAL = re.compile(r"__name__\s*(=~|!~|!=)")
_FORBIDDEN_CALL = re.compile(r"(?<![a-zA-Z0-9_:])(" + "|".join(sorted(FORBIDDEN_FUNCTIONS)) + r")\s*\(")
_IDENTITY_REGEX = re.compile(r"(?<![a-zA-Z0-9_])(" + "|".join(sorted(IDENTITY_LABELS)) +
                             r")\s*=~\s*(?:\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'|`([^`]*)`)")


def text_security_signal(text: str) -> bool:
    """Conservative classifier (2026-12-05) for a refusal raised BEFORE or WITHOUT the AST walk (limits, unparsable
    text, a non-allowlisted ``explore_metric`` argument): True when the text shows any sign that ``check_ast`` would
    refuse for SECURITY - a denied component or metric prefix, a non-'=' ``__name__`` matcher, a label-rewriting
    function, or an identity-label regex that may select a denied component.  Such a refusal is then ``security``
    (counted), never a recoverable one.  It only CLASSIFIES: it never allows anything."""
    if text_mentions_denied(text) or _NAME_NOT_EQUAL.search(text) or _FORBIDDEN_CALL.search(text):
        return True
    return any(_regex_reaches_denied(next(g for g in m.groups()[1:] if g is not None))
               for m in _IDENTITY_REGEX.finditer(text))


def is_denied_metric(name: str) -> bool:
    return name.startswith(DENIED_METRIC_PREFIXES)


def _mentions_denied(value: str) -> bool:
    return any(d in value for d in DENIED_COMPONENTS)


def _selectors(node: Any) -> Iterable[dict[str, Any]]:
    """Every vector/matrix selector in a parse_query AST (any depth)."""
    if isinstance(node, dict):
        if "matchers" in node:
            yield node
        for v in node.values():
            yield from _selectors(v)
    elif isinstance(node, list):
        for v in node:
            yield from _selectors(v)


def _functions(node: Any) -> Iterable[str]:
    if isinstance(node, dict):
        if node.get("type") == "call" and isinstance(node.get("func"), dict):
            yield str(node["func"].get("name", ""))
        for v in node.values():
            yield from _functions(v)
    elif isinstance(node, list):
        for v in node:
            yield from _functions(v)


def check_ast(ast: dict[str, Any], allowed_metrics: frozenset[str]) -> None:
    """Raise ``QueryDenied`` unless the parsed query only reads allowlisted, non-denied data.

    Two passes (2026-12-05): every SECURITY rule over every selector first, then the allowlist.  A query mixing an
    unknown metric with a denied selector is therefore refused as ``security``, never as a recoverable
    ``unknown_metric`` (the refusal itself, and every single-rule message, are unchanged)."""
    for fn in _functions(ast):
        if fn in FORBIDDEN_FUNCTIONS:
            raise QueryDenied(f"function '{fn}' is not allowed")
    selectors = list(_selectors(ast))
    if not selectors:
        raise QueryDenied("query has no metric selector")
    for sel in selectors:
        name = sel.get("name") or ""
        for m in sel.get("matchers") or []:
            label, op, value = m.get("name"), m.get("type"), str(m.get("value", ""))
            if label == "__name__":
                if op != "=":
                    raise QueryDenied("metric name matchers other than '=' are not allowed")
                name = name or value
            elif label in IDENTITY_LABELS:
                if op == "=" and _mentions_denied(value):
                    raise QueryDenied(f"selecting {label}='{value}' is not allowed")
                if op == "=~" and _regex_reaches_denied(value):
                    raise QueryDenied(f"regex on '{label}' may select a denied component")
        if not name:
            raise QueryDenied("selector without a metric name")
        if is_denied_metric(name):
            raise QueryDenied(f"metric '{name}' is not allowed")
    for sel in selectors:
        name = sel.get("name") or ""
        for m in sel.get("matchers") or []:
            if m.get("name") == "__name__":
                name = name or str(m.get("value", ""))
        if name not in allowed_metrics:
            raise QueryDenied(f"metric '{name}' is not in the catalogue allowlist", kind="unknown_metric")


def _regex_reaches_denied(pattern: str) -> bool:
    try:
        rx = re.compile(pattern)
    except re.error:
        return True
    # Prometheus regexes are fully anchored.
    return any(rx.fullmatch(d) or rx.fullmatch(f"{d}:8000") for d in DENIED_COMPONENTS)


def series_is_denied(labels: dict[str, str]) -> bool:
    if is_denied_metric(labels.get("__name__", "")):
        return True
    return any(_mentions_denied(str(v)) for v in labels.values())


def filter_series(result: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    kept = [r for r in result if not series_is_denied(r.get("metric", {}))]
    return kept, len(result) - len(kept)


def filter_alerts(alerts: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    kept = [a for a in alerts if not series_is_denied({**a.get("labels", {}), "__name__": ""})]
    return kept, len(alerts) - len(kept)


def choose_step(duration_s: float, min_step_s: int, max_points: int) -> int:
    return max(min_step_s, int(math.ceil(duration_s / max_points)))


# --- dynamic PromQL (Metrics v3: queries written by the model) ------------------------------------------------
# On top of the AST check (allowlisted metric names, identity labels, forbidden functions) and the result filter,
# a model-written query is bounded in text: no time-shift modifiers (``offset`` / ``@`` would read outside the
# investigation's periods), range and subquery windows of at most an hour, a bounded length.
MAX_DYNAMIC_PROMQL_CHARS = 600
MAX_RANGE_S = 3600
MIN_SUBQUERY_STEP_S = 15
_RANGE = re.compile(r"\[\s*([^\]:\s]*)\s*(?::\s*([^\]\s]*))?\s*\]")
_DURATION_PART = re.compile(r"(\d+)(ms|s|m|h|d|w|y)")
_UNIT_S = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}


def duration_s(text: str) -> float | None:
    """'1h30m' -> 5400.0; None when it is not a Prometheus duration."""
    text = text.strip()
    if not text or _DURATION_PART.sub("", text):
        return None
    return sum(int(n) * _UNIT_S[u] for n, u in _DURATION_PART.findall(text))


def check_dynamic_text(promql: str) -> None:
    """Raise ``QueryDenied`` for a model-written query that is too long, shifts time or reads too far back."""
    kind = "security" if text_security_signal(promql) else "limit"
    if not promql.strip():
        raise QueryDenied("empty query", kind="limit")  # nothing to read
    if len(promql) > MAX_DYNAMIC_PROMQL_CHARS:
        raise QueryDenied(f"query longer than {MAX_DYNAMIC_PROMQL_CHARS} characters", kind=kind)
    if re.search(r"\boffset\b", promql, re.IGNORECASE) or "@" in promql:
        raise QueryDenied("time modifiers (offset, @) are not allowed: use the tool's period arguments", kind=kind)
    for rng, step in _RANGE.findall(promql):
        d = duration_s(rng)
        if d is None:
            raise QueryDenied(f"range '[{rng[:20]}]' is not a duration", kind=kind)
        if d > MAX_RANGE_S:
            raise QueryDenied(f"range '[{rng}]' is longer than {MAX_RANGE_S // 60} minutes", kind=kind)
        if step:
            st = duration_s(step)
            if st is None or st < MIN_SUBQUERY_STEP_S:
                raise QueryDenied(f"subquery step must be a duration of at least {MIN_SUBQUERY_STEP_S}s", kind=kind)
