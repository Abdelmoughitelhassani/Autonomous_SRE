"""Dynamic Loki investigation tools (Logs v2).

The model chooses the service (or all application services), the period (the investigation window, the baseline,
or a sub-period), the structured filters (event, level, status, code, target, error_type), a literal keyword to
include or exclude, the grouping and the resolution.  The system never decides what is interesting: there is no
"changes to report", no suggested calls, no pre-computed candidate list in these tools.  It still computes the
statistics the model must not invent (counts per group, the NEW/UP/GONE/DOWN contrast of two periods) and the
validator recomputes them from the evidence.

Safety is the one of the catalogue tools, applied to model-built queries:

* queries are BUILT here from typed, pattern-checked arguments (the model never writes LogQL), then re-checked by
  ``guard.check_logql`` (allowlisted streams, equality filters on allowlisted labels, safe literals, no
  formatting stage, no denied component or injection marker anywhere in the query);
* counts go through ``filter_group_counts`` (stream allowlist, denied events, markers), entries through
  ``guard.filter_lines`` + projection (structured fields only, masked, bounded), and every answer through
  ``assert_clean``;
* periods stay within the baseline + investigation windows; a sub-period is compared with the equal-length
  period just before it, which must start inside the baseline.

Keyword filters match the raw line, so a count can reflect a field the projection never shows (e.g. an exception
text); entries are still projected.  Keywords cannot name denied components or injection artefacts.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from ...contracts.common import Strict, TimeWindow
from ...contracts.evidence import LogBucket, LogCount, LogEvidence
from ...topology import APP_SERVICES, ServiceName
from ..base import Tool, ToolContext, ToolError, ToolOutput
from . import catalog
from .changes import changes_view  # noqa: F401 - documented contrast: the overview v2 deliberately omits it
from .client import LokiError, Sample
from .guard import (
    APP_SELECTOR_REGEX,
    DENIED_EVENT,
    QUALIFIER_VALUE,
    SAFE_LITERAL,
    LogQueryDenied,
    assert_clean,
    check_logql,
    event_name,
    filter_lines,
    mentions_denied,
    normalise_text,
)
from .persistence import DEFAULT_THRESHOLDS, candidates_view
from .stats import contrast
from .tools import (
    EVENT_PATTERN,
    QUALIFIER_PATTERN,
    LokiTool,
    NoArgs,
    SignaturesArgs,
    _known,
    _output,
    _window,
    compact_samples,
    compact_signatures,
    contrast_row,
)

DYN_COUNTS = catalog.LogQueryTemplate("logs.dyn_counts", "Log lines per group chosen by the agent, focus vs reference "
                                      "period", "count", "")
DYN_TIMELINE = catalog.LogQueryTemplate("logs.dyn_timeline", "Log lines per time bucket for the agent's filters",
                                        "count_range", "")
DYN_SEARCH = catalog.LogQueryTemplate("logs.dyn_search", "Log entries matching the agent's filters (projected)", "lines",
                                      "")
GROUPABLE = {"event": "event", "level": "level", "status": "status_code", "code": "code", "target": "target",
             "error_type": "error_type"}
OUT_KEY = {"service_name": "service", "event": "event", "level": "level", "status_code": "status", "code": "code",
           "target": "target", "error_type": "error_type"}
MAX_ROWS_SHOWN = 30
MAX_SEARCH_SHOWN = 20


class Filters(Strict):
    event: str | None = Field(default=None, pattern=EVENT_PATTERN)
    level: str | None = Field(default=None, pattern=r"^[A-Z]{3,10}$")
    status: str | None = Field(default=None, pattern=QUALIFIER_PATTERN, description="HTTP status code")
    code: str | None = Field(default=None, pattern=QUALIFIER_PATTERN)
    target: str | None = Field(default=None, pattern=QUALIFIER_PATTERN)
    error_type: str | None = Field(default=None, pattern=QUALIFIER_PATTERN)
    contains: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.: /-]{2,60}$",
                                 description="Keep lines containing this literal text (raw line, case-sensitive).")
    excludes: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.: /-]{2,60}$",
                                 description="Drop lines containing this literal text.")


class Period(Strict):
    start_offset_s: int | None = Field(
        default=None, ge=-3600, le=3600,
        description="Focus start, seconds from the investigation window start (negative = baseline). Default: the "
                    "investigation window compared with the baseline.")
    end_offset_s: int | None = Field(default=None, ge=-3600, le=3600)


class CountLogsArgs(Filters, Period):
    service: ServiceName | Literal["all"] = Field(description="One application service, or all of them.")
    group_by: list[Literal["event", "level", "status", "code", "target", "error_type"]] = Field(
        default_factory=lambda: ["event", "level"], max_length=4,  # type: ignore[arg-type]
        description="Grouping (the service is always part of the grouping).")
    purpose: str = Field(min_length=3, max_length=200, description="What this count should show.")


class TimelineArgs(Filters, Period):
    service: ServiceName | Literal["all"]
    step_s: int = Field(default=30, ge=10, le=600, description="Bucket size (resolution).")
    purpose: str = Field(min_length=3, max_length=200)


class SearchArgs(Filters, Period):
    service: ServiceName | Literal["all"]
    order: Literal["newest", "oldest"] = "newest"
    limit: int = Field(default=10, ge=1, le=MAX_SEARCH_SHOWN)
    purpose: str = Field(min_length=3, max_length=200)

    @model_validator(mode="after")
    def _narrow(self) -> SearchArgs:
        if not any((self.event, self.level, self.status, self.code, self.target, self.error_type, self.contains)):
            raise ValueError("search_logs needs at least one filter (event, level, status, code, target, error_type "
                             "or contains)")
        return self


# --- query building -----------------------------------------------------------------------------------------
def _literal(value: str) -> str:
    v = normalise_text(value)
    if not SAFE_LITERAL.fullmatch(v) or mentions_denied(v):
        raise LogQueryDenied(f"keyword not allowed: {value[:30]!r}")
    return v


def selector_and_pipeline(service: str, f: Filters) -> str:
    if service == "all":
        sel = f'{{service_name=~"{APP_SELECTOR_REGEX}"}}'
    elif service in APP_SERVICES:
        sel = f'{{service_name="{service}"}}'
    else:
        raise LogQueryDenied("service not allowed")
    if f.event is not None and DENIED_EVENT.match(f.event):
        raise LogQueryDenied(f"event '{f.event[:40]}' is not available")
    parts = []
    for name, label in (("event", "event"), ("level", "level"), ("status", "status_code"), ("code", "code"),
                        ("target", "target"), ("error_type", "error_type")):
        v = getattr(f, name)
        if v is not None:
            if not QUALIFIER_VALUE.match(v):
                raise LogQueryDenied(f"invalid {name}")
            parts.append(f' | {label}="{v}"')
    if f.contains:
        parts.append(f' |= "{_literal(f.contains)}"')
    if f.excludes:
        parts.append(f' != "{_literal(f.excludes)}"')
    return sel + "".join(parts)


def periods(ctx: ToolContext, p: Period) -> tuple[TimeWindow, TimeWindow | None]:
    w = ctx.window
    if p.start_offset_s is None and p.end_offset_s is None:
        return w, w.baseline()
    dur = int(w.duration_s)
    lo = p.start_offset_s if p.start_offset_s is not None else 0
    hi = p.end_offset_s if p.end_offset_s is not None else dur
    if hi <= lo:
        raise ToolError("end_offset_s must be greater than start_offset_s")
    if lo < -dur or hi > dur:
        raise ToolError(f"the focus period must stay within the baseline + investigation periods ({-dur}..{dur} s)")
    if hi - lo < 30:
        raise ToolError("the focus period must last at least 30 s")
    focus = TimeWindow(start=w.start + timedelta(seconds=lo), end=w.start + timedelta(seconds=hi))
    ref_start = focus.start - (focus.end - focus.start)
    return focus, (TimeWindow(start=ref_start, end=focus.start) if ref_start >= w.baseline().start else None)


def filter_group_counts(samples: list[Sample]) -> tuple[dict[str, tuple[dict[str, str], float]], int]:
    """Grouped count series -> ``{key: (labels, value)}``; drops denied streams, events and markers."""
    out: dict[str, tuple[dict[str, str], float]] = {}
    dropped = 0
    for s in samples:
        labels = s.labels
        if labels.get("service_name", "") not in APP_SERVICES or any(
                mentions_denied(f"{k}={v}") for k, v in labels.items()):
            dropped += 1
            continue
        if "event" in labels and DENIED_EVENT.match(normalise_text(labels["event"])):
            dropped += 1
            continue
        row: dict[str, str] = {}
        for k, v in labels.items():
            if k not in OUT_KEY:
                continue
            if k == "event":
                row["event"] = event_name(v)
            elif k == "level":
                row["level"] = (v or "unknown").upper()[:16] if QUALIFIER_VALUE.match((v or "unknown").upper()[:16]) \
                    else "_other"
            elif k == "service_name":
                row["service"] = v
            else:
                row[OUT_KEY[k]] = v if QUALIFIER_VALUE.match(v or "") else "_other"
        key = "|".join(f"{k}={v}" for k, v in sorted(row.items()))
        value = s.values[-1][1] if s.values else 0.0
        prev = out.get(key)
        out[key] = (row, (prev[1] if prev else 0.0) + value)
    return out, dropped


def _record(collector, ledger, *, t, tool, logql, window, started, guarded, responses, **fields) -> LogEvidence:
    return collector._record(ledger, t=t, tool=tool, logql=logql, window=window, started=started, guarded=guarded,
                             responses=responses, **fields)


def _period_view(focus: TimeWindow, ref: TimeWindow | None, origin: datetime) -> dict[str, Any]:
    return {"focus": {"start": focus.start.isoformat(), "end": focus.end.isoformat(),
                      "offsets_s": [int((focus.start - origin).total_seconds()), int((focus.end - origin).total_seconds())]},
            "reference": None if ref is None else {"start": ref.start.isoformat(), "end": ref.end.isoformat()}}


# --- tools --------------------------------------------------------------------------------------------------
class CountLogsTool(LokiTool):
    name = "count_logs"
    description = ("Count log lines of one service (or all) for the filters, keyword and grouping YOU choose, in a "
                   "focus period compared with the equal period before it. Each row: counts and the contrast class "
                   "(NEW / UP / GONE / DOWN / none) computed by the system. Evidence you can cite.")
    args_model = CountLogsArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        a: CountLogsArgs = args             # type: ignore[assignment]
        loki = ctx.require_loki()
        collector = loki.collector
        known = _known(ctx)
        focus, ref = periods(ctx, a)
        groups = ["service_name", *dict.fromkeys(GROUPABLE[g] for g in a.group_by)]
        inner = selector_and_pipeline(a.service, a)
        rng = int(focus.duration_s)
        logql = f"sum by ({', '.join(groups)}) (count_over_time({inner} [{rng}s]))"
        check_logql(logql)
        if (hit := collector._reuse(ctx.ledger, DYN_COUNTS, logql, focus)) is not None:
            ev = hit
        else:
            started = time.perf_counter()
            try:
                inc, raw_i = await collector._client.query_count(logql, focus.end)
                bas, raw_b = (await collector._client.query_count(logql, ref.end)) if ref else ([], b"")
            except LokiError as exc:
                ev = collector._error(ctx.ledger, t=DYN_COUNTS, tool=self.name, logql=logql, window=focus,
                                      started=started, exc=exc)
            else:
                inc_g, drop_i = filter_group_counts(inc)
                bas_g, drop_b = filter_group_counts(bas)
                keys = sorted(set(inc_g) | set(bas_g),
                              key=lambda k: (-(inc_g.get(k, (None, 0))[1] + bas_g.get(k, (None, 0))[1]), k))
                counts = [LogCount(labels=(inc_g.get(k) or bas_g[k])[0], incident_count=int(inc_g.get(k, (None, 0.0))[1]),
                                   baseline_count=int(bas_g.get(k, (None, 0.0))[1]) if ref else None)
                          for k in keys[:100]]
                ev = _record(collector, ctx.ledger, t=DYN_COUNTS, tool=self.name, logql=logql, window=focus,
                             started=started, guarded={"counts": [c.model_dump() for c in counts]},
                             responses=[raw_i, raw_b], baseline_window=ref, status="ok" if counts else "empty",
                             counts=counts, entries=sum(c.incident_count for c in counts),
                             baseline_entries=sum(c.baseline_count or 0 for c in counts) if ref else None,
                             filtered_entries=drop_i + drop_b, truncated=len(keys) > 100)
        rows = [{**c.labels, **(contrast_row(c) if c.baseline_count is not None else
                                {"incident": c.incident_count, "baseline": None, "change": None})} for c in ev.counts]
        order = {"NEW": 0, "UP": 1, "GONE": 2, "DOWN": 3, "none": 4, None: 5}
        rows.sort(key=lambda r: (order[r["change"]], -r["incident"]))
        view = {"evidence_id": ev.evidence_id, "query": ev.query_id, "status": ev.status, "purpose": a.purpose,
                **_period_view(focus, ref, ctx.window.start), "logql": logql,
                "incident_lines": ev.entries if ev.status != "error" else None,
                "baseline_lines": ev.baseline_entries if ev.status != "error" else None,
                "rows": rows[:MAX_ROWS_SHOWN]}
        if len(rows) > MAX_ROWS_SHOWN:
            view["more_rows_not_shown"] = len(rows) - MAX_ROWS_SHOWN
        if ev.error:
            view["error"] = ev.error
        return _output(ctx, {"tool": self.name, "window": _window(ctx)}, [(ev, view)], known)


class LogTimelineTool(LokiTool):
    name = "log_timeline"
    description = ("Lines per time bucket (resolution YOU choose) for your filters/keyword, over the reference and focus "
                   "periods: when something starts, peaks or stops, and in which order across services.")
    args_model = TimelineArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        a: TimelineArgs = args              # type: ignore[assignment]
        collector = ctx.require_loki().collector
        known = _known(ctx)
        focus, ref = periods(ctx, a)
        start = ref.start if ref else focus.start
        if (focus.end - start).total_seconds() / a.step_s > 400:
            raise ToolError("too many buckets: increase step_s")
        inner = selector_and_pipeline(a.service, a)
        grouping = "service_name" if a.service == "all" else "level"
        logql = f"sum by ({grouping}) (count_over_time({inner} [{a.step_s}s]))"
        check_logql(logql)
        per_service: dict[str, dict[float, float]] | None = None
        if (hit := collector._reuse(ctx.ledger, DYN_TIMELINE, logql, focus)) is not None:
            ev = hit
        else:
            started = time.perf_counter()
            try:
                series, raw = await collector._client.query_count_range(
                    logql, start + timedelta(seconds=a.step_s), focus.end, a.step_s)
            except LokiError as exc:
                ev = collector._error(ctx.ledger, t=DYN_TIMELINE, tool=self.name, logql=logql, window=focus,
                                      started=started, exc=exc)
            else:
                per_bucket: dict[float, float] = defaultdict(float)
                per_service = defaultdict(lambda: defaultdict(float))
                for s in series:
                    svc = s.labels.get("service_name", a.service)
                    if svc not in APP_SERVICES or any(mentions_denied(f"{k}={v}") for k, v in s.labels.items()):
                        continue                    # guard: allowlisted streams only, no marker
                    for ts, v in s.values:
                        per_bucket[ts] += v
                        per_service[svc][ts] += v
                timeline = []
                for ts in sorted(per_bucket):
                    b0 = datetime.fromtimestamp(ts - a.step_s, UTC)
                    timeline.append(LogBucket(start=b0, segment="incident" if b0 >= focus.start else "baseline",
                                              count=int(per_bucket[ts])))
                timeline = timeline[-400:]
                inc_n = sum(b.count for b in timeline if b.segment == "incident")
                bas_n = sum(b.count for b in timeline if b.segment == "baseline")
                ev = _record(collector, ctx.ledger, t=DYN_TIMELINE, tool=self.name, logql=logql, window=focus,
                             started=started, guarded={"step_s": a.step_s,
                                                       "timeline": [b.model_dump(mode="json") for b in timeline]},
                             responses=[raw], baseline_window=ref, status="ok" if inc_n + bas_n else "empty",
                             timeline=timeline, entries=inc_n, baseline_entries=bas_n if ref else None)
        origin = ctx.window.start
        view: dict[str, Any] = {
            "evidence_id": ev.evidence_id, "query": ev.query_id, "status": ev.status, "purpose": a.purpose,
            **_period_view(focus, ref, origin), "step_s": a.step_s, "logql": logql,
            "incident_lines": ev.entries if ev.status != "error" else None,
            "baseline_lines": ev.baseline_entries if ev.status != "error" else None,
            "buckets": [[int((b.start - origin).total_seconds()), b.segment, b.count] for b in ev.timeline if b.count],
            "bucket_format": "[offset_s from the investigation window start, segment, lines]"}
        if per_service and a.service == "all":
            view["first_bucket_per_service"] = {
                svc: int((datetime.fromtimestamp(min(t for t, v in pts.items() if v) - a.step_s, UTC) - origin)
                         .total_seconds()) for svc, pts in per_service.items() if any(pts.values())}
        if ev.error:
            view["error"] = ev.error
        return _output(ctx, {"tool": self.name, "window": _window(ctx)}, [(ev, view)], known)


class SearchLogsTool(LokiTool):
    name = "search_logs"
    description = ("Log entries (structured fields only, masked) matching your filters/keyword in a period: read what "
                   "the failing requests say, find request_ids / trace_ids to follow. At least one filter.")
    args_model = SearchArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        a: SearchArgs = args                # type: ignore[assignment]
        collector = ctx.require_loki().collector
        known = _known(ctx)
        focus, _ = periods(ctx, a)
        logql = selector_and_pipeline(a.service, a)
        check_logql(logql)
        ev = await collector._lines(DYN_SEARCH, logql, start=focus.start, end=focus.end, window=focus,
                                    ledger=ctx.ledger, tool=self.name, keep=a.limit,
                                    direction="forward" if a.order == "oldest" else "backward")
        view = compact_samples(ev)
        view.update({"purpose": a.purpose, **_period_view(focus, None, ctx.window.start), "logql": logql,
                     "matched_lines": ev.entries})
        return _output(ctx, {"tool": self.name, "window": _window(ctx)}, [(ev, view)], known)


class LogOverviewTool(LokiTool):
    """The signature overview WITHOUT the deterministic hints of v1 (no changes_to_report, no suggested_calls)."""

    name = "get_log_overview"
    description = ("Optional overview: log signatures (service | event | level + qualifiers) of the application services, "
                   "investigation window vs baseline, with the contrast class of every row and the persistent "
                   "candidates (problems present in both windows). Nothing is pre-selected for you.")
    args_model = SignaturesArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        assert isinstance(args, SignaturesArgs)
        loki = ctx.require_loki()
        known = _known(ctx)
        services = [args.service] if args.service else list(APP_SERVICES)
        evs = [await loki.collector.signature_counts(service=s, window=ctx.window, ledger=ctx.ledger,
                                                     tool=self.name) for s in services]
        thresholds = loki.persistence or DEFAULT_THRESHOLDS
        return _output(ctx, {"tool": self.name, "window": _window(ctx)},
                       [(e, compact_signatures(e)) for e in evs], known,
                       lambda shown: {"persistent_candidates": candidates_view(shown, ctx.window, thresholds)})


DYNAMIC_LOKI_TOOLS: tuple[type[Tool], ...] = (CountLogsTool, LogTimelineTool, SearchLogsTool, LogOverviewTool)
__all__ = ["DYNAMIC_LOKI_TOOLS", "NoArgs", "assert_clean", "contrast", "filter_lines", "math"]
