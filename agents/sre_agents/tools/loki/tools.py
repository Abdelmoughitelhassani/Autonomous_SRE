"""The Loki tools an agent can be granted (``Permission.LOGS_READ``).  Arguments are typed; LogQL is never accepted.

Every tool reads through ``ctx.require_loki().collector`` (catalogue + guard), records ``LogEvidence`` in the
common ledger and returns a compact view; the view is checked by ``guard.assert_clean`` before it is returned.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from ...contracts.agent import Permission
from ...contracts.common import Strict
from ...contracts.evidence import LogCount, LogEvidence
from ...topology import APP_SERVICES, ServiceName
from ..base import Tool, ToolContext, ToolOutput
from .changes import changes_view
from .guard import DENIED_EVENT, LogQueryDenied, assert_clean
from .persistence import DEFAULT_THRESHOLDS, candidates_view
from .stats import MIN_ABS_LR, MIN_COUNT, P_MAX, SMOOTHING, binom_two_sided_half, contrast  # noqa: F401

MAX_SIGNATURES_SHOWN = 25
_SERVICE_SELECTOR = re.compile(r'service_name="([a-z-]+)"')
EVENT_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
QUALIFIER_PATTERN = r"^[A-Za-z0-9_.:-]{1,64}$"

# Contrast rules: ``stats`` (re-exported here: ``tools.contrast`` is the historical import path).


class SignaturesArgs(Strict):
    service: ServiceName | None = Field(default=None, description="One service, or every application service.")


class SignatureArgs(Strict):
    service: ServiceName
    event: str = Field(pattern=EVENT_PATTERN, description="Event name as listed by get_log_signatures.")
    level: str | None = Field(default=None, pattern=r"^[A-Z]{3,10}$")
    status: str | None = Field(default=None, pattern=QUALIFIER_PATTERN, description="HTTP status (http_request).")
    code: str | None = Field(default=None, pattern=QUALIFIER_PATTERN)
    target: str | None = Field(default=None, pattern=QUALIFIER_PATTERN)
    error_type: str | None = Field(default=None, pattern=QUALIFIER_PATTERN)

    def qualifiers(self) -> dict[str, str]:
        return {k: v for k, v in (("status", self.status), ("code", self.code), ("target", self.target),
                                  ("error_type", self.error_type)) if v is not None}


class RequestArgs(Strict):
    request_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class TraceArgs(Strict):
    trace_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class NoArgs(Strict):
    pass


def _window(ctx: ToolContext) -> dict[str, str]:
    return {"start": ctx.window.start.isoformat(), "end": ctx.window.end.isoformat()}


def _base(ev: LogEvidence) -> dict[str, Any]:
    out: dict[str, Any] = {"evidence_id": ev.evidence_id, "query": ev.query_id, "status": ev.status}
    if ev.truncated:
        out["truncated"] = True
    if ev.error:
        out["error"] = ev.error
    return out


def _lines(ev: LogEvidence) -> dict[str, Any]:
    """Line totals; null for a failed query (its 0 is not an observation of the logs)."""
    if ev.status == "error":
        return {"incident_lines": None, "baseline_lines": None}
    return {"incident_lines": ev.entries, "baseline_lines": ev.baseline_entries}


CONTRAST_KEYS = ("incident", "baseline", "change", "log2_ratio", "p")


def contrast_row(c: LogCount) -> dict[str, Any]:
    """The counts of one row and their contrast class, computed by the system (``stats.contrast``) - the single
    rendering shared by the overview signatures and the database groups.  The model copies, never derives."""
    cls, lr, p = contrast(c.incident_count, c.baseline_count or 0)
    return {"incident": c.incident_count, "baseline": c.baseline_count, "change": cls, "log2_ratio": lr,
            "p": float(f"{p:.2g}")}


def compact_signatures(ev: LogEvidence) -> dict[str, Any]:
    rows = [{**c.labels, **contrast_row(c)} for c in ev.counts]
    order = {"NEW": 0, "UP": 1, "GONE": 2, "DOWN": 3, "none": 4}
    rows.sort(key=lambda r: (order[r["change"]], r["p"], -r["incident"]))
    out = {**_base(ev), **_lines(ev),
           "signatures": rows[:MAX_SIGNATURES_SHOWN]}
    if len(rows) > MAX_SIGNATURES_SHOWN:
        out["more_signatures_not_shown"] = len(rows) - MAX_SIGNATURES_SHOWN
    return out


def compact_samples(ev: LogEvidence) -> dict[str, Any]:
    return {**_base(ev), "entries": [{"timestamp": s.timestamp.isoformat(), **s.labels, **s.fields}
                                     for s in ev.samples]}


def compact_timeline(ev: LogEvidence) -> dict[str, Any]:
    return {**_base(ev), **_lines(ev),
            "buckets": [[b.start.isoformat(), b.segment[0], b.count] for b in ev.timeline if b.count]}


def compact_database(ev: LogEvidence) -> dict[str, Any]:
    # "labels" = the descriptive keys to copy as an observation's labels, kept apart from the numbers (11-25 full-b
    # W02: with flat rows the model copied duration_ms_max into labels -> schema error on the whole submission)
    rows = [{"labels": dict(c.labels), **c.stats, **contrast_row(c)} for c in ev.counts]
    out = {**_base(ev), **_lines(ev),
           "groups": rows[:MAX_SIGNATURES_SHOWN]}
    if len(rows) > MAX_SIGNATURES_SHOWN:
        out["more_groups_not_shown"] = len(rows) - MAX_SIGNATURES_SHOWN
    return out


def _deny_event(event: str) -> None:
    if DENIED_EVENT.match(event):
        raise LogQueryDenied(f"event '{event[:40]}' is not available")


ALREADY_RETURNED_NOTE = ("These records were already returned to you in this conversation (same query): their "
                         "content is unchanged and no new query was made. Reuse them.")


def _scope(ev: LogEvidence) -> dict[str, str]:
    m = _SERVICE_SELECTOR.search(ev.logql)
    return {"service": m.group(1)} if m and ev.query_id == "logs.signature_counts" else {}


def _known(ctx: ToolContext) -> set[str]:
    return {e.evidence_id for e in ctx.ledger.of_source("loki")}


def _output(ctx: ToolContext, header: dict[str, Any], pairs: list[tuple[LogEvidence, dict[str, Any]]],
            known_before: set[str], extra: Callable[[list[LogEvidence]], dict[str, Any]] | None = None) -> ToolOutput:
    """The tool's answer.  A record already returned in this attempt is answered by a short reference (the model
    has it); a failed one is always shown.  ``extra(evs)`` adds content computed on the records shown now."""
    loki = ctx.require_loki()
    fresh = [ev.status == "error" or ev.evidence_id not in loki.delivered for ev, _ in pairs]
    shown = [pair for pair, new in zip(pairs, fresh, strict=True) if new]
    again = [{"evidence_id": ev.evidence_id, "query": ev.query_id, "status": ev.status, **_scope(ev)}
             for (ev, _), new in zip(pairs, fresh, strict=True) if not new]
    content = dict(header)
    if shown:
        content["evidence"] = [view for _, view in shown]
        if extra is not None:
            content.update(extra([ev for ev, _ in shown]))
    if again:
        content["already_returned"] = again
        content["note"] = ALREADY_RETURNED_NOTE
    reused = [ev.evidence_id for ev, _ in shown if ev.status != "error" and ev.evidence_id in known_before]
    if reused:          # traceability: served from this investigation's ledger, not queried again
        content["reused_without_new_query"] = reused
    failed = [ev.evidence_id for ev, _ in pairs if ev.status == "error"]
    if failed:          # the call succeeded but these queries did not: say it where the model looks first
        content["failed_queries"] = failed
    assert_clean(content)
    loki.delivered.update(ev.evidence_id for ev, _ in pairs if ev.status != "error")
    return ToolOutput(content=content, evidence_ids=[ev.evidence_id for ev, _ in pairs])


class LokiTool(Tool):
    required_permission: ClassVar[Permission] = Permission.LOGS_READ


class LogSignaturesTool(LokiTool):
    name = "get_log_signatures"
    description = ("Log signatures (service | event | level + status/code/target/error_type) of the application "
                   "services: lines in the incident window vs the equal baseline before it, with a contrast class "
                   "(NEW, UP, GONE, DOWN, none). Descriptive only.")
    args_model = SignaturesArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        loki = ctx.require_loki()
        known = _known(ctx)
        services = [args.service] if args.service else list(APP_SERVICES)
        evs = [await loki.collector.signature_counts(service=s, window=ctx.window, ledger=ctx.ledger,
                                                     tool=self.name) for s in services]
        thresholds = loki.persistence or DEFAULT_THRESHOLDS
        header: dict[str, Any] = {"tool": self.name, "window": _window(ctx)}
        retry = [s for s, e in zip(services, evs, strict=True) if e.status == "error"]
        if retry and args.service is None:      # the only way to re-run a failed overview: once, per service
            header["retry_failed_overviews"] = [{"tool": self.name, "arguments": {"service": s}} for s in retry]
        return _output(ctx, header, [(e, compact_signatures(e)) for e in evs],
                       known, lambda shown: {**changes_view(shown),
                                             "persistent_candidates": candidates_view(shown, ctx.window, thresholds)})


class LogSignatureDetailTool(LokiTool):
    name = "get_log_signature_detail"
    description = ("One signature over time (buckets across baseline and incident) plus a few recent entries "
                   "(structured fields only).")
    args_model = SignatureArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        _deny_event(args.event)
        collector = ctx.require_loki().collector
        known = _known(ctx)
        common = dict(service=args.service, event=args.event, level=args.level, qualifiers=args.qualifiers(),
                      window=ctx.window, ledger=ctx.ledger, tool=self.name)
        timeline = await collector.signature_timeline(**common)
        samples = await collector.signature_samples(**common)
        sample_view = compact_samples(samples)
        sample_view["entries"] = sample_view["entries"][:3]
        return _output(ctx, {"tool": self.name, "window": _window(ctx)},
                       [(timeline, compact_timeline(timeline)), (samples, sample_view)], known)


class LogSamplesTool(LokiTool):
    name = "get_log_samples"
    description = "Most recent entries (up to 10) of one signature in the incident window, structured fields only."
    args_model = SignatureArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        _deny_event(args.event)
        known = _known(ctx)
        ev = await ctx.require_loki().collector.signature_samples(
            service=args.service, event=args.event, level=args.level, qualifiers=args.qualifiers(),
            window=ctx.window, ledger=ctx.ledger, tool=self.name)
        return _output(ctx, {"tool": self.name, "window": _window(ctx)}, [(ev, compact_samples(ev))], known)


class RequestLogsTool(LokiTool):
    name = "get_request_logs"
    description = ("Every application log entry of one request_id (as seen in other log entries), in time order, "
                   "with its trace_id / span_id when present.")
    args_model = RequestArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        known = _known(ctx)
        ev = await ctx.require_loki().collector.correlated(request_id=args.request_id, window=ctx.window,
                                                          ledger=ctx.ledger, tool=self.name)
        view = compact_samples(ev)
        view["trace_ids"] = sorted({s.fields["trace_id"] for s in ev.samples if "trace_id" in s.fields})
        return _output(ctx, {"tool": self.name, "request_id": args.request_id}, [(ev, view)], known)


class TraceLogsTool(LokiTool):
    name = "get_trace_logs"
    description = ("Every application log entry of one trace_id, in time order, grouped by span_id: links log "
                   "events to the spans of a trace.")
    args_model = TraceArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        known = _known(ctx)
        ev = await ctx.require_loki().collector.correlated(trace_id=args.trace_id, window=ctx.window,
                                                          ledger=ctx.ledger, tool=self.name)
        view = compact_samples(ev)
        spans: dict[str, list[str]] = {}
        for s in ev.samples:
            if "span_id" in s.fields:
                spans.setdefault(s.fields["span_id"], []).append(f"{s.labels['service']}:{s.fields.get('event')}")
        view["spans"] = spans
        view["request_ids"] = sorted({s.fields["request_id"] for s in ev.samples if "request_id" in s.fields})
        return _output(ctx, {"tool": self.name, "trace_id": args.trace_id}, [(ev, view)], known)


class DatabaseLogsTool(LokiTool):
    name = "get_database_logs"
    description = ("PostgreSQL log summary, incident vs baseline: slow statements (>= 500 ms; kind, tables, "
                   "fingerprint and duration, never the SQL text), errors, lock waits, per client application. "
                   "Each group carries its 'labels' (copy them as is), its counts and its contrast class ('change': NEW / "
                   "UP / GONE / DOWN / none, computed by the system as in get_log_signatures).")
    args_model = NoArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        known = _known(ctx)
        ev = await ctx.require_loki().collector.database(window=ctx.window, ledger=ctx.ledger, tool=self.name)
        return _output(ctx, {"tool": self.name, "window": _window(ctx)}, [(ev, compact_database(ev))], known)


LOKI_TOOLS: tuple[type[Tool], ...] = (
    LogSignaturesTool, LogSignatureDetailTool, LogSamplesTool, RequestLogsTool, TraceLogsTool, DatabaseLogsTool,
)
