"""Dynamic Tempo investigation tools (``traces:read``).

The model chooses the service (or all application services), the period (the investigation window compared with
the baseline, or a sub-period compared with the equal period before it), the span filters (kind, status, name,
route, duration bounds, allowlisted attributes), the grouping, the traces to open and the size of the samples.
The system never decides what is interesting: no "suggested next call", no pre-selected suspect.  It computes the
numbers the model must not invent (counts, error counts, durations, contrasts, tree structure, self times) and the
validator recomputes them from the evidence.

* ``trace_stats``      - span counts / errors / durations per group, focus vs reference (TraceQL metrics).
* ``search_traces``    - traces matching the filters, with their matched spans (TraceQL search).
* ``get_trace``        - one trace: guarded span tree, depth, self time, critical path, cross-service calls.
* ``trace_dependencies`` - caller -> callee calls reconstructed from sampled traces, focus vs reference.
* ``trace_attribute_values`` - the distinct values an allowlisted attribute takes (discovery).

Safety: TraceQL is built here from typed arguments and re-checked by ``guard.check_traceql``; every span goes
through ``guard.project_span``; every answer through ``assert_clean`` (in the collector).
"""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, Field, model_validator

from ...contracts.agent import Permission
from ...contracts.common import Strict, TimeWindow
from ...contracts.evidence import DependencyEdge, SpanGroup, TraceEvidence, TraceSpanView
from ...topology import APP_SERVICES, ServiceName
from ..base import Tool, ToolContext, ToolError, ToolOutput
from ..loki.stats import contrast
from .analysis import build_tree, critical_path, edges, service_summary
from .client import TempoError, norm_trace_id
from .guard import (
    FILTER_ATTRIBUTES,
    GROUP_KEYS,
    SPAN_KINDS,
    TraceQueryDenied,
    check_traceql,
    group_value,
    project_span,
    safe_value,
)

STEP_S = 15
MAX_ROWS_SHOWN = 30
ALREADY_RETURNED_NOTE = ("these records were already returned to you in this attempt (identical query and period): "
                         "use their earlier content; nothing was queried again")
FilterKey = Literal[tuple(FILTER_ATTRIBUTES)]           # type: ignore[valid-type]
GroupKey = Literal[tuple(GROUP_KEYS)]                   # type: ignore[valid-type]
SAFE = r"^[A-Za-z0-9_.:/{} -]{1,80}$"


# --- arguments -------------------------------------------------------------------------------------------------
class AttributeFilter(Strict):
    key: FilterKey
    op: Literal["=", "!="] = "="
    value: str = Field(pattern=SAFE)


class Period(Strict):
    start_offset_s: int | None = Field(
        default=None, ge=-3600, le=3600,
        description="Focus start, seconds from the investigation window start (negative = inside the baseline). "
                    "Default: the whole investigation window compared with the baseline.")
    end_offset_s: int | None = Field(default=None, ge=-3600, le=3600)


class SpanFilters(Strict):
    service: ServiceName | Literal["all"] = Field(description="Spans of one application service, or of all of them.")
    kind: Literal["server", "client", "internal", "producer", "consumer"] | None = None
    status: Literal["error", "ok", "unset"] | None = Field(default=None, description="Span status (error = failed).")
    name: str | None = Field(default=None, pattern=SAFE, description="Exact span name, e.g. 'POST /orders'.")
    route: str | None = Field(default=None, pattern=SAFE, description="Exact http.route, e.g. '/orders/{order_id}'.")
    min_duration_ms: int | None = Field(default=None, ge=0, le=600_000)
    max_duration_ms: int | None = Field(default=None, ge=1, le=600_000)
    attributes: list[AttributeFilter] = Field(default_factory=list, max_length=3)


class TraceStatsArgs(SpanFilters, Period):
    group_by: list[GroupKey] = Field(default_factory=lambda: ["service", "name"], min_length=1,  # type: ignore[arg-type]
                                     max_length=3, description="Grouping of the rows (at most 3 keys).")
    purpose: str = Field(min_length=3, max_length=200, description="What these statistics should show.")


class SearchTracesArgs(SpanFilters, Period):
    limit: int = Field(default=10, ge=1, le=20, description="Traces to return (Tempo returns a sample).")
    purpose: str = Field(min_length=3, max_length=200)


class GetTraceArgs(Strict):
    trace_id: str = Field(pattern=r"^[0-9a-f]{16,32}$", description="A trace id seen in a tool result or a lead.")
    max_spans: int = Field(default=80, ge=10, le=150, description="Spans of the tree to show (critical path first).")
    purpose: str = Field(min_length=3, max_length=200)


class DependenciesArgs(SpanFilters, Period):
    sample: int = Field(default=8, ge=2, le=15, description="Traces read per period (focus and reference).")
    purpose: str = Field(min_length=3, max_length=200)


class AttributeValuesArgs(SpanFilters, Period):
    attribute: Literal[tuple([*FILTER_ATTRIBUTES, "name"])] = Field(  # type: ignore[valid-type]
        description="The attribute whose distinct values to list.")
    purpose: str = Field(min_length=3, max_length=200)

    @model_validator(mode="after")
    def _not_filtered(self) -> AttributeValuesArgs:
        if any(a.key == self.attribute for a in self.attributes):
            raise ValueError("listing the values of an attribute you also filter on is pointless")
        return self


# --- helpers ---------------------------------------------------------------------------------------------------
def periods(ctx: ToolContext, p: Period) -> tuple[TimeWindow, TimeWindow | None]:
    """(focus, reference).  Default: the investigation window vs its baseline.  A sub-period is compared with the
    equal-length period just before it, which must start inside the baseline (else no reference)."""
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
    if hi - lo < 60:
        raise ToolError("the focus period must last at least 60 s")
    focus = TimeWindow(start=w.start + timedelta(seconds=lo), end=w.start + timedelta(seconds=hi))
    ref_start = focus.start - (focus.end - focus.start)
    return focus, (TimeWindow(start=ref_start, end=focus.start) if ref_start >= w.baseline().start else None)


def selector(f: SpanFilters, *, extra: list[str] | None = None) -> str:
    conds: list[str] = []
    if f.service != "all":
        if f.service not in APP_SERVICES:
            raise TraceQueryDenied("service not allowed")
        conds.append(f'resource.service.name = "{f.service}"')
    if f.kind:
        conds.append(f"kind = {f.kind}")
    if f.status:
        conds.append(f"status = {f.status}")
    if f.name:
        conds.append(f'name = "{safe_value(f.name)}"')
    if f.route:
        conds.append(f'span.http.route = "{safe_value(f.route)}"')
    if f.min_duration_ms is not None:
        conds.append(f"duration >= {f.min_duration_ms}ms")
    if f.max_duration_ms is not None:
        conds.append(f"duration <= {f.max_duration_ms}ms")
    for a in f.attributes:
        tql, kind = FILTER_ATTRIBUTES[a.key]
        if kind == "int":
            if not a.value.isdigit():
                raise ToolError(f"{a.key} takes an integer value")
            conds.append(f"{tql} {a.op} {int(a.value)}")
        else:
            conds.append(f'{tql} {a.op} "{safe_value(a.value)}"')
    conds += extra or []
    return "{ " + " && ".join(conds) + " }" if conds else "{ }"


def _offset(t: datetime, origin: datetime) -> int:
    return int((t - origin).total_seconds())


def _period_view(focus: TimeWindow, ref: TimeWindow | None, origin: datetime) -> dict[str, Any]:
    return {"focus": {"start": focus.start.isoformat(), "end": focus.end.isoformat(),
                      "offsets_s": [_offset(focus.start, origin), _offset(focus.end, origin)]},
            "reference": None if ref is None else {"start": ref.start.isoformat(), "end": ref.end.isoformat()}}


def _known(ctx: ToolContext) -> set[str]:
    return {e.evidence_id for e in ctx.ledger.of_source("tempo")}


def _output(ctx: ToolContext, tool: str, ev: TraceEvidence, view: dict[str, Any], known_before: set[str]) -> ToolOutput:
    """The answer: the record's view the first time in this attempt, a short reference afterwards."""
    tempo = ctx.require_tempo()
    content: dict[str, Any] = {"tool": tool, "window": {"start": ctx.window.start.isoformat(),
                                                        "end": ctx.window.end.isoformat()}}
    if ev.status != "error" and ev.evidence_id in tempo.delivered:
        content["already_returned"] = [{"evidence_id": ev.evidence_id, "query": ev.query_id, "status": ev.status}]
        content["note"] = ALREADY_RETURNED_NOTE
        return ToolOutput(content=content, evidence_ids=[ev.evidence_id])
    tempo.delivered.add(ev.evidence_id)
    content["evidence"] = [view]
    if ev.status != "error" and ev.evidence_id in known_before:
        content["reused_without_new_query"] = [ev.evidence_id]
    if ev.status == "error":
        content["failed_queries"] = [ev.evidence_id]
    return ToolOutput(content=content, evidence_ids=[ev.evidence_id])


def _base_view(ev: TraceEvidence) -> dict[str, Any]:
    v: dict[str, Any] = {"evidence_id": ev.evidence_id, "query": ev.query_id, "status": ev.status,
                         "traceql": ev.traceql}
    if ev.error:
        v["error"] = ev.error
    if ev.truncated:
        v["truncated"] = True
    if ev.filtered_spans:
        v["filtered_spans"] = ev.filtered_spans
    return v


def _r(x: float | None, nd: int = 3) -> float | None:
    return None if x is None else round(x, nd)


def _quantile_le(hist: dict[float, float], q: float) -> float | None:
    """Upper bound (ms) of the histogram bucket holding quantile q (Tempo buckets: powers of two, seconds)."""
    total = sum(hist.values())
    if total <= 0:
        return None
    acc = 0.0
    for b in sorted(hist):
        acc += hist[b]
        if acc >= q * total:
            return round(b * 1000.0, 3)
    return round(max(hist) * 1000.0, 3)


TQL_TO_KEY = {v: k for k, v in GROUP_KEYS.items()}


def _group_labels(labels: dict[str, str], keys: list[str]) -> dict[str, str]:
    out = {}
    for tql_name, value in labels.items():
        k = TQL_TO_KEY.get(tql_name) or TQL_TO_KEY.get(tql_name.split(".", 1)[-1] if tql_name.startswith("span.")
                                                      else tql_name)
        if k is None:
            # Tempo labels attributes by their scoped name ("span.http.route"), intrinsics bare ("status")
            k = next((key for key, t in GROUP_KEYS.items() if t.endswith(tql_name)), None)
        if k in keys:
            out[k] = group_value(k, value)
    for k in keys:
        out.setdefault(k, "_none")
    return out


class TempoTool(Tool):
    required_permission: ClassVar[Permission] = Permission.TRACES_READ


# --- trace_stats -----------------------------------------------------------------------------------------------
class TraceStatsTool(TempoTool):
    name = "trace_stats"
    description = ("Span statistics for the filters and grouping YOU choose (service, kind, status, name, route, "
                   "duration, attributes), focus period vs the equal reference period before it: spans, error spans, "
                   "avg / max duration (exact), p50 / p95 (upper bound of a x2 histogram bucket), and the contrast "
                   "class of counts and errors (NEW / UP / GONE / DOWN / none) computed by the system. Evidence you "
                   "can cite.")
    args_model = TraceStatsArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        a: TraceStatsArgs = args                          # type: ignore[assignment]
        tempo = ctx.require_tempo()
        known = _known(ctx)
        focus, ref = periods(ctx, a)
        keys = list(dict.fromkeys(a.group_by))
        by = ", ".join(GROUP_KEYS[k] for k in keys)
        sel = selector(a)
        q_count = f"{sel} | count_over_time() by ({by})"
        # error spans: the count itself when the filter is status=error; a second query when no status is set;
        # none when the filter excludes errors (status ok / unset)
        sel_err = selector(a, extra=["status = error"]) if a.status is None else None
        queries = {"count": q_count, "sum": f"{sel} | sum_over_time(duration) by ({by})",
                   "max": f"{sel} | max_over_time(duration) by ({by})",
                   "hist": f"{sel} | histogram_over_time(duration) by ({by})"}
        if sel_err is not None:
            queries["err"] = f"{sel_err} | count_over_time() by ({by})"
        for q in queries.values():
            check_traceql(q)
        if (hit := tempo.collector.reuse(ctx.ledger, "traces.stats", q_count, focus)) is not None:
            ev = hit
        else:
            ev = await self._query(tempo.collector, ctx, queries, keys, focus, ref, a.status == "error")
        return _output(ctx, self.name, ev, self._view(ev, ctx, focus, ref, keys), known)

    async def _query(self, collector, ctx: ToolContext, queries: dict[str, str], keys: list[str],
                     focus: TimeWindow, ref: TimeWindow | None, all_errors: bool) -> TraceEvidence:
        start = ref.start if ref else focus.start
        started = time.perf_counter()
        try:
            results = {}
            for name, q in queries.items():
                results[name] = await collector.client.metrics(q, start, focus.end, STEP_S)
        except TempoError as exc:
            return collector.error(ctx.ledger, query_id="traces.stats", tool=self.name, traceql=queries["count"],
                                   window=focus, started=started, exc=exc, baseline_window=ref)
        half = STEP_S / 2

        def seg(ts: float) -> str | None:
            if focus.start.timestamp() - half <= ts < focus.end.timestamp() - half:
                return "focus"
            if ref is not None and ref.start.timestamp() - half <= ts < ref.end.timestamp() - half:
                return "ref"
            return None

        acc: dict[str, dict[str, Any]] = {}
        filtered = 0

        def slot(labels: dict[str, str]) -> dict[str, Any] | None:
            g = _group_labels({k: v for k, v in labels.items() if k != "__bucket"}, keys)
            if "service" in g and g["service"] == "_other":
                return None
            key = "|".join(f"{k}={g[k]}" for k in keys)
            return acc.setdefault(key, {"labels": g, **{f"{s}_{m}": 0.0 for s in ("focus", "ref")
                                                         for m in ("n", "err", "sum")},
                                        "focus_max": None, "ref_max": None, "focus_hist": defaultdict(float),
                                        "ref_hist": defaultdict(float)})

        for name, (series, _raw) in results.items():
            for s in series:
                row = slot(s.labels)
                if row is None:
                    if name == "count":
                        filtered += int(sum(v for _, v in s.samples))
                    continue
                for ts, v in s.samples:
                    sg = seg(ts)
                    if sg is None:
                        continue
                    if name == "count":
                        row[f"{sg}_n"] += v
                        if all_errors:
                            row[f"{sg}_err"] += v
                    elif name == "err":
                        row[f"{sg}_err"] += v
                    elif name == "sum":
                        row[f"{sg}_sum"] += v
                    elif name == "max":
                        cur = row[f"{sg}_max"]
                        row[f"{sg}_max"] = v if cur is None else max(cur, v)
                    elif name == "hist":
                        try:
                            b = float(s.labels.get("__bucket", "nan"))
                        except ValueError:
                            continue
                        row[f"{sg}_hist"][b] += v
        groups = []
        for row in sorted(acc.values(), key=lambda r: (-(r["focus_n"] + r["ref_n"]), sorted(r["labels"].items()))):
            fn, rn = int(round(row["focus_n"])), int(round(row["ref_n"]))
            if fn == 0 and rn == 0:
                continue
            groups.append(SpanGroup(
                labels=row["labels"], spans=fn, error_spans=int(round(row["focus_err"])),
                duration_avg_ms=_r(row["focus_sum"] / fn * 1000) if fn else None,
                duration_p50_ms=_quantile_le(row["focus_hist"], 0.5), duration_p95_ms=_quantile_le(row["focus_hist"], 0.95),
                duration_max_ms=_r(row["focus_max"] * 1000) if row["focus_max"] is not None and fn else None,
                baseline_spans=rn if ref else None, baseline_error_spans=int(round(row["ref_err"])) if ref else None,
                baseline_duration_avg_ms=_r(row["ref_sum"] / rn * 1000) if ref and rn else None,
                baseline_duration_p50_ms=_quantile_le(row["ref_hist"], 0.5) if ref else None,
                baseline_duration_p95_ms=_quantile_le(row["ref_hist"], 0.95) if ref else None,
                baseline_duration_max_ms=_r(row["ref_max"] * 1000) if ref and row["ref_max"] is not None and rn else None))
        truncated = len(groups) > 100
        groups = groups[:100]
        guarded = {"groups": [g.model_dump() for g in groups], "step_s": STEP_S}
        return collector.record(ctx.ledger, query_id="traces.stats", tool=self.name, traceql=queries["count"],
                                window=focus, started=started, guarded=guarded,
                                responses=[r for _, r in results.values()], baseline_window=ref,
                                status="ok" if groups else "empty", groups=groups, filtered_spans=filtered,
                                truncated=truncated)

    @staticmethod
    def _view(ev: TraceEvidence, ctx: ToolContext, focus: TimeWindow, ref: TimeWindow | None,
              keys: list[str]) -> dict[str, Any]:
        view = {**_base_view(ev), **_period_view(focus, ref, ctx.window.start), "group_by": keys}
        if ev.status == "error":
            return view
        rows = []
        for g in ev.groups:
            row: dict[str, Any] = {**g.labels, "spans": g.spans, "error_spans": g.error_spans,
                                   "avg_ms": g.duration_avg_ms, "p50_le_ms": g.duration_p50_ms,
                                   "p95_le_ms": g.duration_p95_ms, "max_ms": g.duration_max_ms}
            if g.baseline_spans is not None:
                row.update({"ref_spans": g.baseline_spans, "ref_error_spans": g.baseline_error_spans,
                            "ref_avg_ms": g.baseline_duration_avg_ms, "ref_p95_le_ms": g.baseline_duration_p95_ms,
                            "ref_max_ms": g.baseline_duration_max_ms,
                            "spans_change": contrast(g.spans, g.baseline_spans)[0],
                            "errors_change": contrast(g.error_spans, g.baseline_error_spans or 0)[0]})
            rows.append(row)
        order = {"NEW": 0, "UP": 1, "GONE": 2, "DOWN": 3, "none": 4, None: 5}
        rows.sort(key=lambda r: (min(order[r.get("errors_change")], order[r.get("spans_change")]), -r["spans"]))
        view["rows"] = rows[:MAX_ROWS_SHOWN]
        if len(rows) > MAX_ROWS_SHOWN:
            view["more_rows_not_shown"] = len(rows) - MAX_ROWS_SHOWN
        view["notes"] = "p50/p95 are upper bounds of power-of-two duration buckets (resolution x2); avg/max are exact"
        return view


# --- search_traces ---------------------------------------------------------------------------------------------
SELECT = ("resource.service.name, name, status, kind, span.http.route, span.http.response.status_code, "
          "span.error.type, span.peer.service, span.db.system, span.psp.outcome")


class SearchTracesTool(TempoTool):
    name = "search_traces"
    description = ("Find traces whose spans match YOUR filters in a period (Tempo returns a sample): trace id, root "
                   "service and operation, start offset, duration, and the matching spans (service, name, kind, "
                   "status, duration, key attributes). Use it to pick traces to open with get_trace.")
    args_model = SearchTracesArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        a: SearchTracesArgs = args                        # type: ignore[assignment]
        tempo = ctx.require_tempo()
        known = _known(ctx)
        focus, _ = periods(ctx, a)
        q = f"{selector(a)} | select({SELECT})"
        check_traceql(q)
        qid = "traces.search"
        key_q = f"{q} limit={a.limit}"
        if (hit := tempo.collector.reuse(ctx.ledger, qid, key_q, focus)) is not None:
            ev = hit
        else:
            started = time.perf_counter()
            try:
                hits, raw = await tempo.collector.client.search(q, focus.start, focus.end, limit=a.limit,
                                                                spans_per_set=5)
            except TempoError as exc:
                ev = tempo.collector.error(ctx.ledger, query_id=qid, tool=self.name, traceql=key_q, window=focus,
                                           started=started, exc=exc)
            else:
                ev = self._record(tempo.collector, ctx, hits, raw, key_q, focus, started)
        view = {**_base_view(ev), **_period_view(focus, None, ctx.window.start)}
        if ev.status != "error":
            raw_g = ctx.ledger.raw.get(ev.evidence_id)
            import json as _json
            traces = _json.loads(raw_g)["guarded"]["traces"] if raw_g else []
            view["traces"] = traces
            view["groups_of_matched_spans"] = [{**g.labels, "spans": g.spans, "error_spans": g.error_spans,
                                                "p50_ms": g.duration_p50_ms, "p95_ms": g.duration_p95_ms,
                                                "max_ms": g.duration_max_ms} for g in ev.groups]
            view["notes"] = ("a SAMPLE of matching traces (not all of them); counts here are of the sample, use "
                             "trace_stats for totals")
        return _output(ctx, self.name, ev, view, known)

    def _record(self, collector, ctx: ToolContext, hits, raw: bytes, key_q: str, focus: TimeWindow,
                started: float) -> TraceEvidence:
        origin = ctx.window.start
        traces, filtered = [], 0
        per_group: dict[tuple, list[tuple[float, bool]]] = defaultdict(list)
        for h in hits:
            spans = []
            for sp in h.spans:
                attrs = dict(sp.attributes)
                svc = attrs.pop("service.name", "")
                status = attrs.pop("status", "unset")
                kind = attrs.pop("kind", "unspecified")
                view = project_span(svc, sp.name, kind, status, "", attrs)
                if view is None:
                    filtered += 1
                    continue
                dur = sp.duration_ns / 1e6
                view.update({"span_id": sp.span_id, "duration_ms": round(dur, 3),
                             "start_offset_s": round((sp.start_ns / 1e9) - origin.timestamp(), 3)})
                spans.append(view)
                per_group[(svc, view["name"], status)].append((dur, status == "error"))
            if not spans and h.spans:
                continue                                 # every matched span was filtered: the trace is not shown
            root = h.root_service if h.root_service in APP_SERVICES else None
            traces.append({"trace_id": h.trace_id, "root_service": root,
                           "root_name": project_span(root, h.root_name or "", "server", "unset", "", {})["name"]
                           if root and h.root_name else None,
                           "start_offset_s": round(h.start_ns / 1e9 - origin.timestamp(), 3),
                           "duration_ms": h.duration_ms, "matched_spans": spans})
        groups = []
        for (svc, nm, st), ds in sorted(per_group.items()):
            durs = sorted(d for d, _ in ds)
            groups.append(SpanGroup(labels={"service": svc, "name": nm, "status": st}, spans=len(ds),
                                    error_spans=sum(e for _, e in ds),
                                    duration_p50_ms=round(durs[len(durs) // 2], 3),
                                    duration_p95_ms=round(durs[min(len(durs) - 1, int(0.95 * len(durs)))], 3),
                                    duration_max_ms=round(durs[-1], 3)))
        return collector.record(ctx.ledger, query_id="traces.search", tool=self.name, traceql=key_q, window=focus,
                                started=started, guarded={"traces": traces}, responses=[raw],
                                status="ok" if traces else "empty", trace_ids=[t["trace_id"] for t in traces][:100],
                                groups=groups[:100], filtered_spans=filtered)


# --- get_trace -------------------------------------------------------------------------------------------------
class GetTraceTool(TempoTool):
    name = "get_trace"
    description = ("Open ONE trace (an id from search_traces, from an exemplar or from a lead given by another "
                   "agent): its span tree (parent / child, depth), each span's duration and SELF time, status and "
                   "key attributes, the critical path, per-service totals and the cross-service calls. The trace must "
                   "lie in the baseline + investigation periods.")
    args_model = GetTraceArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        a: GetTraceArgs = args                            # type: ignore[assignment]
        tempo = ctx.require_tempo()
        known = _known(ctx)
        tid = norm_trace_id(a.trace_id)
        w = ctx.window
        lo, hi = w.baseline().start, w.end
        qid = "traces.trace"
        key_q = f"trace:{tid} spans<={a.max_spans}"
        for period in (w, w.baseline()):
            if (hit := tempo.collector.reuse(ctx.ledger, qid, key_q, period)) is not None:
                return _output(ctx, self.name, hit, self._view(hit, ctx), known)
        started = time.perf_counter()
        try:
            spans, raw = await tempo.collector.client.trace(tid, lo - timedelta(minutes=5), hi + timedelta(minutes=5))
        except TempoError as exc:
            ev = tempo.collector.error(ctx.ledger, query_id=qid, tool=self.name, traceql=key_q, window=w,
                                       started=started, exc=exc)
            return _output(ctx, self.name, ev, self._view(ev, ctx), known)
        if spans:
            t0 = min(s.start_ns for s in spans) / 1e9
            if not (lo.timestamp() <= t0 <= hi.timestamp()):
                raise ToolError("this trace starts outside the baseline + investigation periods: not read")
            period = w if t0 >= w.start.timestamp() else w.baseline()
        else:
            period = w
        ev = self._record(tempo.collector, ctx, tid, spans, raw, key_q, period, started, a.max_spans)
        return _output(ctx, self.name, ev, self._view(ev, ctx), known)

    def _record(self, collector, ctx: ToolContext, tid: str, spans, raw: bytes, key_q: str, period: TimeWindow,
                started: float, max_spans: int) -> TraceEvidence:
        if not spans:
            return collector.record(ctx.ledger, query_id="traces.trace", tool=self.name, traceql=key_q, window=period,
                                    started=started, guarded={"trace_id": tid, "spans": []}, responses=[raw],
                                    status="empty", trace_ids=[tid])
        nodes, roots, orphans = build_tree(spans)
        t0 = min(s.start_ns for s in spans)
        views: dict[str, TraceSpanView] = {}
        filtered = 0
        for sid, n in nodes.items():
            s = n.span
            pv = project_span(s.service, s.name, s.kind, s.status, s.status_message, s.attributes, s.events)
            if pv is None:
                filtered += 1
                continue
            views[sid] = TraceSpanView(
                span_id=sid, parent_span_id=s.parent_span_id, depth=n.depth, service=pv["service"], name=pv["name"],
                kind=pv["kind"], status=pv["status"], start_offset_ms=round((s.start_ns - t0) / 1e6, 3),
                duration_ms=round(s.duration_ms, 3), self_ms=round(n.self_ns / 1e6, 3),
                attributes=pv.get("attributes", {}), events=pv.get("events", []),
                status_message=pv.get("status_message"))
        root = min(roots or list(nodes), key=lambda i: nodes[i].span.start_ns)
        path = [sid for sid in critical_path(nodes, root) if sid in views]
        errs = [sid for sid, v in views.items() if v.status == "error"]
        by_self = sorted(views, key=lambda i: -views[i].self_ms)
        order = list(dict.fromkeys([*path, *errs, *by_self[:20], *sorted(views, key=lambda i: views[i].start_offset_ms)]))
        shown = [views[i] for i in order[:max_spans]]
        shown.sort(key=lambda v: (v.start_offset_ms, v.depth))
        visible = {k: n for k, n in nodes.items() if k in views}
        summary = {
            "trace_id": tid, "spans_total": len(spans), "spans_shown": len(shown), "filtered_spans": filtered,
            "duration_ms": round(max(s.end_ns for s in spans) / 1e6 - t0 / 1e6, 3),
            "root": {"service": views[root].service, "name": views[root].name} if root in views else None,
            "orphan_spans": len(orphans),
            "services": service_summary(visible),
            "critical_path": [{"span_id": i, "service": views[i].service, "name": views[i].name,
                               "duration_ms": views[i].duration_ms, "self_ms": views[i].self_ms,
                               "status": views[i].status} for i in path],
            "cross_service_calls": [e for e in edges(nodes) if e["caller"] in APP_SERVICES][:60],
            "error_spans": [{"span_id": i, "service": views[i].service, "name": views[i].name,
                             **({"status_message": views[i].status_message} if views[i].status_message else {})}
                            for i in errs][:20]}
        for e in summary["cross_service_calls"]:
            e["duration_ms"] = round(e["duration_ms"], 3)
        groups_acc: dict[tuple, list[TraceSpanView]] = defaultdict(list)
        for v in views.values():
            groups_acc[(v.service, v.name, v.status)].append(v)
        groups = [SpanGroup(labels={"service": s, "name": n, "status": st}, spans=len(vs),
                            error_spans=sum(v.status == "error" for v in vs),
                            duration_max_ms=max(v.duration_ms for v in vs),
                            duration_avg_ms=round(sum(v.duration_ms for v in vs) / len(vs), 3))
                  for (s, n, st), vs in sorted(groups_acc.items())]
        guarded = {"summary": summary, "spans": [v.model_dump(mode="json") for v in shown]}
        return collector.record(ctx.ledger, query_id="traces.trace", tool=self.name, traceql=key_q, window=period,
                                started=started, guarded=guarded, responses=[raw], status="ok", trace_ids=[tid],
                                groups=groups[:100], spans=shown, filtered_spans=filtered,
                                truncated=len(views) > len(shown))

    @staticmethod
    def _view(ev: TraceEvidence, ctx: ToolContext) -> dict[str, Any]:
        view = _base_view(ev)
        if ev.status == "ok":
            import json as _json
            g = _json.loads(ctx.ledger.raw[ev.evidence_id])["guarded"]
            view.update(g["summary"])
            view["spans"] = [{k: v for k, v in s.items() if v not in (None, [], {})} for s in g["spans"]]
            view["notes"] = ("start_offset_ms from the trace start; self_ms = duration not covered by child spans; "
                             "critical_path follows, from the root, the longest child at each level (slowest path)")
        elif ev.status == "empty":
            view["note"] = "Tempo returned no span for this trace id (unknown id, or outside retention)"
        return view


# --- trace_dependencies ----------------------------------------------------------------------------------------
class TraceDependenciesTool(TempoTool):
    name = "trace_dependencies"
    description = ("Reconstruct who calls whom from SAMPLED traces matching your filters: per caller -> callee "
                   "edge, calls, failed calls, avg / max client-side duration, focus vs reference period (the "
                   "callee is a service, postgres, redis, payment-provider or unknown). Sample sizes are reported.")
    args_model = DependenciesArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        a: DependenciesArgs = args                        # type: ignore[assignment]
        tempo = ctx.require_tempo()
        known = _known(ctx)
        focus, ref = periods(ctx, a)
        sel = selector(a)
        check_traceql(sel)
        key_q = f"{sel} sample={a.sample}"
        if (hit := tempo.collector.reuse(ctx.ledger, "traces.dependencies", key_q, focus)) is not None:
            ev = hit
        else:
            started = time.perf_counter()
            try:
                f_edges, f_n, f_raw = await self._sample(tempo.collector, sel, focus, a.sample)
                r_edges, r_n, r_raw = (await self._sample(tempo.collector, sel, ref, a.sample)) if ref else ({}, 0, [])
            except TempoError as exc:
                ev = tempo.collector.error(ctx.ledger, query_id="traces.dependencies", tool=self.name, traceql=key_q,
                                           window=focus, started=started, exc=exc, baseline_window=ref)
            else:
                rows = []
                for k in sorted(set(f_edges) | set(r_edges)):
                    fe, re_ = f_edges.get(k, []), r_edges.get(k, [])
                    rows.append(DependencyEdge(
                        caller=k[0], callee=k[1], calls=len(fe), error_calls=sum(e for _, e in fe),
                        duration_avg_ms=round(sum(d for d, _ in fe) / len(fe), 3) if fe else None,
                        duration_max_ms=round(max(d for d, _ in fe), 3) if fe else None,
                        baseline_calls=len(re_) if ref else None,
                        baseline_error_calls=sum(e for _, e in re_) if ref else None,
                        baseline_duration_avg_ms=round(sum(d for d, _ in re_) / len(re_), 3) if re_ else None,
                        baseline_duration_max_ms=round(max(d for d, _ in re_), 3) if re_ else None))
                guarded = {"edges": [r.model_dump() for r in rows], "sampled": f_n, "baseline_sampled": r_n}
                ev = tempo.collector.record(ctx.ledger, query_id="traces.dependencies", tool=self.name, traceql=key_q,
                                            window=focus, started=started, guarded=guarded, responses=[*f_raw, *r_raw],
                                            baseline_window=ref, status="ok" if rows else "empty", edges=rows[:100],
                                            sampled_traces=f_n, baseline_sampled_traces=r_n if ref else None)
        view = {**_base_view(ev), **_period_view(focus, ref, ctx.window.start)}
        if ev.status != "error":
            view["sampled_traces"] = {"focus": ev.sampled_traces, "reference": ev.baseline_sampled_traces}
            view["edges"] = [{k: v for k, v in e.model_dump().items() if v is not None} for e in ev.edges]
            view["notes"] = ("built from a SAMPLE of traces per period (Tempo search sample): compare proportions "
                             "(failed / calls), not absolute counts; use trace_stats for totals")
        return _output(ctx, self.name, ev, view, known)

    @staticmethod
    async def _sample(collector, sel: str, period: TimeWindow, n: int):
        hits, raw = await collector.client.search(sel, period.start, period.end, limit=n, spans_per_set=1)
        ids = [h.trace_id for h in hits][:n]
        sem = asyncio.Semaphore(2)          # Tempo runs close to its memory limit in this sandbox (OOM 13:42Z)

        async def one(tid: str):
            async with sem:
                return await collector.client.trace(tid, period.start - timedelta(minutes=5),
                                                    period.end + timedelta(minutes=5))

        got = await asyncio.gather(*(one(t) for t in ids))
        acc: dict[tuple[str, str], list[tuple[float, bool]]] = defaultdict(list)
        raws = [raw]
        read = 0
        for spans, r in got:
            raws.append(r)
            if not spans:
                continue
            read += 1
            nodes, _, _ = build_tree(spans)
            for e in edges(nodes):
                if e["caller"] in APP_SERVICES:
                    acc[(e["caller"], e["callee"])].append((e["duration_ms"], e["error"]))
        return acc, read, raws


# --- trace_attribute_values ------------------------------------------------------------------------------------
class TraceAttributeValuesTool(TempoTool):
    name = "trace_attribute_values"
    description = ("List the distinct values an allowlisted span attribute (or the span name) takes for your "
                   "filters in a period, e.g. which error.type / http.route / psp.outcome values exist. Discovery "
                   "only (no counts): use trace_stats grouped by it to count.")
    args_model = AttributeValuesArgs

    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput:
        a: AttributeValuesArgs = args                     # type: ignore[assignment]
        tempo = ctx.require_tempo()
        known = _known(ctx)
        focus, _ = periods(ctx, a)
        sel = selector(a)
        check_traceql(sel)
        tag = "name" if a.attribute == "name" else FILTER_ATTRIBUTES[a.attribute][0]
        key_q = f"{sel} values({tag})"
        if (hit := tempo.collector.reuse(ctx.ledger, "traces.values", key_q, focus)) is not None:
            ev = hit
        else:
            started = time.perf_counter()
            try:
                values, raw = await tempo.collector.client.tag_values(tag, sel, focus.start, focus.end)
            except TempoError as exc:
                ev = tempo.collector.error(ctx.ledger, query_id="traces.values", tool=self.name, traceql=key_q,
                                           window=focus, started=started, exc=exc)
            else:
                shown = sorted({group_value(a.attribute, v) for v in values} - {"_filtered"})[:50]
                ev = tempo.collector.record(ctx.ledger, query_id="traces.values", tool=self.name, traceql=key_q,
                                            window=focus, started=started,
                                            guarded={"attribute": a.attribute, "values": shown}, responses=[raw],
                                            status="ok" if shown else "empty", truncated=len(values) > 50,
                                            groups=[SpanGroup(labels={a.attribute: v}, spans=0) for v in shown])
        view = {**_base_view(ev), **_period_view(focus, None, ctx.window.start), "attribute": a.attribute}
        if ev.status != "error":
            view["values"] = [g.labels[a.attribute] for g in ev.groups]
        return _output(ctx, self.name, ev, view, known)


TEMPO_TOOLS: tuple[type[Tool], ...] = (TraceStatsTool, SearchTracesTool, GetTraceTool, TraceDependenciesTool,
                                       TraceAttributeValuesTool)
TEMPO_TOOL_NAMES = frozenset(t.name for t in TEMPO_TOOLS)


def register_tempo_tools(registry) -> None:
    """Add the Tempo tools (``traces:read``) to a registry.  Kept out of ``tools.registry.build_registry`` so the
    default registry of every existing profile is unchanged; an orchestration that grants ``traces:read`` builds its
    registry with ``build_registry()`` then this."""
    for cls in TEMPO_TOOLS:
        registry.register(cls())


__all__ = ["TEMPO_TOOLS", "TEMPO_TOOL_NAMES", "register_tempo_tools", "periods", "selector", "SPAN_KINDS", "UTC",
           "datetime"]
