"""Phase 0 / P4 triage tools (2026-12-05): robust scan, executable catalogue, client / server latency pairs.

Allow-listed ONLY for the experimental Metrics profile ``v3.2-p0``: v1, v2, v3, v3.1 and v3.2 never see them (their
allowed tool sets are unchanged), so their behaviour and replays are untouched.

Every query below is a catalogue template run through ``PrometheusEvidenceCollector.collect``: the same guard as
every other catalogue tool (AST against the allowlist, denied-series filter, series limit), the same evidence
records and provenance.  The model never supplies PromQL here - only a catalogue query id (pattern-checked, then
looked up) and a ``ServiceName``.
"""

from __future__ import annotations

from typing import Any, ClassVar

from pydantic import Field

from ...contracts.agent import Permission
from ...contracts.common import Strict
from ...contracts.evidence import Evidence
from ...topology import APP_SERVICES, ServiceName, series_subject
from ..base import Tool, ToolContext, ToolOutput
from . import catalog
from .families import family_of_query
from .guard import QueryDenied
from .robust import RobustStats, series_stats, strength
from .tools import NoArgs, TriageV2Tool, compact

SCAN_ROBUST_TOOL = "scan_anomalies_robust"
CATALOG_TOOL = "run_catalog_query"
PAIRS_TOOL = "compare_client_server"
SCAN_ROBUST_MAX = 12
QUERY_ID_PATTERN = r"^[a-z]{2,8}\.[a-z0-9_]{2,60}$"


def _window_start(ctx: ToolContext) -> float:
    return ctx.window.start.timestamp()


def evidence_stats(ev: Evidence, ctx: ToolContext) -> list[tuple[dict[str, str], RobustStats]]:
    """Robust statistics of one evidence record, computed from the ledger's raw (already filtered) points."""
    if ev.status != "ok":
        return []
    return series_stats(ctx.ledger.raw.get(ev.evidence_id), unit=ev.unit, window_start=_window_start(ctx))


def _row(ev: Evidence, labels: dict[str, str], st: RobustStats) -> dict[str, Any]:
    fams = sorted(family_of_query(ev.query_id))
    row: dict[str, Any] = {"service": series_subject(labels), "target": labels.get("target"), "query": ev.query_id,
                           "family": fams[0] if fams else None, "evidence_id": ev.evidence_id, "unit": ev.unit,
                           "strength": strength(st)}
    extra = {k: v for k, v in labels.items() if k not in ("service", "target", "job", "instance")}
    if extra:
        row["labels"] = extra
    row.update(st.as_dict())
    return {k: v for k, v in row.items() if v is not None}


def diversify(scored: list[tuple[float, dict[str, Any]]]) -> list[tuple[float, dict[str, Any]]]:
    """Order by signal family first: the most severe row of each family (families ordered by that row's severity),
    then the rest by severity.  A propagated symptom moves the SAME family at every hop (latency up at the gateway,
    the caller and the callee); without this, one symptom fills the first places and hides a different family that
    deviates less in z but is the only other thing that moved.  Generic: no family is preferred over another."""
    first, rest, seen = [], [], set()
    for item in scored:                         # already sorted by severity
        fam = item[1].get("family") or item[1]["query"]
        (rest if fam in seen else first).append(item)
        seen.add(fam)
    return first + rest


def robust_scan(evidence: list[Evidence], ctx: ToolContext, limit: int = SCAN_ROBUST_MAX) -> dict[str, Any]:
    scored, appeared, unscored, normal = [], [], [], 0
    for ev in evidence:
        for labels, st in evidence_stats(ev, ctx):
            if st.status == "no_baseline":
                appeared.append(_row(ev, labels, st))
            elif not st.scored:
                unscored.append({"query": ev.query_id, "service": series_subject(labels), "status": st.status,
                                 "note": st.note})
            elif st.within_normal:
                normal += 1
            else:
                scored.append((st.severity, _row(ev, labels, st)))
    scored.sort(key=lambda x: (-x[0], x[1].get("service") or "", x[1]["query"], str(x[1].get("labels", ""))))
    scored = diversify(scored)
    anomalous_ids = {r["evidence_id"] for _, r in scored} | {r["evidence_id"] for r in appeared}
    return {
        "tool": SCAN_ROBUST_TOOL,
        "note": ("hints, not conclusions. Ordered by signal family first (the most severe series of each family, then "
                 "the others). severity = robust z (distance from the series' own baseline median in units "
                 "of its baseline dispersion; >= 3.5 is outside normal variability); onset_offset_s = seconds from "
                 "the window start to the first sustained excursion (absent when none)"),
        "anomalies": [r for _, r in scored[:limit]],
        "more_anomalies": max(len(scored) - limit, 0),
        "appeared_in_window": appeared[:6],
        "within_normal_variability": normal,
        "not_scored": unscored[:8],
        "flat": sorted({e.query_id for e in evidence if e.status == "ok" and e.evidence_id not in anomalous_ids}),
        "no_data": sorted({e.query_id for e in evidence if e.status != "ok"})}


class ScanAnomaliesRobustTool(Tool):
    name: ClassVar[str] = SCAN_ROBUST_TOOL
    description: ClassVar[str] = (
        "Deterministic first pass over every service (same queries as the v3.x scan: traffic, errors, latency, health, "
        "pools, outbound calls, DB queries, CPU, restarts, consumer lag, PostgreSQL, alerts), ranked by ROBUST "
        "severity: each series against its own baseline median and dispersion, so scores compare across signal "
        "families. Gives direction, onset (first sustained excursion) and whether a change stays within normal "
        "variability. HINTS, not conclusions.")
    args_model: ClassVar = NoArgs
    required_permission: ClassVar[Permission] = Permission.METRICS_READ

    async def run(self, args, ctx: ToolContext) -> ToolOutput:
        out = await TriageV2Tool().run(NoArgs(), ctx)
        evidence = [e for e in (ctx.ledger.get(i) for i in out.evidence_ids) if e is not None]
        return ToolOutput(content=robust_scan(evidence, ctx), evidence_ids=out.evidence_ids)


class CatalogQueryArgs(Strict):
    query_id: str = Field(pattern=QUERY_ID_PATTERN, description="A catalogue query id, e.g. 'rt.container_cpu'.")
    service: ServiceName | None = Field(default=None, description="Required for per-service queries.")


def catalogue_index() -> dict[str, list[str]]:
    """Valid query ids by group (shown when an id is refused)."""
    return {g: [t.id for t in ts] for g, ts in catalog.GROUPS.items()}


class RunCatalogQueryTool(Tool):
    name: ClassVar[str] = CATALOG_TOOL
    description: ClassVar[str] = (
        "Run ONE catalogue query by its id (the ids that label evidence records, e.g. 'rt.container_cpu', "
        "'dep.client_latency_p95', 'triage.error_ratio'), for one service when the query is per service. Same "
        "guard and evidence as the other tools; returns the series with robust statistics. Not PromQL.")
    args_model: ClassVar = CatalogQueryArgs
    required_permission: ClassVar[Permission] = Permission.METRICS_READ

    async def run(self, args: CatalogQueryArgs, ctx: ToolContext) -> ToolOutput:
        template = catalog.ALL_TEMPLATES.get(args.query_id)
        if template is None:
            # recoverable formal refusal (never a security denial: the id matched a strict pattern and runs nothing)
            raise QueryDenied(f"unknown catalogue query id '{args.query_id}'", kind="unknown_metric")
        if template.needs_service and args.service is None:
            raise QueryDenied(f"catalogue query '{args.query_id}' is per service: give service", kind="limit")
        if not template.needs_service and args.service is not None:
            raise QueryDenied(f"catalogue query '{args.query_id}' covers every service: omit service", kind="limit")
        collector = ctx.require_prometheus().collector
        ev = await collector.collect(template, tool=self.name, window=ctx.window, service=args.service,
                                     ledger=ctx.ledger)
        stats = [_row(ev, labels, st) for labels, st in evidence_stats(ev, ctx)]
        stats.sort(key=lambda r: -(r.get("severity") or 0.0))
        content = {"tool": self.name, **compact(ev), "robust": stats[:6]}
        if len(stats) > 6:
            content["more_series_not_shown"] = True
        return ToolOutput(content=content, evidence_ids=[ev.evidence_id])


class PairArgs(Strict):
    service: ServiceName | None = Field(default=None, description="Only the calls made by this caller.")


PAIR_NOTE = ("caller_p95 is measured by the CALLER's HTTP client (it includes connection setup, the network path, "
             "client-side queueing and is capped by the client timeout); callee_server_p95 is measured by the "
             "CALLEE's HTTP server over ALL its inbound requests (every caller, handler time only). They are "
             "different measurement points and request populations: compare their changes, not their absolute values.")


def _side(st: RobustStats | None, ev: Evidence | None) -> dict[str, Any] | None:
    if st is None or ev is None:
        return None
    d = st.as_dict()
    d["evidence_id"] = ev.evidence_id
    return d


def pair_rows(client_ev: Evidence, server_ev: Evidence, ctx: ToolContext, caller: str | None) -> list[dict[str, Any]]:
    servers = {lab.get("service"): st for lab, st in evidence_stats(server_ev, ctx)}
    rows = []
    for labels, st in evidence_stats(client_ev, ctx):
        src, dst = labels.get("service"), labels.get("target")
        if caller is not None and src != caller:
            continue
        row: dict[str, Any] = {"caller": src, "callee": dst, "caller_p95": _side(st, client_ev)}
        problems = []
        if dst not in APP_SERVICES:
            problems.append("the callee is not an application service: it has no server-side latency metric here")
            row["callee_server_p95"] = None
        else:
            sv = servers.get(dst)
            row["callee_server_p95"] = _side(sv, server_ev) if sv is not None else None
            if sv is None:
                problems.append("no server-side latency series for the callee in this window")
            elif not sv.scored:
                problems.append(f"callee server series not scored ({sv.status})")
        if not st.scored:
            problems.append(f"caller series not scored ({st.status})")
        if not problems:
            sv = servers[dst]
            row["incident_median_gap_s"] = round(st.incident_median - sv.incident_median, 4)
            row["baseline_median_gap_s"] = round(st.baseline_median - sv.baseline_median, 4)
            row["comparable"] = True
        else:
            row["comparable"] = False
            row["not_comparable_because"] = problems
        rows.append(row)
    rows.sort(key=lambda r: (r["caller"] or "", r["callee"] or ""))
    return rows


class CompareClientServerTool(Tool):
    name: ClassVar[str] = PAIRS_TOOL
    description: ClassVar[str] = (
        "For each caller -> callee edge between application services: the caller's outbound p95 latency and the "
        "callee's own inbound (server) p95, side by side, each with robust statistics (baseline/incident medians, "
        "severity, onset), and the gap between them. States when the two are not comparable.")
    args_model: ClassVar = PairArgs
    required_permission: ClassVar[Permission] = Permission.METRICS_READ

    async def run(self, args: PairArgs, ctx: ToolContext) -> ToolOutput:
        collector = ctx.require_prometheus().collector
        client_ev = await collector.collect(catalog.ALL_TEMPLATES["triage.client_latency_p95"], tool=self.name,
                                            window=ctx.window, ledger=ctx.ledger)
        server_ev = await collector.collect(catalog.ALL_TEMPLATES["triage.latency_p95"], tool=self.name,
                                            window=ctx.window, ledger=ctx.ledger)
        rows = pair_rows(client_ev, server_ev, ctx, args.service)
        return ToolOutput(content={"tool": self.name, "note": PAIR_NOTE, "edges": rows,
                                   "no_edges": "no outbound latency series for this caller" if not rows else None},
                          evidence_ids=[client_ev.evidence_id, server_ev.evidence_id])


P0_TOOLS: tuple[type[Tool], ...] = (ScanAnomaliesRobustTool, RunCatalogQueryTool, CompareClientServerTool)
