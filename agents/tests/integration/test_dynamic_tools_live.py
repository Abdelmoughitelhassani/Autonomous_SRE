"""Dynamic investigation tools (Metrics v3 / Logs v2) against the REAL Prometheus and Loki (read-only GETs).

The AST guard runs on Prometheus' own parser here (the unit tests use an approximation), and the Loki queries are
the ones the tools really build.  No LLM: the arguments below stand for what a model could choose.
"""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from sre_agents.contracts.common import TimeWindow, utcnow
from sre_agents.tools.base import LokiSource, ObservabilitySources, ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.client import LokiReadClient
from sre_agents.tools.loki.dynamic import (
    CountLogsArgs, CountLogsTool, LogTimelineTool, SearchArgs, SearchLogsTool, TimelineArgs,
)
from sre_agents.tools.loki.evidence import LokiEvidenceCollector
from sre_agents.tools.loki.guard import DROP_MARKERS, LogQueryDenied
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import PrometheusEvidenceCollector
from sre_agents.tools.prometheus.explore import (
    EXPLORE_ALLOWED, ExploreMetricArgs, ExploreMetricTool, QueryMetricsArgs, QueryMetricsTool,
)
from sre_agents.tools.prometheus.guard import QueryDenied

pytestmark = pytest.mark.integration


def _window() -> TimeWindow:
    end = utcnow().replace(microsecond=0) - timedelta(minutes=1)
    return TimeWindow(start=end - timedelta(minutes=10), end=end)


def _prom_ctx(url: str) -> tuple[ToolContext, PrometheusReadClient]:
    c = PrometheusReadClient(url)
    return ToolContext.for_prometheus(_window(), EvidenceLedger(), c,
                                      PrometheusEvidenceCollector(c, max_series=50, max_points=240, min_step_s=15)), c


async def test_model_written_promql_runs_and_is_recorded(prometheus_url):
    ctx, c = _prom_ctx(prometheus_url)
    try:
        out = await QueryMetricsTool().run(QueryMetricsArgs(
            promql="sum by (service) (rate(http_requests_total[1m]))", purpose="traffic per service",
            include_points=True), ctx)
        ev = out.content["evidence"][0]
        assert ev["status"] in ("ok", "empty") and ev["query"].startswith("dyn.") and ev["reference"] is not None
        assert ctx.ledger.get(ev["evidence_id"]) is not None
        sub = await QueryMetricsTool().run(QueryMetricsArgs(
            promql="max(service:http_latency_p95:rate1m)", purpose="sub-period", start_offset_s=300, end_offset_s=600,
            step_s=30), ctx)
        assert sub.content["evidence"][0]["period"]["start"] != ev["period"]["start"]
    finally:
        await c.aclose()


@pytest.mark.parametrize("promql", [
    'up{job="incident-simulator"}', "fault_injection_active", "traffic_load_multiplier",
    'up{job=~"incident.*"}', '{__name__=~"pg_.*"}', "go_goroutines", "prometheus_tsdb_head_series",
    "up offset 1h", "rate(http_requests_total[3h])", 'label_replace(up, "job", "x", "job", ".*")',
])
async def test_the_real_parser_and_the_guard_refuse_forbidden_queries(prometheus_url, promql):
    ctx, c = _prom_ctx(prometheus_url)
    try:
        with pytest.raises(QueryDenied):
            await QueryMetricsTool().run(QueryMetricsArgs(promql=promql, purpose="must be refused"), ctx)
        assert not ctx.ledger.all()
    finally:
        await c.aclose()


async def test_every_exploration_metric_parses_and_injection_values_are_masked(prometheus_url):
    ctx, c = _prom_ctx(prometheus_url)
    try:
        for m in sorted(EXPLORE_ALLOWED):
            await ctx.require_prometheus().collector.check(m, EXPLORE_ALLOWED)      # real AST, allowlisted
        out = await ExploreMetricTool().run(ExploreMetricArgs(metric="pg_stat_activity_count", purpose="labels"), ctx)
        text = json.dumps(out.content)
        assert "PgSleep" not in text and not DROP_MARKERS.search(text)
    finally:
        await c.aclose()


def _loki_ctx(url: str) -> tuple[ToolContext, LokiReadClient]:
    c = LokiReadClient(url, timeout_s=60)
    return ToolContext(window=_window(), ledger=EvidenceLedger(),
                       sources=ObservabilitySources(loki=LokiSource(c, LokiEvidenceCollector(c)))), c


async def test_model_built_log_queries_run_on_the_real_loki(loki_url):
    ctx, c = _loki_ctx(loki_url)
    try:
        counts = await CountLogsTool().run(CountLogsArgs(service="all", group_by=["event", "level"],
                                                         purpose="survey"), ctx)
        tl = await LogTimelineTool().run(TimelineArgs(service="all", level="WARNING", step_s=60, purpose="timeline"),
                                         ctx)
        se = await SearchLogsTool().run(SearchArgs(service="order-service", event="http_request", limit=3,
                                                   purpose="entries", start_offset_s=-300, end_offset_s=0), ctx)
        for out in (counts, tl, se):
            ev = out.content["evidence"][0]
            assert ev["status"] in ("ok", "empty"), ev
        text = json.dumps([counts.content, tl.content, se.content])
        assert not DROP_MARKERS.search(text) and "incident-simulator" not in text
    finally:
        await c.aclose()


@pytest.mark.parametrize("bad", [{"contains": "scenario"}, {"contains": "pg_sleep"}, {"event": "fault_enabled"},
                                 {"contains": "incident-simulator"}, {"excludes": "inject"}])
async def test_log_filters_cannot_reach_the_control_plane(loki_url, bad):
    ctx, c = _loki_ctx(loki_url)
    try:
        with pytest.raises(LogQueryDenied):
            await CountLogsTool().run(CountLogsArgs(service="all", purpose="probe", **bad), ctx)
    finally:
        await c.aclose()
