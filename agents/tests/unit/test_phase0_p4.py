"""Phase 0 / P4 (2026-12-05): robust deviation statistics and the three versioned triage tools of ``v3.2-p0``.

Everything here is deterministic (no LLM).  The tools must be reachable ONLY by the experimental profile; every
historical profile keeps its exact tool set.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from sre_agents.agents.metrics_analysis.agent import PROFILES, build_spec
from sre_agents.contracts.agent import Budget, Permission
from sre_agents.tools.prometheus import robust
from sre_agents.tools.prometheus.guard import QueryDenied
from sre_agents.tools.prometheus.p0 import (
    CATALOG_TOOL,
    PAIRS_TOOL,
    SCAN_ROBUST_TOOL,
    CatalogQueryArgs,
    CompareClientServerTool,
    PairArgs,
    RunCatalogQueryTool,
    ScanAnomaliesRobustTool,
)
from sre_agents.tools.prometheus.robust import Z_ANOMALY, robust_stats, strength
from sre_agents.tools.prometheus.tools import NoArgs, build_registry
from sre_agents.topology import APP_SERVICES
from tests.fakes import FakePrometheus, make_ctx, series, window

BUDGET = Budget(max_llm_calls=8, max_tool_calls=16, max_input_tokens=60_000, max_output_tokens=8_000)
P0_NAMES = {SCAN_ROBUST_TOOL, CATALOG_TOOL, PAIRS_TOOL}
ROOT = Path(__file__).resolve().parents[2]


def pts(values: list[float], start: float = 0.0, step: float = 15.0) -> list[list[Any]]:
    return [[start + i * step, str(v)] for i, v in enumerate(values)]


NOISY = [1.0, 1.1, 0.9, 1.05, 0.95, 1.0, 1.1, 0.9, 1.0, 1.02]          # median 1.0, MAD 0.05


# --- 1. robust statistics -------------------------------------------------------------------------------------------
def test_median_and_mad_ignore_baseline_outliers():
    base = NOISY + [500.0]                                     # one absurd scrape in the baseline
    st = robust_stats(pts(base), pts([1.0, 1.05, 0.95, 1.0, 1.0, 1.02]), unit="s")
    assert st.status == "ok" and st.baseline_median == pytest.approx(1.0) and st.baseline_mad == pytest.approx(0.05)
    assert st.within_normal is True and st.direction == "flat" and strength(st) is None


def test_a_sustained_shift_is_scored_in_units_of_baseline_noise():
    st = robust_stats(pts(NOISY), pts([2.0] * 8), unit="s")
    assert st.z_center == pytest.approx((2.0 - 1.0) / (1.4826 * 0.05), rel=1e-6)
    assert st.severity == pytest.approx(st.z_center, rel=1e-6) and st.direction == "increase"
    assert st.within_normal is False and strength(st) == "strong" and st.excursion_share == 1.0


def test_constant_series_are_flat_and_scored_against_the_floor():
    st = robust_stats(pts([0.0] * 10), pts([0.0] * 8), unit="ratio")
    assert (st.status, st.severity, st.direction, st.within_normal, st.onset_at) == (
        "constant_baseline", 0.0, "flat", True, None)
    jump = robust_stats(pts([0.0] * 10), pts([0.0, 0.0] + [0.3] * 6), unit="ratio")
    assert jump.status == "constant_baseline" and jump.scale == pytest.approx(0.01)     # the unit floor
    assert jump.severity == pytest.approx(30.0) and "floor" in jump.note
    small = robust_stats(pts([0.0] * 10), pts([0.005] * 8), unit="ratio")              # half a percentage point
    assert small.within_normal is True


def test_relative_floor_keeps_a_large_stable_level_from_exploding():
    st = robust_stats(pts([1000.0] * 10), pts([1030.0] * 8), unit="req/s")          # +3 % on a flat level
    assert st.scale == pytest.approx(50.0) and st.within_normal is True


@pytest.mark.parametrize("nb,ni,why", [(3, 8, "baseline points"), (10, 3, "incident points")])
def test_insufficient_data_is_never_scored(nb, ni, why):
    st = robust_stats(pts([1.0] * nb), pts([9.0] * ni), unit="s")
    assert st.status == "insufficient_data" and st.severity is None and st.within_normal is None
    assert why in st.note and strength(st) is None and st.onset_at is None


def test_a_series_without_baseline_appeared_and_is_not_scored():
    st = robust_stats([], pts([3.0] * 8), unit="restarts")
    assert st.status == "no_baseline" and st.severity is None and st.incident_median == 3.0
    assert "appeared" in st.note


def test_non_finite_values_are_ignored():
    st = robust_stats(pts(NOISY + ["NaN", "+Inf"]), pts([1.0, "NaN", 1.0, 1.0, 1.0, "-Inf"]), unit="s")
    assert st.baseline_points == 10 and st.incident_points == 4


def test_onset_is_the_first_point_of_the_first_sustained_excursion():
    t0 = 1_000_000.0
    st = robust_stats(pts(NOISY, t0 - 300), pts([1.0, 1.0, 1.0, 1.0, 3.0, 3.0, 3.0, 3.0], t0), unit="s",
                      window_start=t0)
    assert st.onset_offset_s == 60.0 and st.onset_at == "1970-01-12T13:47:40Z"


def test_a_single_spike_is_not_an_onset_nor_an_anomaly():
    st = robust_stats(pts(NOISY), pts([1.0, 1.0, 9.0, 1.0, 1.0, 1.0, 1.0, 1.0]), unit="s")
    assert st.within_normal is True and st.onset_at is None and strength(st) is None


def test_isolated_excursions_give_severity_but_no_invented_onset():
    # flapping: every other point down (a quarter or more of the window): anomalous, but never 2 in a row
    st = robust_stats(pts([1.0] * 10), pts([1.0, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0, 0.0]), unit="bool")
    assert st.within_normal is False and st.direction == "decrease" and st.onset_at is None
    assert "no onset" in st.note and strength(st) == "moderate"


def test_scores_compare_across_families_where_ratios_do_not():
    # same move relative to each series' own noise -> same severity, whatever the unit and the level
    lat = robust_stats(pts([0.10, 0.11, 0.09, 0.10, 0.10, 0.11, 0.09, 0.10]), pts([0.2] * 8), unit="s")
    cpu = robust_stats(pts([1.0, 1.1, 0.9, 1.0, 1.0, 1.1, 0.9, 1.0]), pts([2.0] * 8), unit="cores")
    assert lat.severity == pytest.approx(cpu.severity, rel=1e-6)
    # a near-zero baseline: change_ratio would be ~1e6, the robust score stays bounded by the unit floor
    tiny = robust_stats(pts([1e-7] * 8), pts([0.02] * 8), unit="ratio")
    assert tiny.severity == pytest.approx(2.0, rel=1e-3) and tiny.within_normal is True


def test_the_rules_name_no_scenario_service_or_metric():
    """Generic by construction: the scoring code never names a scenario, a service or a metric."""
    words = ["pool", "cpu_saturation", "network", "crash", "traffic", "payment", "inventory", "order-service",
             "api-gateway", "postgres", "provider", "spike", "incident-simulator"]
    for path in ("sre_agents/tools/prometheus/robust.py",):
        code = re.sub(r'""".*?"""', "", (ROOT / path).read_text(), flags=re.S)
        code = "\n".join(line.split("#")[0] for line in code.splitlines())
        assert not [w for w in words if w in code], path


# --- 2. isolation: only v3.2-p0 can use the new tools --------------------------------------------------------------
def test_default_registry_is_unchanged_and_p0_tools_need_the_phase0_registry():
    assert not P0_NAMES & set(build_registry().names())
    assert P0_NAMES <= set(build_registry(phase0=True).names())
    assert set(build_registry(phase0=True).names()) - set(build_registry().names()) == P0_NAMES


@pytest.mark.parametrize("profile", ["v1", "v2", "v3", "v3.1", "v3.2"])
def test_historical_profiles_never_get_a_p0_tool(profile):
    spec = build_spec(BUDGET, profile)
    assert not P0_NAMES & set(spec.allowed_tools) and spec.output_normalizer is None
    assert not P0_NAMES & set(build_registry(phase0=True).resolve(spec.allowed_tools, spec.permissions))


def test_p0_replaces_the_scan_and_keeps_every_other_v32_tool_and_option():
    s32, p0 = build_spec(BUDGET, "v3.2"), build_spec(BUDGET, "v3.2-p0")
    assert set(p0.allowed_tools) == (set(s32.allowed_tools) - {"scan_anomalies"}) | P0_NAMES
    for f in ("repeat_policy", "max_reused_calls", "recoverable_denials", "max_rejected_queries",
              "structured_output_errors", "max_format_repairs", "partial_journal", "strict_policy_stop",
              "repair_enforces_commitments", "journal_mode", "context_policy", "budget", "max_open_checks"):
        assert getattr(p0, f) == getattr(s32, f), f
    assert p0.output_normalizer is not None and PROFILES["v3.2-p0"].fallback is True
    resolved = build_registry(phase0=True).resolve(p0.allowed_tools, p0.permissions)
    assert set(resolved) == set(p0.allowed_tools)
    assert all(t.required_permission == Permission.METRICS_READ for t in resolved.values())


def test_p0_prompt_adds_no_diagnostic_knowledge():
    from sre_agents.agents.metrics_analysis.prompts import SYSTEM_PROMPT_P0, SYSTEM_PROMPT_V32, TOOLS_P0
    assert SYSTEM_PROMPT_P0.endswith(TOOLS_P0)
    body = SYSTEM_PROMPT_P0[: -len(TOOLS_P0)]
    assert len(body) - len(SYSTEM_PROMPT_V32) < 300           # only tool names / the truncation sentence changed
    for w in ("network", "signature", "common mode", "client is slow", "cpu saturation", "traffic spike"):
        assert w not in TOOLS_P0.lower()


# --- 3. the tools on a fake Prometheus -----------------------------------------------------------------------------
W = window(10)
T0 = W.start.timestamp()


def fake(hot: dict[str, float] | None = None, extra: list | None = None) -> FakePrometheus:
    """Baseline: noisy around each level; incident: +delta on the listed (metric marker -> value) series."""
    hot = hot or {}

    def lvl(base: float, inc: float, start: float) -> list[float]:
        if start >= T0 - 1:
            return [inc] * 8
        return [base * f for f in (1.0, 1.05, 0.95, 1.0, 1.02, 0.98, 1.0, 1.01)]

    def fn(q: str, start: float, end: float) -> list[dict[str, Any]]:
        if "service_target:http_client_latency_p95" in q:
            rows = [series({"service": "order-service", "target": "inventory-service"},
                           lvl(0.05, hot.get("client", 0.05), start), start),
                    series({"service": "order-service", "target": "payment-service"}, lvl(0.04, 0.04, start), start),
                    series({"service": "payment-service", "target": "payment-provider"},
                           lvl(0.2, 0.2, start), start)]
            if extra:
                rows += [series(lab, lvl(1.0, 9.0, start), start) for lab in extra]
            return rows
        if "service:http_latency_p95" in q:
            return [series({"service": s}, lvl(0.03, hot.get("server", 0.03) if s == "inventory-service" else 0.03,
                                               start), start) for s in APP_SERVICES]
        if "container_cpu" in q or "cpu" in q:
            return [series({"service": s}, lvl(0.2, hot.get("cpu", 0.2) if s == "order-service" else 0.2, start),
                           start) for s in APP_SERVICES]
        return [series({"service": "api-gateway"}, lvl(1.0, 1.0, start), start)]
    return FakePrometheus(series_fn=fn)


def run(tool, args, prom):
    ctx = make_ctx(prom, W)
    return asyncio.run(tool.run(args, ctx)), ctx


def test_robust_scan_ranks_by_severity_with_provenance():
    out, ctx = run(ScanAnomaliesRobustTool(), NoArgs(), fake({"client": 0.5, "cpu": 0.9}))
    c = out.content
    assert c["tool"] == SCAN_ROBUST_TOOL and c["anomalies"]
    sev = [a["severity"] for a in c["anomalies"]]
    assert sev == sorted(sev, reverse=True)
    for a in c["anomalies"]:
        assert a["evidence_id"] in out.evidence_ids and ctx.ledger.get(a["evidence_id"]) is not None
        assert a["severity"] >= Z_ANOMALY and a["within_normal"] is False and "onset_offset_s" in a
    assert c["within_normal_variability"] > 0                    # the untouched series are counted, not listed
    assert {(a["query"], a.get("service")) for a in c["anomalies"]} >= {
        ("triage.client_latency_p95", "order-service"), ("triage.container_cpu", "order-service")}


def test_robust_scan_on_a_quiet_window_lists_nothing():
    out, _ = run(ScanAnomaliesRobustTool(), NoArgs(), fake())
    assert out.content["anomalies"] == [] and out.content["within_normal_variability"] > 0


def test_catalogue_query_runs_through_the_guard_and_records_evidence():
    prom = fake({"cpu": 0.9})
    out, ctx = run(RunCatalogQueryTool(), CatalogQueryArgs(query_id="rt.container_cpu", service="order-service"), prom)
    assert out.content["query"] == "rt.container_cpu" and len(out.evidence_ids) == 1
    ev = ctx.ledger.get(out.evidence_ids[0])
    assert ev.tool == CATALOG_TOOL and ev.raw_sha256 and ev.evidence_id in ctx.ledger.raw
    assert any("parse_query" in str(r.url) for r in prom.requests)             # guard layer 1 ran
    assert out.content["robust"] and out.content["robust"][0]["evidence_id"] == ev.evidence_id


@pytest.mark.parametrize("args,kind", [
    ({"query_id": "rt.no_such_query", "service": "order-service"}, "unknown_metric"),
    ({"query_id": "rt.container_cpu"}, "limit"),                                # per-service query without service
    ({"query_id": "triage.error_ratio", "service": "order-service"}, "limit"),  # all-service query with a service
])
def test_catalogue_query_refusals_are_recoverable_kinds(args, kind):
    with pytest.raises(QueryDenied) as e:
        run(RunCatalogQueryTool(), CatalogQueryArgs(**args), fake())
    assert e.value.kind == kind


@pytest.mark.parametrize("args", [
    {"query_id": 'rate(up[1m])'},                                  # PromQL is never accepted as an id
    {"query_id": 'triage.error_ratio{job="incident-simulator"}'},
    {"query_id": "rt.container_cpu", "service": "postgres"},       # not an application service
    {"query_id": "rt.container_cpu", "service": "incident-simulator"},
    {"query_id": "rt.container_cpu", "promql": "up"},              # unknown argument
])
def test_catalogue_query_arguments_are_strictly_typed(args):
    with pytest.raises(ValidationError):
        CatalogQueryArgs.model_validate(args)


def test_denied_series_never_reach_the_robust_tools():
    prom = fake({"client": 0.5}, extra=[{"service": "incident-simulator", "target": "order-service"},
                                        {"__name__": "fault_injection_active", "service": "order-service",
                                         "target": "inventory-service"}])
    out, _ = run(ScanAnomaliesRobustTool(), NoArgs(), prom)
    text = str(out.content)
    assert "incident-simulator" not in text and "fault_injection" not in text
    pairs, _ = run(CompareClientServerTool(), PairArgs(), prom)
    assert "incident-simulator" not in str(pairs.content)


def test_client_server_pairs_side_by_side_with_comparability():
    out, ctx = run(CompareClientServerTool(), PairArgs(), fake({"client": 0.5}))
    edges = {(e["caller"], e["callee"]): e for e in out.content["edges"]}
    inv = edges[("order-service", "inventory-service")]
    assert inv["comparable"] is True and inv["caller_p95"]["direction"] == "increase"
    assert inv["callee_server_p95"]["within_normal"] is True
    assert inv["incident_median_gap_s"] == pytest.approx(0.47, abs=1e-3)
    assert inv["caller_p95"]["evidence_id"] in out.evidence_ids and inv["callee_server_p95"]["evidence_id"] in out.evidence_ids
    ext = edges[("payment-service", "payment-provider")]
    assert ext["comparable"] is False and ext["callee_server_p95"] is None
    assert "not an application service" in ext["not_comparable_because"][0]
    assert "different measurement points" in out.content["note"]


def test_client_server_pairs_caller_filter_and_missing_server_series():
    def fn(q, start, end):
        if "service_target:http_client_latency_p95" in q:
            return [series({"service": "api-gateway", "target": "order-service"}, [0.1] * 8, start)]
        return []                                               # no server-side series at all
    out, _ = run(CompareClientServerTool(), PairArgs(service="api-gateway"), FakePrometheus(series_fn=fn))
    (e,) = out.content["edges"]
    assert e["comparable"] is False and "no server-side latency series" in e["not_comparable_because"][0]
    none, _ = run(CompareClientServerTool(), PairArgs(service="inventory-service"), FakePrometheus(series_fn=fn))
    assert none.content["edges"] == [] and none.content["no_edges"]


def test_strong_needs_a_material_change_not_only_a_quiet_baseline():
    quiet = [1.0, 1.01, 0.99, 1.0, 1.005, 0.995, 1.0, 1.0]
    # median +20% with a tail at +70% (the W11 shape): severity (75th pct) is far in z, the shift is not material
    small = robust_stats(pts(quiet), pts([1.2] * 5 + [1.7] * 3), unit="s")
    big = robust_stats(pts(quiet), pts([1.6] * 8), unit="s")           # +60%
    assert small.severity >= 10 and small.onset_at is not None and strength(small) == "moderate"
    assert strength(big) == "strong"
    zero = robust_stats(pts([0.0] * 8), pts([1.0] * 8), unit="ratio")  # from a zero baseline: the floor decides
    assert strength(zero) == "strong"


def test_scan_order_puts_each_family_first_then_the_rest():
    from sre_agents.tools.prometheus.p0 import diversify
    rows = [(400.0, {"query": "a", "family": "http_server"}), (390.0, {"query": "b", "family": "http_server"}),
            (300.0, {"query": "c", "family": "http_client"}), (100.0, {"query": "d", "family": "db_pool"}),
            (50.0, {"query": "e"})]
    assert [r["query"] for _, r in diversify(rows)] == ["a", "c", "d", "e", "b"]
    assert diversify([]) == []
