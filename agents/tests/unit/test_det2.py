"""DET-2 (Metrics v3.1 harness detection): classification, duration boundaries, mapping onto the v3.1 contract."""

from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sre_agents.agents.metrics_analysis.det2 import (
    PERSISTENT_MIN_S,
    SLO_CONDITIONS,
    STEP_S,
    Det2Result,
    apply_det2,
    assess,
    classify,
    longest_run_s,
)
from sre_agents.contracts.common import TimeWindow
from sre_agents.contracts.findings_v31 import MetricsAnalysisOutputV31

T0 = 1_796_000_000.0
N = 21                                                     # a 5-minute window at 15 s: 21 samples
LAT = "service:http_latency_p95:rate1m"
RULES = Path(__file__).resolve().parents[3] / "observability" / "prometheus" / "rules" / "platform.yml"


def m(labels: dict, values: list[float | None], start: float = T0) -> dict:
    return {"metric": labels, "values": [[start + i * STEP_S, "NaN" if v is None else str(v)]
                                         for i, v in enumerate(values) if v is not ...]}


def held(labels: dict, idx: list[int]) -> dict:
    """An alert-expression matrix: Prometheus returns only the samples where the condition holds."""
    return {"metric": labels, "values": [[T0 + i * STEP_S, "1"] for i in idx]}


BASE = [m({"service": "payment-service"}, [0.2, 0.3, 0.25, 0.3, 0.2] * 4 + [0.25], start=T0 - N * STEP_S)]


def lat_window(values):
    return {LAT: (BASE, [m({"service": "payment-service"}, values)])}


# --- durations -------------------------------------------------------------------------------------------------
def test_run_durations_count_intervals_between_consecutive_samples():
    assert longest_run_s([T0]) == 0
    assert longest_run_s([T0 + i * STEP_S for i in range(9)]) == 120
    assert longest_run_s([T0, T0 + 15, T0 + 45, T0 + 60, T0 + 75]) == 30          # a gap breaks the run
    assert longest_run_s([]) == -1


# --- levels -----------------------------------------------------------------------------------------------------
def test_normal_signal_is_none():
    assert classify({}, lat_window([0.25] * N)).level == "none"


def test_an_isolated_spike_is_a_spike_even_when_large():
    """W11-like: p95 at 3.8 s for one or two samples is a spike, not an incident."""
    r = classify({}, lat_window([0.25] * 10 + [3.8, 3.1] + [0.25] * 9))
    assert r.level == "spike" and r.spikes[0]["outside_s"] == 15


def test_repeated_short_excursions_stay_a_spike():
    vals = ([0.25] * 2 + [2.0] * 4) * 3 + [0.25] * 3                                    # 3 x 45 s, separated
    r = classify({}, lat_window(vals))
    assert r.level == "spike" and r.spikes[0]["outside_s"] == 45


@pytest.mark.parametrize("n_outside, level", [(9, "persistent"), (8, "spike")])
def test_persistence_boundary_is_two_minutes(n_outside, level):
    r = classify({}, lat_window([0.25] * (N - n_outside) + [0.9] * n_outside))
    assert r.level == level and (r.persistent or r.spikes)[0]["outside_s"] == (n_outside - 1) * STEP_S
    assert PERSISTENT_MIN_S == 120


def test_a_persistent_anomaly_without_any_slo_condition_is_not_confirmed():
    r = classify({"HighLatencyP95": []}, lat_window([0.9] * N))                          # 0.9 s < 1.5 s threshold
    assert r.level == "persistent" and not r.confirmed


@pytest.mark.parametrize("n_held, confirmed", [(13, True), (12, False)])
def test_slo_condition_must_hold_for_its_full_for_duration(n_held, confirmed):
    r = classify({"HighLatencyP95": [held({"service": "order-service"}, list(range(n_held)))]}, {})
    assert (r.level == "confirmed") is confirmed                                         # for: 3m = 13 samples


def test_a_condition_held_in_two_separate_bursts_is_not_confirmed():
    r = classify({"HighErrorRate": [held({"service": "order-service"}, [*range(6), *range(8, 14)])]}, {})
    assert r.level != "confirmed"                                                       # 75 s + 75 s, not 120 s


def test_payment_success_needs_the_whole_five_minutes_and_restarts_need_one_sample():
    assert classify({"PaymentSuccessRateLow": [held({}, list(range(N)))]}, {}).level == "confirmed"
    assert classify({"PaymentSuccessRateLow": [held({}, list(range(N - 1)))]}, {}).level == "none"
    r = classify({"ContainerRestarting": [held({"container_name": "payment-service"}, [20])]}, {})
    assert r.level == "confirmed" and r.confirmed[0]["subject"] == "payment-service"


def test_nan_samples_are_no_data_not_deviations():
    r = classify({}, {LAT: (BASE + [m({"service": "incident-simulator"}, [None] * N, start=T0 - N * STEP_S)],
                            [m({"service": "payment-service"}, [0.25] * N),
                             m({"service": "incident-simulator"}, [None] * N)])})
    assert r.level == "none"


def test_confirmed_wins_over_persistent_and_spikes():
    r = classify({"DbPoolSaturated": [held({"service": "order-service"}, list(range(10)))]},
                 lat_window([0.25] * 5 + [2.0] * 16))
    assert r.level == "confirmed" and r.persistent


# --- the rules are the platform's, verbatim -----------------------------------------------------------------------
@pytest.mark.skipif(not RULES.is_file(), reason="observability rules not present (e.g. inside an image)")
def test_conditions_are_the_platform_slo_alert_rules_verbatim():
    text = RULES.read_text()
    rules = dict(re.findall(r"- alert: (\w+)\n\s+expr: (.+)", text))
    fors = dict(re.findall(r"- alert: (\w+)\n\s+expr: .+\n\s+for: (\d+)m", text))
    name = {"PostgresConnectionsHigh": "PostgresConnectionsHigh"}
    for c in SLO_CONDITIONS:
        assert rules[name.get(c.alert, c.alert)].strip() == c.expr
        assert c.for_s == int(fors.get(c.alert, 0)) * 60
    assert {c.alert for c in SLO_CONDITIONS} == set(rules)


# --- assess (Prometheus) ------------------------------------------------------------------------------------------
class _Client:
    def __init__(self, fail: bool = False):
        self.fail, self.calls = fail, []

    async def query_range(self, promql, start, end, step_s):
        self.calls.append(promql)
        if self.fail:
            raise RuntimeError("prometheus unreachable")
        if promql.startswith("increase(container_restarts_total"):
            return {"result": [held({"container_name": "payment-service"}, [3])]}, b""
        return {"result": []}, b""


def _window():
    end = datetime(2026, 12, 3, 15, 0, tzinfo=UTC)
    return TimeWindow(start=end - timedelta(minutes=5), end=end)


def test_assess_uses_fixed_read_only_expressions_and_classifies():
    c = _Client()
    r = asyncio.run(assess(c, _window()))
    assert r.level == "confirmed" and r.confirmed[0]["alert"] == "ContainerRestarting"
    assert set(c.calls) >= {x.expr for x in SLO_CONDITIONS}


def test_assess_never_guesses_when_prometheus_fails():
    r = asyncio.run(assess(_Client(fail=True), _window()))
    assert r.level == "unknown" and "prometheus unreachable" in r.error


# --- mapping onto the v3.1 contract --------------------------------------------------------------------------------
def _report(**kw):
    out = {"incident_detected": "yes", "anomaly_observed": True, "summary": "latency rose",
           "observations": [{"id": "o1", "statement": "payment p95 rose", "service": "payment-service",
                             "signal": "latency", "direction": "increase", "evidence_ids": ["ev-00000000aa"]}],
           "hypotheses": [{"id": "h1", "summary": "payment-service slow", "category": "compute", "confidence": 0.6,
                           "component": {"kind": "service", "name": "payment-service", "subsystem": "cpu"},
                           "supporting_observation_ids": ["o1"]}],
           "suspected_root_cause": "h1", "inconclusive_reason": "c1 not run"}
    out.update(kw)
    return MetricsAnalysisOutputV31.model_validate(out)


@pytest.mark.parametrize("level, claimed, final", [
    ("confirmed", "uncertain", "yes"), ("confirmed", "yes", "yes"),
    ("persistent", "yes", "uncertain"), ("spike", "yes", "uncertain"),
])
def test_det2_sets_the_detection_axis_and_never_the_rca(level, claimed, final):
    before = _report(incident_detected=claimed)
    after = apply_det2(before, Det2Result(level=level))
    assert after.incident_detected == final and after.detection_level == level and after.detection_basis
    assert (after.suspected_root_cause, after.verified_root_cause, after.confidence, after.rca_status) == (
        before.suspected_root_cause, before.verified_root_cause, before.confidence, before.rca_status)
    if claimed != final:
        assert any(f"incident_detected {claimed} -> {final}" in a for a in after.harness_adjustments)


def test_det2_none_gives_no_unless_a_cause_is_still_suspected():
    no_cause = _report(incident_detected="uncertain", hypotheses=[], suspected_root_cause=None,
                       inconclusive_reason="weak")
    assert apply_det2(no_cause, Det2Result(level="none")).incident_detected == "no"
    assert apply_det2(_report(), Det2Result(level="none")).incident_detected == "uncertain"


def test_det2_confirmed_without_observations_stays_uncertain():
    r = _report(incident_detected="uncertain", observations=[], hypotheses=[], suspected_root_cause=None,
                inconclusive_reason="nothing cited", anomaly_observed=False)
    out = apply_det2(r, Det2Result(level="confirmed", confirmed=[{"alert": "X", "subject": "s", "held_s": 200,
                                                                  "for_s": 180}]))
    assert out.incident_detected == "uncertain" and "cites no observation" in out.inconclusive_reason


def test_det2_unknown_changes_nothing_but_says_so():
    r = _report()
    out = apply_det2(r, Det2Result(level="unknown", error="down"))
    assert out.incident_detected == r.incident_detected and out.detection_level == "unknown"
    assert any("DET-2 unavailable" in a for a in out.harness_adjustments)
