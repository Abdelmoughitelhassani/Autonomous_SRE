from __future__ import annotations

from sre_agents.contracts.findings import MetricsAnalysisOutput
from sre_agents.tools.prometheus import catalog
from sre_agents.tools.prometheus.tools import DatabaseSignalsTool, ServiceArgs
from sre_agents.workflow.validation import validate_findings
from tests.fakes import FakePrometheus, make_ctx, series, window


async def ledger_with_pool_evidence():
    w = window()
    t0 = w.start.timestamp()
    prom = FakePrometheus(series_fn=lambda q, s, e: [series({"service": "order-service"},
                                                            [10, 10] if s >= t0 else [2, 2], s)])
    ctx = make_ctx(prom, w)
    out = await DatabaseSignalsTool().run(ServiceArgs(service="order-service"), ctx)
    ids = dict(zip([t.id for t in catalog.DATABASE], out.evidence_ids))
    return ctx.ledger, ids


def findings(ids, **over):
    obs = [{"id": "o1", "statement": "pool in use at max", "signal": "saturation", "direction": "increase",
            "baseline_value": 2.0, "incident_value": 10.0, "evidence_ids": [ids["db.pool_in_use"]]},
           {"id": "o2", "statement": "acquire timeouts", "signal": "database", "direction": "increase",
            "incident_value": 10.0, "evidence_ids": [ids["db.acquire_timeouts"]]}]
    hyp = [{"id": "h1", "summary": "pool exhausted", "category": "database", "confidence": 0.8,
            "component": {"kind": "service", "name": "order-service", "subsystem": "db_pool"},
            "supporting_observation_ids": ["o1", "o2"], "refutation_checks": ["pool has idle connections"]}]
    data = {"status": "anomaly_found", "summary": "order-service pool exhausted", "observations": obs,
            "hypotheses": hyp}
    data.update(over)
    return MetricsAnalysisOutput.model_validate(data)


async def test_consistent_findings_are_valid():
    ledger, ids = await ledger_with_pool_evidence()
    v = validate_findings(findings(ids), ledger)
    assert v.verdict == "valid", v.issues


async def test_invented_evidence_and_numbers_are_rejected():
    ledger, ids = await ledger_with_pool_evidence()
    f = findings(ids)
    obs = [o.model_copy(update={"evidence_ids": ["ev-deadbeef00"]}) if o.id == "o1" else o for o in f.observations]
    v = validate_findings(f.model_copy(update={"observations": obs}), ledger)
    assert v.verdict == "invalid" and "unknown_evidence" in {i.code for i in v.issues}

    obs = [o.model_copy(update={"incident_value": 42.0}) if o.id == "o1" else o for o in f.observations]
    v = validate_findings(f.model_copy(update={"observations": obs}), ledger)
    assert {i.code for i in v.issues} == {"value_mismatch"}


async def test_overconfidence_and_dangling_references_are_rejected():
    ledger, ids = await ledger_with_pool_evidence()
    f = findings(ids)
    h = f.hypotheses[0].model_copy(update={"supporting_observation_ids": ["o1"], "confidence": 0.9})
    v = validate_findings(f.model_copy(update={"hypotheses": [h]}), ledger)
    assert "overconfident" in {i.code for i in v.issues}
    h = f.hypotheses[0].model_copy(update={"supporting_observation_ids": ["o9"]})
    v = validate_findings(f.model_copy(update={"hypotheses": [h]}), ledger)
    assert "unknown_observation" in {i.code for i in v.issues}


async def test_status_consistency_and_missing_findings():
    ledger, ids = await ledger_with_pool_evidence()
    v = validate_findings(findings(ids, hypotheses=[]), ledger)
    assert "inconsistent_status" in {i.code for i in v.issues}
    assert validate_findings(None, ledger).verdict == "invalid"
    ok = MetricsAnalysisOutput(status="no_anomaly", summary="all signals at baseline")
    assert validate_findings(ok, ledger).verdict == "valid"


async def test_two_queries_of_the_same_metric_do_not_justify_high_confidence():
    """Real gpt-oss-120b run: confidence 0.82 'supported' by triage.ready + rt.ready (both service_ready)."""
    from sre_agents.tools.prometheus.tools import NoArgs, RuntimeSignalsTool, ServiceArgs, TriageTool
    from tests.fakes import FakePrometheus, make_ctx, series, window
    w = window()
    ctx = make_ctx(FakePrometheus(series_fn=lambda q, s, e: [series({"service": "order-service"}, [1.0, 1.0], s)]), w)
    tri = await TriageTool().run(NoArgs(), ctx)
    rt = await RuntimeSignalsTool().run(ServiceArgs(service="order-service"), ctx)
    ready_ids = [e for e in tri.evidence_ids + rt.evidence_ids if ctx.ledger.get(e).query_id in ("triage.ready", "rt.ready")]
    f = MetricsAnalysisOutput.model_validate({
        "status": "anomaly_found", "summary": "readiness degraded",
        "observations": [{"id": "o1", "statement": "readiness down", "signal": "availability", "direction": "decrease",
                          "evidence_ids": ready_ids}],
        "hypotheses": [{"id": "h1", "summary": "process degraded", "category": "process", "confidence": 0.82,
                        "component": {"kind": "service", "name": "order-service", "subsystem": "process"},
                        "supporting_observation_ids": ["o1"], "refutation_checks": ["x"]}]})
    v = validate_findings(f, ctx.ledger)
    assert v.verdict == "invalid" and "overconfident" in {i.code for i in v.issues}


# --- Phase 1 hardening: directions must agree with the data ------------------------------------------------------
async def _ledger(incident: list[float], baseline: list[float], *, agent: str | None = None, attempt: int = 1):
    """Every DATABASE query of order-service returns one series with these values."""
    w = window()
    t0 = w.start.timestamp()
    prom = FakePrometheus(series_fn=lambda q, s, e: [series({"service": "order-service"},
                                                            incident if s >= t0 else baseline, s)])
    ctx = make_ctx(prom, w)
    if agent is None:
        out = await DatabaseSignalsTool().run(ServiceArgs(service="order-service"), ctx)
    else:
        with ctx.ledger.producing(agent, attempt):
            out = await DatabaseSignalsTool().run(ServiceArgs(service="order-service"), ctx)
    return ctx.ledger, dict(zip([t.id for t in catalog.DATABASE], out.evidence_ids))


def _one_obs(eid: str, **o) -> MetricsAnalysisOutput:
    obs = {"id": "o1", "statement": "pool in use changed", "signal": "saturation", "direction": "increase",
           "evidence_ids": [eid], **o}
    return MetricsAnalysisOutput.model_validate({"status": "inconclusive", "summary": "pool in use",
                                                 "observations": [obs]})


def _codes(v, severity=None):
    return {i.code for i in v.issues if severity is None or i.severity == severity}


async def test_a_fabricated_direction_is_rejected():
    ledger, ids = await ledger_with_pool_evidence()                   # pool in use 2 -> 10: an increase
    f = findings(ids)
    obs = [o.model_copy(update={"direction": "decrease"}) if o.id == "o1" else o for o in f.observations]
    v = validate_findings(f.model_copy(update={"observations": obs}), ledger)
    assert v.verdict == "invalid" and "direction_contradicted" in _codes(v, "error")


async def test_a_flat_series_is_not_accepted_as_an_increase():
    ledger, ids = await _ledger([5.0, 5.0], [5.0, 5.0])
    v = validate_findings(_one_obs(ids["db.pool_in_use"], incident_value=5.0, baseline_value=5.0), ledger)
    assert v.verdict == "invalid" and _codes(v, "error") == {"flat_series_as_change"}
    v = validate_findings(_one_obs(ids["db.pool_in_use"], direction="flat", incident_value=5.0), ledger)
    assert v.verdict == "valid"                                         # saying "flat" about a flat series is fine


async def test_a_change_inside_the_offline_heuristics_10_percent_band_is_flat():
    ledger, ids = await _ledger([5.25, 5.25], [5.0, 5.0])                 # +5 %
    v = validate_findings(_one_obs(ids["db.pool_in_use"], incident_value=5.25), ledger)
    assert "flat_series_as_change" in _codes(v, "error")
    ledger, ids = await _ledger([5.75, 5.75], [5.0, 5.0])                 # +15 %
    assert validate_findings(_one_obs(ids["db.pool_in_use"], incident_value=5.75), ledger).verdict == "valid"


async def test_a_spike_above_the_baseline_maximum_supports_an_increase():
    ledger, ids = await _ledger([2.0, 2.0, 2.0, 2.4], [2.0, 2.0, 2.0, 2.0])   # mean +5 %, max +20 %
    v = validate_findings(_one_obs(ids["db.pool_in_use"], incident_value=2.4), ledger)
    assert v.verdict == "valid", v.issues


async def test_a_directional_claim_without_figures_is_flagged_or_rejected():
    ledger, ids = await ledger_with_pool_evidence()
    v = validate_findings(_one_obs(ids["db.pool_in_use"]), ledger)       # increase, data shows it
    assert v.verdict == "valid_with_warnings" and _codes(v) == {"direction_without_values"}
    ledger, ids = await _ledger([5.0, 5.0], [5.0, 5.0])
    v = validate_findings(_one_obs(ids["db.pool_in_use"]), ledger)       # increase, data flat
    assert v.verdict == "invalid"
    assert _codes(v, "error") == {"flat_series_as_change"} and "direction_without_values" in _codes(v, "warning")
    v = validate_findings(_one_obs(ids["db.pool_in_use"], service="payment-service"), ledger)
    assert v.verdict == "valid_with_warnings"                            # no series of that service: unverifiable
    assert _codes(v) == {"direction_without_values", "direction_unverifiable"}


async def test_a_series_absent_from_the_baseline_is_an_increase_never_a_decrease():
    ledger, ids = await _ledger([3.0, 3.0], [])
    assert validate_findings(_one_obs(ids["db.pool_in_use"], incident_value=3.0), ledger).verdict == "valid"
    v = validate_findings(_one_obs(ids["db.pool_in_use"], direction="decrease", incident_value=3.0), ledger)
    assert _codes(v, "error") == {"direction_contradicted"}


async def test_evidence_of_an_earlier_attempt_does_not_support_the_current_one():
    ledger, ids = await _ledger([10.0, 10.0], [2.0, 2.0], agent="metrics_analysis", attempt=1)
    f = findings(ids)
    assert ledger.ids_for("metrics_analysis", 2) == []
    v = validate_findings(f, ledger, attempt_ids=ledger.ids_for("metrics_analysis", 2))
    assert v.verdict == "invalid" and "stale_evidence" in _codes(v, "error")
    assert "unknown_evidence" not in _codes(v)                           # it exists: it is stale, not invented
    v = validate_findings(f, ledger, attempt_ids=ledger.ids_for("metrics_analysis", 1))
    assert v.verdict == "valid", v.issues
    assert validate_findings(f, ledger).verdict == "valid"               # no attempt scope: whole ledger (as before)


async def test_unaddressed_anomalies_need_a_structured_reference():
    ledger, ids = await ledger_with_pool_evidence()
    base = findings(ids)
    msgs = lambda v, code: " ".join(i.message for i in v.issues if i.code == code)   # noqa: E731
    v = validate_findings(base, ledger, profile="v2")
    assert "db.pool_utilization" in msgs(v, "unaddressed_anomaly")
    assert "db.acquire_timeouts" not in msgs(v, "unaddressed_anomaly")   # o2 quotes that very series
    # mentioning the query id in the uncertainties is an acknowledgement, not addressing
    v = validate_findings(base.model_copy(update={"uncertainties": ["db.pool_utilization near 1: pool full"]}),
                          ledger, profile="v2")
    assert "db.pool_utilization" not in msgs(v, "unaddressed_anomaly")
    assert "db.pool_utilization" in msgs(v, "anomaly_acknowledged_without_citation")
    # a substring is not a reference
    v = validate_findings(base.model_copy(update={"summary": "see xdb.pool_utilization_v2"}), ledger, profile="v2")
    assert "db.pool_utilization" in msgs(v, "unaddressed_anomaly")
    # an observation of the deviating series addresses it
    s = ledger.get(ids["db.pool_utilization"]).series[0]
    o3 = _one_obs(ids["db.pool_utilization"], id="o3", incident_value=s.incident_mean).observations
    cited = base.model_copy(update={"observations": [*base.observations, *o3]})
    v = validate_findings(cited, ledger, profile="v2")
    assert "db.pool_utilization" not in msgs(v, "unaddressed_anomaly")
    assert "db.pool_utilization" not in msgs(v, "anomaly_acknowledged_without_citation")


async def test_figures_mixed_from_two_series_cannot_fake_a_direction():
    """Review finding: incident_value from series A, baseline_value from series B passed every check."""
    w = window()
    t0 = w.start.timestamp()

    def fn(q, s, e):
        inc = s >= t0
        return [series({"service": "order-service", "pool": "a"}, [10.0] * 2 if inc else [2.0] * 2, s),
                series({"service": "order-service", "pool": "b"}, [40.0] * 2 if inc else [30.0] * 2, s)]
    ctx = make_ctx(FakePrometheus(series_fn=fn), w)
    out = await DatabaseSignalsTool().run(ServiceArgs(service="order-service"), ctx)
    eid = dict(zip([t.id for t in catalog.DATABASE], out.evidence_ids))["db.pool_in_use"]
    fake_decrease = _one_obs(eid, direction="decrease", incident_value=10.0, baseline_value=30.0)   # both rose
    v = validate_findings(fake_decrease, ctx.ledger)
    assert v.verdict == "invalid" and _codes(v, "error") == {"direction_contradicted"}
    assert "figures_from_different_series" in _codes(v, "warning")
    honest = _one_obs(eid, direction="increase", incident_value=10.0, baseline_value=30.0)
    v = validate_findings(honest, ctx.ledger)
    assert v.verdict == "valid_with_warnings" and _codes(v) == {"figures_from_different_series"}
