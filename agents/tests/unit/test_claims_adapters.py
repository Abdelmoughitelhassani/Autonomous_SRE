"""Phase 1: the deterministic adapters Metrics / Logs output -> shared claims (``agents/*/claims.py``)."""

from __future__ import annotations

from sre_agents.agents.logs_analysis import LogsAnalysisAgent, run_logs_investigation
from sre_agents.agents.logs_analysis.claims import CONTRAST_DIRECTION, LOG_SIGNAL, claims_from_logs
from sre_agents.agents.logs_analysis.validation import _row
from sre_agents.agents.metrics_analysis.claims import claims_from_metrics
from sre_agents.contracts.logs_findings import LogsAnalysisOutput
from sre_agents.llm.offline_logs import OfflineLogsLLM
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.loki.stats import contrast
from sre_agents.tools.prometheus.tools import build_registry
from sre_agents.workflow.validation import validate_findings
from tests.loki_fakes import FakeLoki
from tests.unit.test_logs_agent import INCIDENT, WINDOW, ctx_for
from tests.unit.test_validation import findings, ledger_with_pool_evidence


def _with_obs(f, oid, **update):
    return f.model_copy(update={"observations": [o.model_copy(update=update) if o.id == oid else o
                                                 for o in f.observations]})


# --- Metrics ----------------------------------------------------------------------------------------------------
async def test_metrics_claims_are_deterministic_and_every_evidence_id_resolves():
    ledger, ids = await ledger_with_pool_evidence()
    f = findings(ids)
    verdict = validate_findings(f, ledger)
    a = claims_from_metrics(f, ledger, verdict, attempt=1)
    b = claims_from_metrics(f, ledger, verdict, attempt=1)
    assert a == b and a.model_dump_json() == b.model_dump_json()
    assert a.source_agent == "metrics_analysis" and a.report_verdict == "valid" and a.dropped == []
    assert [c.origin.id for c in a.claims] == [o.id for o in f.observations]
    assert a.unresolved(ledger) == []
    for c in a.claims:
        assert c.validation_status == "passed" and c.issue_codes == []
        assert c.period == ledger.get(c.evidence_ids[0]).window
        assert all(m.evidence_id in c.evidence_ids for m in c.measures)


async def test_metrics_measures_are_ledger_statistics_not_model_figures():
    ledger, ids = await ledger_with_pool_evidence()
    f = findings(ids)
    cs = claims_from_metrics(f, ledger, validate_findings(f, ledger))
    o1 = next(c for c in cs.claims if c.origin.id == "o1")
    s = ledger.get(ids["db.pool_in_use"]).series[0]
    assert (o1.component, o1.signal, o1.direction) == ("order-service", "saturation", "increase")
    assert [(m.baseline_value, m.incident_value) for m in o1.measures] == [(s.baseline_mean, s.incident_mean)]
    # a figure within the validator's 5 % tolerance is reported as the ledger's exact value
    near = _with_obs(f, "o1", incident_value=s.incident_mean * 1.03)
    m = claims_from_metrics(near, ledger, validate_findings(near, ledger)).claims[0].measures[0]
    assert m.incident_value == s.incident_mean


async def test_an_invented_figure_yields_no_measure_and_a_failed_claim():
    ledger, ids = await ledger_with_pool_evidence()
    bad = _with_obs(findings(ids), "o1", incident_value=42.0)
    cs = claims_from_metrics(bad, ledger, validate_findings(bad, ledger))
    o1 = cs.claims[0]
    assert o1.measures == []                                    # 42.0 is in no series: nothing is invented
    assert o1.validation_status == "failed" and "value_mismatch" in o1.issue_codes
    assert cs.report_verdict == "invalid"


async def test_unresolvable_evidence_is_dropped_never_cited():
    ledger, ids = await ledger_with_pool_evidence()
    f = findings(ids)
    partly = _with_obs(f, "o1", evidence_ids=[ids["db.pool_in_use"], "ev-deadbeef00"])
    cs = claims_from_metrics(partly, ledger, validate_findings(partly, ledger))
    assert cs.claims[0].evidence_ids == [ids["db.pool_in_use"]] and cs.unresolved(ledger) == []
    assert cs.claims[0].validation_status == "failed" and "unknown_evidence" in cs.claims[0].issue_codes
    none = _with_obs(f, "o1", evidence_ids=["ev-deadbeef00"], incident_value=None, baseline_value=None)
    cs = claims_from_metrics(none, ledger, validate_findings(none, ledger))
    assert [c.origin.id for c in cs.claims] == ["o2"]
    assert [(d.origin.id, d.reason, d.cited) for d in cs.dropped] == [("o1", "no_resolvable_evidence",
                                                                       ["ev-deadbeef00"])]


async def test_an_observation_without_figure_nor_service_gets_no_measure():
    ledger, ids = await ledger_with_pool_evidence()
    vague = _with_obs(findings(ids), "o2", incident_value=None, baseline_value=None, service=None)
    o2 = claims_from_metrics(vague, ledger, None).claims[1]
    assert o2.measures == [] and o2.component is None
    assert o2.validation_status == "not_validated"
    with_service = _with_obs(vague, "o2", service="order-service")
    o2 = claims_from_metrics(with_service, ledger, None).claims[1]
    assert o2.component == "order-service" and len(o2.measures) == 1


async def test_no_findings_no_claims():
    ledger, _ = await ledger_with_pool_evidence()
    assert claims_from_metrics(None, ledger, None) is None


# --- Logs -------------------------------------------------------------------------------------------------------
async def _offline_logs():
    agent = LogsAnalysisAgent(AgentRuntime(OfflineLogsLLM(), build_registry()))
    ctx = ctx_for(FakeLoki().transport())
    result, _ = await run_logs_investigation(agent, ctx, "0" * 32, INCIDENT, WINDOW)
    assert result.output is not None and result.output.findings, result.validation
    return result, ctx.ledger


async def test_logs_claims_are_deterministic_and_every_evidence_id_resolves():
    result, ledger = await _offline_logs()
    a = claims_from_logs(result.output, ledger, result.validation, attempt=result.metadata.attempts)
    b = claims_from_logs(result.output, ledger, result.validation, attempt=result.metadata.attempts)
    assert a == b and a.source_agent == "logs_analysis" and a.dropped == []
    assert a.unresolved(ledger) == [] and all(e.startswith("lg-") for e in a.evidence_ids())
    out = result.output
    assert [c.origin.id for c in a.claims] == [f.id for f in out.findings] + [p.id for p in out.persistent_issues]
    for f, c in zip(out.findings, a.claims):
        assert (c.component, c.anomaly_type, c.signal) == (f.service, f.anomaly_type, LOG_SIGNAL[f.anomaly_type])
        assert c.agent_confidence == f.confidence and c.validation_status in ("passed", "passed_with_warnings")


async def test_logs_measures_and_direction_come_from_the_ledger_rows():
    result, ledger = await _offline_logs()
    cs = claims_from_logs(result.output, ledger, result.validation)
    checked = 0
    for c in cs.claims:
        classes = []
        for m in c.measures:
            ev = ledger.get(m.evidence_id)
            row, _ = _row(ev, m.labels)
            inc, base = (row.incident_count, row.baseline_count) if m.labels else (ev.entries, ev.baseline_entries)
            assert (m.incident_value, m.baseline_value) == (inc, base) and m.unit == "lines"
            classes.append(contrast(inc, base)[0] if base is not None else None)
            checked += 1
        if c.measures and None not in classes and len({CONTRAST_DIRECTION[x] for x in classes}) == 1:
            assert c.direction == CONTRAST_DIRECTION[classes[0]]
    assert checked


async def test_logs_adapter_ignores_the_models_numbers():
    result, ledger = await _offline_logs()
    data = result.output.model_dump(mode="json")
    obs = data["findings"][0]["observations"][0]
    obs["incident_count"], obs["baseline_count"] = 999_999, 0           # what a model could have written
    tampered = LogsAnalysisOutput.model_validate(data)
    honest = claims_from_logs(result.output, ledger, None).claims[0].measures
    lied = claims_from_logs(tampered, ledger, None).claims[0].measures
    assert lied == honest and all(m.incident_value != 999_999 for m in lied)


async def test_logs_items_without_resolvable_evidence_are_dropped():
    result, ledger = await _offline_logs()
    data = result.output.model_dump(mode="json")
    f0 = data["findings"][0]
    f0["evidence_ids"] = ["lg-ffffffffff"]
    for o in f0["observations"]:
        o["evidence_id"] = "lg-ffffffffff"
    cs = claims_from_logs(LogsAnalysisOutput.model_validate(data), ledger, None)
    assert f0["id"] in [d.origin.id for d in cs.dropped]
    assert f0["id"] not in [c.origin.id for c in cs.claims] and cs.unresolved(ledger) == []
    assert claims_from_logs(None, ledger, None) is None
