"""Metrics v2: saturation + alerts triage, attribution / independence / contradiction validation."""

from __future__ import annotations

import json

import pytest

from sre_agents.agents.metrics_analysis import PROFILES, MetricsAnalysisAgent, build_spec
from sre_agents.agents.metrics_analysis.anomalies import anomalies, deviation
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.evidence import SeriesSummary
from sre_agents.contracts.findings import MetricsAnalysisOutput
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.offline import OfflineHeuristicLLM
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.settings import Settings
from sre_agents.tools.prometheus import catalog
from sre_agents.tools.prometheus.families import attribution_families, family_of_query
from sre_agents.tools.prometheus.tools import (
    DatabaseSignalsTool,
    GoldenSignalsTool,
    NoArgs,
    RuntimeSignalsTool,
    ServiceArgs,
    TriageV2Tool,
    build_registry,
)
from sre_agents.workflow.graph import run_investigation
from sre_agents.workflow.validation import validate_findings
from tests.fakes import FakePrometheus, make_ctx, series, window

W = window()
T0 = W.start.timestamp()


def pool_incident(promql: str, start: float, end: float):
    """order-service pool exhausted; PostgreSQL itself healthy (connections flat, query latency flat)."""
    inc = start >= T0
    if promql.startswith("ALERTS"):
        rows = [series({"alertname": "DbPoolSaturated", "service": "order-service", "alertstate": "firing"}, [1] * 4,
                       start)] if inc else []
        rows.append(series({"alertname": "ServiceDown", "job": "incident-simulator", "alertstate": "firing"}, [1] * 4,
                           start))
        return rows
    svc_vals = {
        "db_pool_utilization": {"order-service": (0.1, 1.0), "inventory-service": (0.1, 0.1)},
        "db_pool_acquire_timeouts": {"order-service": (0.0, 2.0)},
        "http_error_ratio": {"order-service": (0.0, 0.6), "api-gateway": (0.0, 0.3)},
        "http_latency_p95": {"order-service": (0.05, 5.0)},
        "db_pool_connections": {"order-service": (2, 10)},
    }
    for frag, per in svc_vals.items():
        if frag in promql:
            return [series({"service": s}, [v[1] if inc else v[0]] * 4, start) for s, v in per.items()]
    if "connections_utilization" in promql:
        return [series({}, [0.3] * 4, start)]
    if "start_time" in promql or "restarts" in promql:
        return [series({"service": "order-service"}, [0.0] * 4, start)]
    if "up{" in promql or "service_ready" in promql or "dependency_up" in promql:
        return [series({"service": "order-service"}, [1.0] * 4, start)]
    return [series({"service": "order-service"}, [0.1] * 4, start)]


def fake() -> FakePrometheus:
    return FakePrometheus(series_fn=pool_incident)


# --- triage v2 -------------------------------------------------------------------------------------
async def test_triage_v2_surfaces_saturation_and_alerts_without_ground_truth_plane():
    ctx = make_ctx(fake(), W)
    out = await TriageV2Tool().run(NoArgs(), ctx)
    queries = {ctx.ledger.get(e).query_id for e in out.evidence_ids}
    assert {t.id for t in catalog.TRIAGE} | {t.id for t in catalog.TRIAGE_V2} == queries
    found = anomalies([ctx.ledger.get(e) for e in out.evidence_ids])
    keys = {(a["service"], a["query"]) for a in found if a["strength"] == "strong"}
    assert ("order-service", "triage.db_pool_utilization") in keys
    assert ("order-service", "triage.db_acquire_timeouts") in keys
    assert any(a["query"] == "triage.alerts" and "DbPoolSaturated" in a["reason"] for a in found)
    assert "incident-simulator" not in json.dumps(out.content)            # guard still filters ALERTS


def test_v2_catalogue_uses_only_allowlisted_metrics_and_families():
    for t in catalog.TRIAGE_V2:
        assert t.metrics <= catalog.ALLOWED_METRICS
        assert family_of_query(t.id) and not (family_of_query(t.id) & {t.id})
    assert attribution_families("database", "db_pool") == frozenset({"postgres"})


@pytest.mark.parametrize("query,labels,base,inc,expected", [
    ("triage.db_pool_utilization", {}, 0.1, 1.0, "strong"),
    ("triage.db_pool_utilization", {}, 0.1, 0.2, "flat"),
    ("pg.connections_utilization", {}, 0.3, 0.29, "flat"),
    ("pg.backends_by_state", {"state": "active"}, 1.5, 8.7, "moderate"),
    ("pg.backends_by_state", {"state": "idle"}, 30, 20, None),
    ("triage.process_restarts", {}, 0.0, 0.1, "flat"),
    ("golden.in_progress", {}, 0.1, 14.0, None),                 # no rule -> unknown, never "flat"
])
def test_deviation_rules(query, labels, base, inc, expected):
    s = SeriesSummary(labels=labels, points=4, incident_mean=inc, incident_min=inc, incident_max=inc,
                      incident_last=inc, baseline_mean=base, change_ratio=(inc - base) / max(abs(base), 1e-9))
    d = deviation(query, s)
    assert (d[0] if d else None) == expected


# --- validator v2 ----------------------------------------------------------------------------------
async def ledger_and_ids():
    ctx = make_ctx(fake(), W)
    ids = {}
    for tool, args in ((TriageV2Tool(), NoArgs()), (DatabaseSignalsTool(), ServiceArgs(service="order-service")),
                       (RuntimeSignalsTool(), ServiceArgs(service="order-service")),
                       (GoldenSignalsTool(), ServiceArgs(service="order-service"))):
        out = await tool.run(args, ctx)
        for e in out.evidence_ids:
            ids.setdefault(ctx.ledger.get(e).query_id, e)
    return ctx.ledger, ids


def obs(oid, ids, query, service, base, inc, signal="database"):
    return {"id": oid, "statement": f"{query} deviates", "service": service, "signal": signal,
            "direction": "increase", "baseline_value": base, "incident_value": inc, "evidence_ids": [ids[query]]}


def findings(observations, hypotheses, status="anomaly_found", uncertainties=()):
    return MetricsAnalysisOutput.model_validate({"status": status, "summary": "checkout failing for a while",
                                                 "observations": observations, "hypotheses": hypotheses,
                                                 "uncertainties": list(uncertainties)})


def hyp(hid, kind, name, sub, conf, support, category="database", contra=()):
    comp = {"kind": kind, "name": name}
    if sub:
        comp["subsystem"] = sub
    return {"id": hid, "summary": f"{name} {sub}", "component": comp, "category": category, "confidence": conf,
            "supporting_observation_ids": support, "contradicting_observation_ids": list(contra),
            "refutation_checks": ["x recovers"]}


async def test_postgres_blamed_through_a_failing_dependency_check_is_rejected():
    """The two PARTIAL Groq runs: pool metrics + dep.dependency_up, conclusion 'PostgreSQL'."""
    ledger, ids = await ledger_and_ids()
    o = [obs("o1", ids, "db.pool_utilization", "order-service", 0.1, 1.0),
         obs("o2", ids, "db.acquire_timeouts", "order-service", 0.0, 2.0),
         obs("o3", ids, "triage.error_ratio", "order-service", 0.0, 0.6, "errors")]
    f = findings(o, [hyp("h1", "database", "postgres", "db_pool", 0.9, ["o1", "o2", "o3"])])
    assert validate_findings(f, ledger).verdict == "valid"                       # v1 accepts it
    v2 = validate_findings(f, ledger, profile="v2")
    assert v2.verdict == "invalid" and "attribution_unsupported" in {i.code for i in v2.issues}


async def test_postgres_with_its_own_flat_metrics_is_contradicted():
    ledger, ids = await ledger_and_ids()
    o = [obs("o1", ids, "pg.connections_utilization", None, 0.3, 0.3, "saturation")]
    f = findings(o, [hyp("h1", "database", "postgres", "db_pool", 0.6, ["o1"])])
    codes = {i.code for i in validate_findings(f, ledger, profile="v2").issues}
    assert "contradicted_by_own_metrics" in codes


async def test_process_blamed_on_readiness_only_is_rejected():
    ledger, ids = await ledger_and_ids()
    o = [obs("o1", ids, "triage.ready", "order-service", 1.0, 1.0, "availability"),
         obs("o2", ids, "triage.request_rate", "order-service", 0.1, 0.1, "traffic")]
    f = findings(o, [hyp("h1", "service", "order-service", "process", 0.82, ["o1", "o2"], "process")])
    codes = {i.code for i in validate_findings(f, ledger, profile="v2").issues if i.severity == "error"}
    assert {"attribution_unsupported", "contradicted_by_own_metrics"} <= codes


async def test_correct_pool_diagnosis_is_accepted_and_independence_is_enforced():
    ledger, ids = await ledger_and_ids()
    o = [obs("o1", ids, "db.pool_utilization", "order-service", 0.1, 1.0),
         obs("o2", ids, "db.acquire_timeouts", "order-service", 0.0, 2.0),
         obs("o3", ids, "triage.error_ratio", "order-service", 0.0, 0.6, "errors")]
    good = findings(o, [hyp("h1", "service", "order-service", "db_pool", 0.85, ["o1", "o2", "o3"])])
    assert validate_findings(good, ledger, profile="v2").verdict in ("valid", "valid_with_warnings")
    single = findings(o, [hyp("h1", "service", "order-service", "db_pool", 0.85, ["o1", "o2"])])
    codes = {i.code for i in validate_findings(single, ledger, profile="v2").issues}
    assert "overconfident_single_family" in codes                              # two pool metrics = one family


async def test_ignored_strong_resource_deviation_blocks_a_confident_wrong_hypothesis():
    """'request handling saturated' while the same service's pool is saturated in the evidence."""
    ledger, ids = await ledger_and_ids()
    o = [obs("o1", ids, "golden.error_ratio", "order-service", 0.0, 0.6, "errors"),
         obs("o2", ids, "golden.latency_p95", "order-service", 0.05, 5.0, "latency"),
         obs("o3", ids, "rt.ready", "order-service", 1.0, 1.0, "availability")]
    f = findings(o, [hyp("h1", "service", "order-service", "request_handling", 0.8, ["o1", "o2", "o3"], "compute")])
    issues = validate_findings(f, ledger, profile="v2").issues
    assert any(i.code == "ignored_strong_evidence" and "pool" in i.message for i in issues)
    # the same pool deviation discussed in the uncertainties is no longer "ignored"
    f2 = findings(o, f.model_dump()["hypotheses"], uncertainties=[
        "pool signals (db.acquire_timeouts, db.pool_utilization, db.acquire_wait_p95, triage.db_pool_utilization, "
        "triage.db_acquire_timeouts) deviate too; not excluded"])
    assert "ignored_strong_evidence" not in {i.code for i in validate_findings(f2, ledger, profile="v2").issues}


async def test_low_confidence_alternatives_only_warn():
    ledger, ids = await ledger_and_ids()
    o = [obs("o1", ids, "db.pool_utilization", "order-service", 0.1, 1.0),
         obs("o2", ids, "triage.error_ratio", "order-service", 0.0, 0.6, "errors")]
    f = findings(o, [hyp("h1", "service", "order-service", "db_pool", 0.75, ["o1", "o2"]),
                     hyp("h2", "database", "postgres", "db_queries", 0.4, ["o2"])])
    v = validate_findings(f, ledger, profile="v2")
    assert v.verdict != "invalid", v.issues
    assert any(i.code == "attribution_unsupported" and i.severity == "warning" for i in v.issues)


async def test_v1_validation_is_unchanged_by_v2():
    ledger, ids = await ledger_and_ids()
    o = [obs("o1", ids, "db.pool_utilization", "order-service", 0.1, 1.0)]
    f = findings(o, [hyp("h1", "database", "postgres", "db_pool", 0.6, ["o1"])])
    codes = {i.code for i in validate_findings(f, ledger).issues}
    assert not codes & {"attribution_unsupported", "contradicted_by_own_metrics", "overconfident_single_family",
                        "ignored_strong_evidence", "unaddressed_anomaly"}
    with pytest.raises(ValueError):
        validate_findings(f, ledger, profile="v3")


# --- profiles / workflow ---------------------------------------------------------------------------
def test_profiles_and_defaults():
    assert Settings().metrics_profile == "v2"
    assert PROFILES["v1"].prompt_version != PROFILES["v2"].prompt_version
    assert build_spec(Budget(), "v2").version == "0.2.0" and build_spec(Budget()).version == "0.1.0"
    assert "triage_overview_v2" not in build_spec(Budget(), "v2").allowed_tools      # harness-only tool
    with pytest.raises(ValueError):
        MetricsAnalysisAgent(AgentRuntime(OfflineHeuristicLLM(), build_registry()), Budget(), profile="v9")


async def test_v2_workflow_offline_end_to_end_and_compact_triage_message():
    ctx = make_ctx(fake(), W)
    llm = OfflineHeuristicLLM()
    agent = MetricsAnalysisAgent(AgentRuntime(llm, build_registry()), Budget(), profile="v2")
    state = await run_investigation(agent, ctx, "3" * 32, IncidentInput(title="checkout failing"), W)
    top = state["findings"].hypotheses[0]
    assert (top.component.name, top.component.subsystem) == ("order-service", "db_pool")
    assert state["outcome"] in ("validated", "validated_with_warnings"), state["validation"]
    user = next(m["content"] for m in state["agent_runs"][0].transcript if m["role"] == "user")
    triage = json.loads(user.split("TRIAGE_JSON: ", 1)[1].splitlines()[0])
    assert triage["anomalies"] and triage["flat"] and "evidence" not in triage   # no duplicated detail block
    assert len(triage["anomalies"]) <= 12
    assert all(a["evidence_id"].startswith("ev-") and "incident_mean" in a for a in triage["anomalies"])
    ledger_ids = {e.evidence_id for e in ctx.ledger.all()}
    assert {a["evidence_id"] for a in triage["anomalies"]} <= ledger_ids
