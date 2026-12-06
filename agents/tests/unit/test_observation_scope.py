"""Validator v2: the service of a cited series comes from its labels / PromQL, not from the observation."""

from __future__ import annotations

import pytest

from sre_agents.contracts.evidence import Evidence
from sre_agents.contracts.findings import MetricsAnalysisOutput
from sre_agents.workflow.validation import validate_findings
from tests.unit.test_series_subject import container_cpu, ev, ledger, process_cpu

ALL = "api-gateway|order-service|payment-service|inventory-service"


def pool(n=10, service="order-service", base=0.1, inc=1.0) -> Evidence:   # labelled, pinned
    return ev(n, "db.pool_utilization", f'service:db_pool_utilization{{service="{service}"}}',
              ({"service": service}, base, inc))


def acquire_wait(n=11, service="order-service", base=0.01, inc=0.5) -> Evidence:
    """``sum by (le)`` drops the service label: only the PromQL tells whose pool this is."""
    return ev(n, "db.acquire_wait_p95", 'histogram_quantile(0.95, sum by (le) '
              f'(rate(db_pool_acquire_duration_seconds_bucket{{service="{service}"}}[1m])))', ({}, base, inc))


def triage_pool(n=12, *rows) -> Evidence:
    return ev(n, "triage.db_pool_utilization", f'service:db_pool_utilization{{service=~"{ALL}"}}', *rows)


def report(service: str | None, e: Evidence, name: str, sub: str, conf: float = 0.55, value_of: int = 0
           ) -> MetricsAnalysisOutput:
    """One observation quoting series ``value_of`` of ``e`` and declaring ``service``; one hypothesis on it."""
    s = e.series[value_of]
    return MetricsAnalysisOutput.model_validate({
        "status": "anomaly_found", "summary": "checkout failing for a while",
        "observations": [{"id": "o1", "statement": f"{e.query_id} deviates", "service": service,
                          "signal": "saturation", "direction": "increase", "baseline_value": s.baseline_mean,
                          "incident_value": s.incident_mean, "evidence_ids": [e.evidence_id]}],
        "hypotheses": [{"id": "h1", "summary": f"{name} {sub} saturated", "category": "database",
                        "component": {"kind": "service", "name": name, "subsystem": sub}, "confidence": conf,
                        "supporting_observation_ids": ["o1"], "refutation_checks": ["metric recovers"]}]})


def check(f: MetricsAnalysisOutput, *evidence: Evidence) -> tuple[str, set[str], set[str]]:
    v = validate_findings(f, ledger(*evidence), profile="v2")
    return (v.verdict, {i.code for i in v.issues if i.severity == "error"},
            {i.code for i in v.issues if i.severity == "warning"})


# 1. another service's evidence, declared as the hypothesis' service ------------------------------------
@pytest.mark.parametrize("conf", [0.55, 0.85])
def test_other_services_strong_evidence_does_not_support_by_declaration(conf):
    verdict, errors, warnings = check(report("api-gateway", pool(), "api-gateway", "db_pool", conf), pool())
    assert verdict == "invalid" and "attribution_unsupported" in errors
    assert "observation_scope_mismatch" in warnings


# 2. the component's own evidence, declared as another service ---------------------------------------------
def test_own_cpu_evidence_is_not_rejected_because_of_a_wrong_declaration():
    cpu = container_cpu()           # docker_stats, container_name="api-gateway", 17 -> 42
    verdict, errors, warnings = check(report("order-service", cpu, "api-gateway", "cpu"), process_cpu(), cpu)
    assert not errors & {"attribution_unsupported", "contradicted_by_own_metrics"}
    assert verdict == "valid_with_warnings" and "observation_scope_mismatch" in warnings


# 3. consistent evidence keeps working --------------------------------------------------------------------
@pytest.mark.parametrize("make,sub", [(container_cpu, "cpu"), (pool, "db_pool"), (acquire_wait, "db_pool")])
def test_consistent_evidence_is_accepted(make, sub):
    e = make()
    name = "api-gateway" if sub == "cpu" else "order-service"
    verdict, errors, warnings = check(report(name, e, name, sub), e, process_cpu())
    assert verdict == "valid", (errors, warnings)


# 4. an unattributable series is attributed to nobody -------------------------------------------------------
@pytest.mark.parametrize("declared", ["order-service", None])
def test_unattributable_series_supports_no_service(declared):
    blind = triage_pool(12, ({}, 0.1, 1.0))        # multi-service selector, label lost
    verdict, errors, warnings = check(report(declared, blind, "order-service", "db_pool"), blind)
    assert verdict == "invalid" and "attribution_unsupported" in errors
    assert "contradicted_by_own_metrics" not in errors
    assert "observation_scope_mismatch" not in warnings            # unknown scope: no claim of a mismatch


# 5. an ambiguous scope does not produce a contradiction ------------------------------------------------------
@pytest.mark.parametrize("promql", [
    f'service:db_pool_utilization{{service=~"{ALL}"}}',
    'service:db_pool_utilization{service="order-service"} or service:db_pool_utilization{service="api-gateway"}',
])
def test_ambiguous_flat_series_is_not_a_contradiction(promql):
    flat = ev(13, "db.pool_utilization", promql, ({}, 0.1, 0.1))
    good = pool()                                               # order-service's own pool, saturated
    verdict, errors, _ = check(report("order-service", good, "order-service", "db_pool"), good, flat)
    assert "contradicted_by_own_metrics" not in errors and verdict != "invalid"
    _, errors, _ = check(report("order-service", flat, "order-service", "db_pool"), flat)
    assert "contradicted_by_own_metrics" not in errors and "attribution_unsupported" in errors


# 6. the contradiction rule is not weakened --------------------------------------------------------------------
def test_flat_own_metrics_still_contradict():
    flat = pool(base=0.2, inc=0.2)
    _, errors, _ = check(report("order-service", flat, "order-service", "db_pool"), flat, acquire_wait(inc=0.01))
    assert "contradicted_by_own_metrics" in errors


def test_quoting_another_services_series_of_a_shared_query_does_not_support():
    """Triage row of order-service quoted for api-gateway, whose own row in the same evidence is flat."""
    tri = triage_pool(12, ({"service": "order-service"}, 0.1, 1.0), ({"service": "api-gateway"}, 0.1, 0.1))
    verdict, errors, warnings = check(report("api-gateway", tri, "api-gateway", "db_pool", value_of=0), tri)
    assert verdict == "invalid" and {"attribution_unsupported", "contradicted_by_own_metrics"} <= errors
    assert "observation_scope_mismatch" in warnings
    # quoting order-service's own row for order-service is fine
    verdict, errors, _ = check(report("order-service", tri, "order-service", "db_pool", value_of=0), tri)
    assert not errors


# 7. evidence without a service label (pool histograms) ------------------------------------------------------
def test_pool_evidence_without_service_label_is_scoped_by_its_promql():
    wait = acquire_wait()           # labels {} ; PromQL pins order-service
    assert check(report("order-service", wait, "order-service", "db_pool"), wait)[0] == "valid"
    verdict, errors, warnings = check(report("api-gateway", wait, "api-gateway", "db_pool"), wait)
    assert "attribution_unsupported" in errors and "observation_scope_mismatch" in warnings
    flat = acquire_wait(base=0.01, inc=0.01)
    assert "contradicted_by_own_metrics" in check(report("order-service", flat, "order-service", "db_pool"),
                                                  flat)[1]
