"""Which component a series is about: container-stats series (``job="docker"``) and the v2 contradiction rule."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from sre_agents.agents.metrics_analysis.anomalies import anomalies, subject
from sre_agents.contracts.evidence import Evidence, SeriesSummary
from sre_agents.contracts.findings import MetricsAnalysisOutput
from sre_agents.tools.prometheus.evidence import EvidenceLedger
from sre_agents.topology import series_subject
from sre_agents.workflow.validation import validate_findings
from tests.fakes import window

W = window()
# docker_stats labels as captured from Prometheus (pass5), without the per-container IDs
DOCKER = {"job": "docker", "instance": "otel-collector:8889", "container_runtime": "docker",
          "otel_scope_name": "github.com/open-telemetry/opentelemetry-collector-contrib/receiver/dockerstatsreceiver"}


@pytest.mark.parametrize("labels,expected", [
    ({**DOCKER, "container_name": "api-gateway"}, "api-gateway"),
    ({**DOCKER, "container_name": "order-service"}, "order-service"),
    ({**DOCKER}, None),                                               # no container_name: not "docker"
    ({**DOCKER, "container_name": ""}, None),
    ({**DOCKER, "container_name": "postgres"}, None),                 # infrastructure container
    ({**DOCKER, "container_name": "otel-collector"}, None),
    ({**DOCKER, "container_name": "3f2a9c1d7e4b"}, None),             # container ID, not a name
    ({"job": "api-gateway", "instance": "api-gateway:8000"}, "api-gateway"),   # rt.process_cpu
    ({"service": "order-service", "job": "order-service"}, "order-service"),
    ({"service": "order-service", "target": "payment-service"}, "order-service"),
    ({"job": "postgres"}, "postgres"),                                # exporter scraped as its own job
    ({}, None),
])
def test_series_subject(labels, expected):
    assert series_subject(labels) == expected
    assert subject(SeriesSummary(labels=labels, points=1, incident_mean=1, incident_min=1, incident_max=1,
                                 incident_last=1)) == expected


def ev(n: int, query_id: str, promql: str, *rows: tuple[dict[str, str], float, float]) -> Evidence:
    return Evidence(
        evidence_id=f"ev-{n:010x}", tool="test", query_id=query_id, description=query_id, unit="", promql=promql,
        window=W, baseline_window=None, step_s=15, executed_at=datetime(2026, 10, 17, tzinfo=UTC), status="ok",
        series=[SeriesSummary(labels=labels, points=10, incident_mean=inc, incident_min=inc, incident_max=inc,
                              incident_last=inc, baseline_mean=base, baseline_max=base,
                              change_ratio=(inc - base) / max(abs(base), 1e-9)) for labels, base, inc in rows])


def process_cpu(n=1, service="api-gateway", base=0.05, inc=0.05) -> Evidence:   # stable application CPU
    return ev(n, "rt.process_cpu", f'rate(process_cpu_seconds_total{{job="{service}"}}[1m])',
              ({"job": service, "instance": f"{service}:8000"}, base, inc))


def container_cpu(n=2, service="api-gateway", base=17.0, inc=42.0, labels=None) -> Evidence:
    return ev(n, "rt.container_cpu", f'container_cpu_utilization_ratio{{container_name="{service}"}}',
              (labels if labels is not None else {**DOCKER, "container_name": service}, base, inc))


def triage_cpu(n=3, *rows) -> Evidence:   # multi-service selector: the PromQL does not pin the scope
    return ev(n, "triage.container_cpu",
              'container_cpu_utilization_ratio{container_name=~"api-gateway|order-service|payment-service|'
              'inventory-service"}', *rows)


def ledger(*evidence: Evidence) -> EvidenceLedger:
    out = EvidenceLedger()
    for e in evidence:
        out.add(e)
    return out


def cpu_findings(e: Evidence, service: str | None = "api-gateway", conf: float = 0.55) -> MetricsAnalysisOutput:
    s = e.series[0]
    return MetricsAnalysisOutput.model_validate({
        "status": "anomaly_found", "summary": "checkout failing for a while",
        "observations": [{"id": "o1", "statement": "container CPU increased", "service": service,
                          "signal": "saturation", "direction": "increase", "baseline_value": s.baseline_mean,
                          "incident_value": s.incident_mean, "evidence_ids": [e.evidence_id]}],
        "hypotheses": [{"id": "h1", "summary": "api-gateway is CPU-saturated", "category": "compute",
                        "component": {"kind": "service", "name": "api-gateway", "subsystem": "cpu"},
                        "confidence": conf, "supporting_observation_ids": ["o1"],
                        "refutation_checks": ["CPU utilisation flat"]}]})


def codes(f: MetricsAnalysisOutput, led: EvidenceLedger, severity: str = "error") -> set[str]:
    return {i.code for i in validate_findings(f, led, profile="v2").issues if i.severity == severity}


def test_rising_docker_cpu_is_attributed_to_its_container_not_to_docker():
    led = ledger(process_cpu(), container_cpu(), container_cpu(4, "order-service", 20.0, 21.0))
    found = {(a["service"], a["query"]) for a in anomalies(led.all())}
    assert ("api-gateway", "rt.container_cpu") in found
    assert all(a.get("service") != "docker" for a in anomalies(led.all()))


def test_stable_process_cpu_does_not_contradict_a_rising_container_cpu():
    """pass5, h3: rt.process_cpu flat, docker CPU of the same container 17 -> 42."""
    cpu = container_cpu()
    f = cpu_findings(cpu)
    v = validate_findings(f, ledger(process_cpu(), cpu), profile="v2")
    assert "contradicted_by_own_metrics" not in {i.code for i in v.issues}
    assert v.verdict != "invalid", v.issues


def test_own_metrics_all_flat_are_still_a_contradiction():
    """Control: with the docker CPU of the same container flat too, the rule still rejects the claim."""
    cpu = container_cpu(base=17.0, inc=17.5)
    assert "contradicted_by_own_metrics" in codes(cpu_findings(cpu), ledger(process_cpu(), cpu))


def test_docker_series_of_another_service_is_out_of_scope():
    """order-service's container CPU rising does not rescue a claim about api-gateway's CPU."""
    other = container_cpu(2, "order-service", 17.0, 42.0)
    f = cpu_findings(other, service=None)
    assert {"attribution_unsupported", "contradicted_by_own_metrics"} <= codes(f, ledger(process_cpu(), other))


@pytest.mark.parametrize("labels", [dict(DOCKER), {**DOCKER, "container_name": "postgres"}])
def test_unattributable_series_neither_contradict_nor_support(labels):
    """A docker series that cannot be tied to api-gateway counts neither for nor against it."""
    flat = triage_cpu(3, (labels, 17.0, 17.0))
    f = cpu_findings(flat, service=None)
    c = codes(f, ledger(flat))
    assert "contradicted_by_own_metrics" not in c        # no own series: nothing to contradict with
    assert "attribution_unsupported" in c                # ... and nothing to support the claim either
    rising = triage_cpu(3, (labels, 17.0, 42.0))
    c = codes(cpu_findings(rising, service=None), ledger(process_cpu(), rising))
    assert "contradicted_by_own_metrics" in c            # the unattributed rise does not offset the flat own CPU
    assert all(a.get("service") is None for a in anomalies([rising]))


def test_docker_series_without_container_name_is_scoped_by_its_own_promql():
    """rt.container_cpu pins container_name="api-gateway" in the PromQL: that scope is reliable."""
    cpu = container_cpu(labels=dict(DOCKER))
    assert "contradicted_by_own_metrics" not in codes(cpu_findings(cpu), ledger(process_cpu(), cpu))
