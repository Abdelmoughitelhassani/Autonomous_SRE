"""Guard tests on ASTs produced by the real Prometheus 3.4.1 ``/api/v1/parse_query`` (fixtures)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from sre_agents.tools.prometheus import catalog
from sre_agents.tools.prometheus.guard import (
    QueryDenied,
    check_ast,
    choose_step,
    filter_alerts,
    filter_series,
    is_denied_metric,
)
from sre_agents.topology import APP_SERVICES
from tests.fakes import fake_ast

FIXTURES = json.loads((Path(__file__).parents[1] / "fixtures" / "promql_ast_prometheus_3.4.1.json").read_text())
ALLOWED = catalog.ALLOWED_METRICS | {"http_requests_total"}


@pytest.mark.parametrize("name", [k for k in FIXTURES if k.startswith("allowed_")])
def test_real_ast_allowed(name):
    check_ast(FIXTURES[name]["ast"], ALLOWED)


@pytest.mark.parametrize("name", [k for k in FIXTURES if k.startswith("denied_")])
def test_real_ast_denied(name):
    with pytest.raises(QueryDenied):
        check_ast(FIXTURES[name]["ast"], ALLOWED)


@pytest.mark.parametrize("metric", ["fault_injection_active", "incident_scenario_active", "incident_scenario_runs_total",
                                    "incident_action_failures_total", "traffic_load_multiplier", "traffic_target_rps",
                                    "sre_agent_runs_total"])
def test_ground_truth_metrics_are_denied_and_not_in_catalogue(metric):
    assert is_denied_metric(metric)
    assert metric not in catalog.ALLOWED_METRICS


def test_result_filter_drops_ground_truth_plane_series():
    result = [
        {"metric": {"__name__": "up", "job": "order-service"}},
        {"metric": {"__name__": "up", "job": "incident-simulator", "instance": "incident-simulator:8000"}},
        {"metric": {"__name__": "http_requests_total", "service": "incident-simulator"}},
        {"metric": {"__name__": "fault_injection_active", "service": "order-service", "fault": "latency"}},
        {"metric": {"__name__": "traffic_target_rps", "job": "traffic-generator"}},
        {"metric": {"service": "api-gateway"}},
    ]
    kept, dropped = filter_series(result)
    assert dropped == 4
    assert [r["metric"].get("job") or r["metric"].get("service") for r in kept] == ["order-service", "api-gateway"]
    alerts, n = filter_alerts([{"labels": {"alertname": "ServiceDown", "job": "incident-simulator"}},
                               {"labels": {"alertname": "HighErrorRate", "service": "order-service"}}])
    assert n == 1 and alerts[0]["labels"]["alertname"] == "HighErrorRate"


@pytest.mark.parametrize("template", list(catalog.ALL_TEMPLATES.values()), ids=lambda t: t.id)
def test_every_template_renders_and_passes_the_guard(template):
    services = APP_SERVICES if template.needs_service else (None,)
    for svc in services:
        promql = template.render(svc)
        assert "{service}" not in promql and "{services}" not in promql
        check_ast(fake_ast(promql), catalog.ALLOWED_METRICS)
        names = {n for n in re.findall(r"([a-zA-Z_:][a-zA-Z0-9_:]*)\s*[{\[]", re.sub(r'"[^"]*"', '""', promql))
                 if n not in ("by", "rate", "sum", "increase", "changes")}
        assert names <= template.metrics, (template.id, names)


def test_template_render_refuses_bad_service_names():
    t = catalog.ALL_TEMPLATES["golden.error_ratio"]
    for bad in (None, 'order-service"} or vector(1) or {x="', "Order Service", "a" * 60):
        with pytest.raises(ValueError):
            t.render(bad)


def test_catalogue_ids_unique_and_resolution_bounded():
    ids = [t.id for g in catalog.GROUPS.values() for t in g]
    assert len(ids) == len(set(ids))
    assert choose_step(900, 15, 240) == 15
    assert choose_step(3600, 15, 240) == 15
    assert choose_step(3600, 5, 60) == 60
