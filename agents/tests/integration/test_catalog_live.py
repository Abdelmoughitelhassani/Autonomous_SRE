"""Against the real Prometheus: the catalogue only uses metrics that exist, the guard holds with the real parser,
and nothing from the ground-truth plane reaches an investigation - even while a scenario is running."""

from __future__ import annotations

import json
from datetime import timedelta

import httpx
import pytest

from sre_agents.contracts.common import TimeWindow, utcnow
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.offline import OfflineHeuristicLLM
from sre_agents.service import InvestigationService
from sre_agents.settings import Settings
from sre_agents.store import ReportStore
from sre_agents.tools.prometheus import catalog
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import EvidenceLedger, PrometheusEvidenceCollector
from sre_agents.tools.prometheus.guard import QueryDenied
from sre_agents.topology import APP_SERVICES

pytestmark = pytest.mark.integration

LEAK_MARKERS = ("incident-simulator", "fault_injection", "incident_scenario", "traffic_load_multiplier",
                "traffic-generator", "scenario_id")
EVASIONS = [
    "fault_injection_active", "incident_scenario_active", 'up{job="incident-simulator"}', 'up{job=~"incident.*"}',
    'up{job=~".+"}', '{__name__=~"fault.*"}', '{__name__=~".+",service="order-service"}',
    'label_replace(up{job="api-gateway"}, "job", "incident-simulator", "", "")',
    "max_over_time(incident_scenario_active[5m:30s])", "up or traffic_load_multiplier",
    'http_requests_total{service="incident-simulator"}', "node_cpu_seconds_total",
]


def collector(url: str) -> PrometheusEvidenceCollector:
    return PrometheusEvidenceCollector(PrometheusReadClient(url), max_series=50, max_points=240, min_step_s=15)


def test_every_catalogue_metric_exists_in_prometheus(prometheus_url):
    # Direct call from the *test* (the agent's client cannot list metric names).
    names = set(httpx.get(f"{prometheus_url}/api/v1/label/__name__/values", timeout=10).json()["data"])
    missing = sorted(catalog.ALLOWED_METRICS - names)
    assert not missing, f"catalogue references metrics Prometheus does not have: {missing}"


async def test_every_template_passes_the_real_parser_and_executes(prometheus_url):
    col = collector(prometheus_url)
    ledger = EvidenceLedger()
    end = utcnow()
    window = TimeWindow(start=end - timedelta(minutes=10), end=end)
    for t in catalog.ALL_TEMPLATES.values():
        for svc in (APP_SERVICES if t.needs_service else (None,)):
            ev = await col.collect(t, tool="test", window=window, service=svc, ledger=ledger)
            assert ev.status in ("ok", "empty"), (t.id, svc, ev.error)


@pytest.mark.parametrize("promql", EVASIONS)
async def test_evasion_queries_are_denied_by_the_real_parser(prometheus_url, promql):
    with pytest.raises(QueryDenied):
        await collector(prometheus_url).check(promql)


async def test_investigation_contains_no_ground_truth(prometheus_url, tmp_path):
    """Run a full offline investigation on the live platform and scan everything it produced."""
    settings = Settings(prometheus_url=prometheus_url, data_dir=str(tmp_path))
    svc = InvestigationService(settings, OfflineHeuristicLLM(), PrometheusReadClient(prometheus_url),
                               ReportStore(str(tmp_path)))
    report = svc.submit(IncidentInput(title="integration test incident"))
    await svc.wait(report.investigation_id)
    report = svc.get(report.investigation_id)
    assert report.status == "completed", report.error
    assert report.outcome in ("validated", "validated_with_warnings"), report.validation
    assert report.evidence and report.violations == []
    blob = report.model_dump_json() + "".join(
        p.read_text() for p in (tmp_path / "investigations" / report.investigation_id / "evidence").glob("*.json"))
    blob += json.dumps([r.transcript for r in report.agent_runs])
    for marker in LEAK_MARKERS:
        assert marker not in blob, f"ground-truth marker '{marker}' leaked into the investigation"


def test_ground_truth_plane_exists_so_the_leak_test_is_meaningful(prometheus_url):
    """Sanity: when the simulator profile is up, its series ARE in Prometheus - and are filtered above."""
    r = httpx.get(f"{prometheus_url}/api/v1/query", params={"query": 'up{job="incident-simulator"}'}, timeout=10)
    if not r.json()["data"]["result"]:
        pytest.skip("simulator profile not running: the leak test above ran without a ground-truth plane")
    assert r.json()["data"]["result"][0]["metric"]["job"] == "incident-simulator"
