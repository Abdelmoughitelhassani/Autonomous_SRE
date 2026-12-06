"""LOKI_URL, the Logs agent in the service and in /ready: secure wiring, isolation from Metrics, contained failures."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from sre_agents import service as service_module
from sre_agents.api import create_app
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.base import LLMError
from sre_agents.llm.offline import OfflineHeuristicLLM
from sre_agents.llm.offline_logs import OfflineLogsLLM
from sre_agents.llm.scripted import ScriptedLLM
from sre_agents.service import InvestigationService
from sre_agents.settings import ConfigError, Settings
from sre_agents.store import ReportStore
from sre_agents.tools.loki.client import ALLOWED_PATHS, LokiReadClient
from tests.loki_fakes import END, FakeLoki
from tests.unit.test_api import AUTH, TOKEN, wait_done
from tests.unit.test_workflow import POOL_INCIDENT, platform

INCIDENT = {"title": "checkout failing", "detected_at": END.isoformat(),
            "alerts": [{"alertname": "HighErrorRate", "service": "order-service", "severity": "critical"}]}


# --- LOKI_URL ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("url,normalised", [("http://loki:3100", "http://loki:3100"),
                                            ("http://loki:3100/", "http://loki:3100"),
                                            ("HTTP://LOKI:3100", "http://loki:3100"), ("", "")])
def test_loki_url_accepts_only_the_loki_service(url, normalised):
    assert Settings(loki_url=url).loki_url == normalised


@pytest.mark.parametrize("url", [
    "https://loki:3100", "http://loki", "http://loki:3101", "http://loki:80", "ftp://loki:3100",
    "http://loki:3100/loki/api/v1/query", "http://loki:3100/?x=1", "http://loki:3100/#f", "http://loki:abc",
    "http://u:p@loki:3100", "http://evil@loki:3100", "http://loki:3100@evil.example", "http://loki.evil:3100",
    "http://prometheus:3100", "http://localhost:3100", "http://127.0.0.1:3100", "http://incident-simulator:3100",
    "http://[::1]:3100", "loki:3100", "//loki:3100",
])
def test_loki_url_rejects_everything_else(url):
    with pytest.raises(ValidationError):
        Settings(loki_url=url)


def test_loki_stays_forbidden_for_the_other_urls():
    with pytest.raises(ValidationError):
        Settings(prometheus_url="http://loki:3100")
    with pytest.raises(ValidationError):
        Settings(llm_base_url="https://loki/v1")


def test_loki_url_and_logs_settings_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("LOKI_URL", "http://loki:3100")
    monkeypatch.setenv("LOGS_AGENT_ENABLED", "true")
    monkeypatch.setenv("LOGS_MAX_TOOL_CALLS", "5")
    s = Settings()
    assert s.loki_url == "http://loki:3100" and s.logs_agent_enabled and s.logs_budget().max_tool_calls == 5
    s.check_logs()


def test_enabling_the_logs_agent_needs_loki_url():
    with pytest.raises(ConfigError, match="LOKI_URL"):
        Settings(logs_agent_enabled=True).check_logs()
    with pytest.raises(ConfigError):
        create_app(Settings(logs_agent_enabled=True, orchestrator_api_token=SecretStr(TOKEN)))


def test_by_default_there_is_no_loki_access():
    s = Settings()
    assert s.loki_url == "" and not s.logs_agent_enabled


# --- service ----------------------------------------------------------------------------------------------
def _service(tmp_path, *, enabled: bool, loki: FakeLoki | httpx.MockTransport | None = None, logs_llm=None):
    settings = Settings(data_dir=str(tmp_path), log_level="WARNING", logs_agent_enabled=enabled,
                        loki_url="http://loki:3100" if enabled else "")
    transport = loki.transport() if isinstance(loki, FakeLoki) else loki
    client = LokiReadClient(settings.loki_url or "http://loki:3100", transport=transport) if transport else None
    prom = platform(POOL_INCIDENT)
    svc = InvestigationService(settings, OfflineHeuristicLLM(), prom.client(), ReportStore(str(tmp_path)),
                               loki=client, logs_llm=logs_llm or OfflineLogsLLM())
    return svc, prom


async def _run(svc: InvestigationService):
    report = svc.submit(IncidentInput.model_validate(INCIDENT))
    await svc.wait(report.investigation_id)
    return svc.get(report.investigation_id)


async def test_disabled_logs_agent_changes_nothing(tmp_path):
    fake = FakeLoki()
    svc, _ = _service(tmp_path, enabled=False, loki=fake)
    assert svc.logs_agent is None
    report = await _run(svc)
    assert [a.agent for a in report.agent_findings] == ["metrics_analysis"]
    assert all(e.source == "prometheus" for e in report.evidence) and fake.requests == []


async def test_the_logs_agent_runs_alone_after_metrics_and_shares_only_the_ledger(tmp_path, monkeypatch):
    seen = {}
    real = service_module.run_logs_investigation

    async def spy(agent, ctx, *a, **k):
        seen["sources"] = ctx.sources
        return await real(agent, ctx, *a, **k)
    monkeypatch.setattr(service_module, "run_logs_investigation", spy)

    base, _ = _service(tmp_path / "a", enabled=False)
    without = await _run(base)
    fake = FakeLoki()
    svc, prom = _service(tmp_path / "b", enabled=True, loki=fake)
    report = await _run(svc)
    assert seen["sources"].prometheus is None and seen["sources"].loki is not None
    assert report.status == "completed" and report.outcome == without.outcome
    assert report.findings == without.findings and report.validation == without.validation   # Metrics unchanged
    metrics, logs = report.agent_findings
    assert metrics.agent == "metrics_analysis" and logs.agent == "logs_analysis"
    assert logs.output_model == "LogsAnalysisOutput" and logs.findings.status == "anomaly_found"
    assert logs.validation.verdict == "valid"
    assert {r.agent for r in report.agent_runs} == {"metrics_analysis", "logs_analysis"}
    assert {e.source for e in report.evidence} == {"prometheus", "loki"}
    assert set(fake.paths()) <= ALLOWED_PATHS and all("loki" not in p for p in prom.paths())
    lg = next(e.evidence_id for e in report.evidence if e.source == "loki")
    assert svc.store.load_raw(report.investigation_id, lg) is not None
    stored = svc.store.load(report.investigation_id)
    assert stored.agent_findings[1].findings == logs.findings


def _down(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("connection refused", request=request)


async def test_loki_down_is_a_controlled_logs_result_not_a_failed_investigation(tmp_path):
    svc, _ = _service(tmp_path, enabled=True, loki=httpx.MockTransport(_down))
    report = await _run(svc)
    assert report.status == "completed" and report.outcome == "validated" and report.findings is not None
    logs = report.agent_findings[1]
    assert logs.findings.status == "insufficient_data" and logs.findings.limitations.failed_queries
    assert all(e.status == "error" for e in report.evidence if e.source == "loki")


async def test_an_llm_failure_of_the_logs_agent_stays_on_its_entry(tmp_path):
    svc, _ = _service(tmp_path, enabled=True, loki=FakeLoki(),
                      logs_llm=ScriptedLLM([LLMError("quota", retryable=False)]))
    report = await _run(svc)
    assert report.status == "completed" and report.outcome == "validated"
    logs = report.agent_findings[1]
    assert logs.findings is None and logs.validation is None
    assert next(r for r in report.agent_runs if r.agent == "logs_analysis").status == "failed"


async def test_a_crash_of_the_logs_workflow_never_fails_the_investigation(tmp_path, monkeypatch):
    async def boom(*a, **k):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(service_module, "run_logs_investigation", boom)
    svc, _ = _service(tmp_path, enabled=True, loki=FakeLoki())
    report = await _run(svc)
    assert report.status == "completed" and report.outcome == "validated" and report.findings is not None
    assert report.agent_findings[1].findings is None and report.error == "logs agent: RuntimeError"


async def test_cancellation_is_not_swallowed(tmp_path, monkeypatch):
    async def cancelled(*a, **k):
        raise asyncio.CancelledError()
    monkeypatch.setattr(service_module, "run_logs_investigation", cancelled)
    svc, _ = _service(tmp_path, enabled=True, loki=FakeLoki())
    report = svc.submit(IncidentInput.model_validate(INCIDENT))
    with pytest.raises(asyncio.CancelledError):
        await svc.wait(report.investigation_id)


# --- /ready -----------------------------------------------------------------------------------------------
def _client(tmp_path, *, enabled: bool, transport=None):
    settings = Settings(orchestrator_api_token=SecretStr(TOKEN), data_dir=str(tmp_path), log_level="WARNING",
                        logs_agent_enabled=enabled, loki_url="http://loki:3100" if enabled else "")
    loki = LokiReadClient("http://loki:3100", transport=transport) if transport else None
    return TestClient(create_app(settings, llm=OfflineHeuristicLLM(), prometheus=platform(POOL_INCIDENT).client(),
                                 loki=loki))


def test_ready_reports_loki_without_depending_on_it(tmp_path):
    with _client(tmp_path / "a", enabled=False) as c:
        body = c.get("/ready").json()
        assert body["ready"] and body["loki"] == {"enabled": False}
    with _client(tmp_path / "b", enabled=True, transport=FakeLoki().transport()) as c:
        r = c.get("/ready")
        assert r.status_code == 200 and r.json()["loki"] == {"enabled": True, "available": True, "detail": "ok"}
    with _client(tmp_path / "c", enabled=True, transport=httpx.MockTransport(_down)) as c:
        r = c.get("/ready")
        assert r.status_code == 200 and r.json()["ready"] is True
        assert r.json()["loki"] == {"enabled": True, "available": False, "detail": "loki unreachable: ConnectError"}


def test_ready_does_not_trust_lokis_own_ready_endpoint(tmp_path):
    fake = FakeLoki()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ready":
            return httpx.Response(503, text="Ingester not ready")
        return fake.handler(request)
    with _client(tmp_path, enabled=True, transport=httpx.MockTransport(handler)) as c:
        assert c.get("/ready").json()["loki"]["available"] is True
    assert "/ready" not in fake.paths()
    assert any(r.url.params.get("query", "").startswith("sum by") for r in fake.requests)


def test_the_api_serves_logs_findings_and_their_guarded_raw_evidence(tmp_path):
    with _client(tmp_path, enabled=True, transport=FakeLoki().transport()) as c:
        iid = c.post("/investigations", json=INCIDENT, headers=AUTH).json()["investigation_id"]
        body = wait_done(c, iid)
        logs = body["agent_findings"][1]
        assert logs["agent"] == "logs_analysis" and logs["findings"]["status"] == "anomaly_found"
        eid = logs["findings"]["findings"][0]["evidence_ids"][0]
        raw = c.get(f"/investigations/{iid}/evidence/{eid}", headers=AUTH)
        assert raw.status_code == 200 and set(raw.json()) == {"guarded", "logql", "response_sha256"}


# --- source errors in the report (harness-produced, optional, backward compatible) ---------------------------
async def test_loki_errors_reach_the_report_as_source_errors_never_as_evidence(tmp_path):
    svc, _ = _service(tmp_path, enabled=True, loki=httpx.MockTransport(_down))
    report = await _run(svc)
    metrics, logs = report.agent_findings
    assert metrics.source_errors == []
    assert len(logs.source_errors) == 4 and all(e.source == "loki" for e in logs.source_errors)
    assert {e.service for e in logs.source_errors} == {"api-gateway", "order-service", "payment-service",
                                                       "inventory-service"}
    assert not logs.findings.findings and not logs.findings.persistent_issues      # never positive evidence
    stored = svc.store.load(report.investigation_id)
    assert stored.agent_findings[1].source_errors == logs.source_errors


async def test_source_errors_survive_a_crash_of_the_logs_workflow(tmp_path, monkeypatch):
    real = service_module.run_logs_investigation

    async def crash_after_queries(agent, ctx, *a, **k):
        await real(agent, ctx, *a, **k)            # the queries ran (and failed), then the workflow crashes
        raise RuntimeError("unexpected")
    monkeypatch.setattr(service_module, "run_logs_investigation", crash_after_queries)
    svc, _ = _service(tmp_path, enabled=True, loki=httpx.MockTransport(_down))
    report = await _run(svc)
    logs = report.agent_findings[1]
    assert logs.findings is None and report.error == "logs agent: RuntimeError"
    assert logs.source_errors and all("unreachable" in e.error for e in logs.source_errors)


def test_agent_findings_without_source_errors_serialise_as_before():
    from sre_agents.contracts.report import AgentFindings, SourceError
    old = {"agent": "metrics_analysis", "output_model": None, "findings": None, "validation": None}
    entry = AgentFindings.model_validate(old)                     # an entry written before the field existed
    assert entry.source_errors == [] and entry.model_dump(mode="json") == old
    assert "source_errors" not in entry.model_dump_json()
    err = SourceError(evidence_id="lg-0123456789", source="loki", query_id="logs.signature_counts",
                      service="order-service", error="loki unreachable: ConnectError")
    with_err = AgentFindings(agent="logs_analysis", source_errors=[err])
    assert AgentFindings.model_validate_json(with_err.model_dump_json()) == with_err


def test_persistence_thresholds_come_from_the_settings(monkeypatch):
    monkeypatch.setenv("LOGS_PERSISTENT_MIN_LINES", "4")
    monkeypatch.setenv("LOGS_PERSISTENT_MIN_PER_MIN", "0.5")
    monkeypatch.setenv("LOGS_PERSISTENT_REQUIRED_PER_MIN", "0.1")
    t = Settings().logs_thresholds()
    assert (t.min_lines, t.min_per_min) == (4, 0.5)
    assert t.required_per_min == 0.5                          # never below the reporting minimum
    assert Settings(_env_file=None).logs_thresholds().eligible_lines(2.5) >= 4
