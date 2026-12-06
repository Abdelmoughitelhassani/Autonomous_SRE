from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from sre_agents.api import create_app
from sre_agents.llm.offline import OfflineHeuristicLLM
from sre_agents.settings import Settings
from tests.unit.test_workflow import POOL_INCIDENT, platform

TOKEN = "test-token-" + "x" * 20
AUTH = {"Authorization": f"Bearer {TOKEN}"}
INCIDENT = {"title": "checkout failing", "detected_at": "2026-10-17T10:00:00Z",
            "alerts": [{"alertname": "HighErrorRate", "service": "order-service", "severity": "critical"}]}


@pytest.fixture
def client(tmp_path):
    settings = Settings(orchestrator_api_token=SecretStr(TOKEN), data_dir=str(tmp_path), log_level="WARNING")
    prom = platform(POOL_INCIDENT)
    app = create_app(settings, llm=OfflineHeuristicLLM(), prometheus=prom.client())
    with TestClient(app) as c:
        c.prom = prom
        yield c


def wait_done(client, iid, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        body = client.get(f"/investigations/{iid}", headers=AUTH).json()
        if body["status"] in ("completed", "failed"):
            return body
        time.sleep(0.05)
    raise AssertionError("investigation did not finish")


def test_open_endpoints(client):
    assert client.get("/health").json()["status"] == "ok"
    ready = client.get("/ready").json()
    assert ready["ready"] and ready["prometheus"]
    metrics = client.get("/metrics").text
    assert "sre_agent_runs_total" in metrics and TOKEN not in metrics


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong"}, {"Authorization": TOKEN}])
def test_protected_endpoints_need_the_token(client, headers):
    assert client.post("/investigations", json=INCIDENT, headers=headers).status_code == 401
    assert client.get("/investigations", headers=headers).status_code == 401
    assert client.get("/investigations/" + "0" * 32, headers=headers).status_code == 401


@pytest.mark.parametrize("extra", [{"scenario_id": "db_pool_exhaustion"}, {"ground_truth": {"root_cause": "x"}},
                                   {"window": {"start": "2026-10-17T08:00:00Z", "end": "2026-10-17T10:00:00Z"}}])
def test_submission_rejects_ground_truth_fields_and_bad_windows(client, extra):
    assert client.post("/investigations", json={**INCIDENT, **extra}, headers=AUTH).status_code == 422


def test_full_investigation_lifecycle(client):
    r = client.post("/investigations", json=INCIDENT, headers=AUTH)
    assert r.status_code == 202
    iid = r.json()["investigation_id"]
    body = wait_done(client, iid)
    assert body["status"] == "completed" and body["outcome"] == "validated"
    assert body["findings"]["hypotheses"][0]["component"]["subsystem"] == "db_pool"
    assert body["evidence"] and all(e["promql"] for e in body["evidence"])
    assert body["agent_runs"][0]["transcript"] == []          # hidden unless asked
    full = client.get(f"/investigations/{iid}?include_transcript=true", headers=AUTH).json()
    assert full["agent_runs"][0]["transcript"]
    ev = body["findings"]["observations"][0]["evidence_ids"][0]
    raw = client.get(f"/investigations/{iid}/evidence/{ev}", headers=AUTH)
    assert raw.status_code == 200 and "incident" in raw.json() and "baseline" in raw.json()
    assert [s["investigation_id"] for s in client.get("/investigations", headers=AUTH).json()] == [iid]
    # the orchestrator only ever talked to Prometheus read endpoints
    assert set(client.prom.paths()) <= {"/-/ready", "/api/v1/parse_query", "/api/v1/query_range"}


@pytest.mark.parametrize("path", ["/investigations/..%2F..%2Fetc", "/investigations/" + "0" * 32,
                                  "/investigations/" + "0" * 32 + "/evidence/..%2Freport"])
def test_unknown_or_malicious_ids_are_404(client, path):
    assert client.get(path, headers=AUTH).status_code == 404
