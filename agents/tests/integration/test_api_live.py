"""Against the running orchestrator container (docker compose -f agents/compose.yaml up -d)."""

from __future__ import annotations

import time

import httpx
import pytest

pytestmark = pytest.mark.integration


def test_running_service_investigates_and_returns_evidence(orchestrator):
    url, token = orchestrator
    auth = {"Authorization": f"Bearer {token}"}
    assert httpx.get(f"{url}/ready", timeout=5).json()["prometheus"] is True
    assert httpx.post(f"{url}/investigations", json={"title": "no token"}, timeout=5).status_code == 401
    assert httpx.post(f"{url}/investigations", json={"title": "smuggled", "scenario_id": "x"},
                      headers=auth, timeout=5).status_code == 422

    r = httpx.post(f"{url}/investigations", json={"title": "live API test"}, headers=auth, timeout=10)
    assert r.status_code == 202
    iid = r.json()["investigation_id"]
    deadline = time.time() + 900   # 2 attempts x AGENT_TIMEOUT_S with a rate-limited provider
    while time.time() < deadline:
        body = httpx.get(f"{url}/investigations/{iid}", headers=auth, timeout=10).json()
        if body["status"] in ("completed", "failed"):
            break
        time.sleep(2)
    assert body["status"] == "completed", body.get("error")
    assert body["findings"] is not None and body["evidence"]
    for o in body["findings"]["observations"]:
        for ev in o["evidence_ids"]:
            assert httpx.get(f"{url}/investigations/{iid}/evidence/{ev}", headers=auth, timeout=10).status_code == 200
