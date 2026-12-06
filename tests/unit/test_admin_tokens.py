"""Bearer-token checks of the fault-injection surfaces (cloud-readiness phase B, 2026-11-26).

Every admin surface compares the token in constant time (hmac.compare_digest) and rejects every request when
no token is configured.  The services' /internal/faults and the simulator API are exercised in test_common.py
and test_simulator_engine.py; the traffic generator's /control is covered here.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sandbox.traffic.traffic_generator import LoadControl, build_control_app

ROOT = Path(__file__).resolve().parents[2]
ADMIN_SOURCES = ["sandbox/common/sre_common/faults.py", "sandbox/simulator/app/main.py",
                 "sandbox/traffic/traffic_generator.py"]


@pytest.mark.parametrize("rel", ADMIN_SOURCES)
def test_admin_tokens_are_compared_in_constant_time(rel):
    src = (ROOT / rel).read_text(encoding="utf-8")
    assert "hmac.compare_digest(" in src, rel
    assert '!= f"Bearer' not in src and '== f"Bearer' not in src, rel


@pytest.mark.parametrize("header, expected", [
    (None, 401), ("Bearer nope", 401), ("Bearer secre", 401), ("Bearer secret2", 401), ("secret", 401),
    ("Bearer secret", 200),
])
def test_traffic_control_requires_the_exact_token(header, expected):
    client = TestClient(build_control_app(LoadControl(10), admin_enabled=True, token="secret"))
    headers = {"Authorization": header} if header is not None else {}
    assert client.get("/control", headers=headers).status_code == expected


def test_traffic_control_rejects_everything_without_a_configured_token():
    client = TestClient(build_control_app(LoadControl(10), admin_enabled=True, token=""))
    assert client.get("/control").status_code == 401
    assert client.get("/control", headers={"Authorization": "Bearer "}).status_code == 401


def test_traffic_control_is_absent_when_the_admin_surface_is_disabled():
    client = TestClient(build_control_app(LoadControl(10), admin_enabled=False, token="secret"))
    assert client.get("/control", headers={"Authorization": "Bearer secret"}).status_code == 404
    assert client.get("/health").status_code == 200
