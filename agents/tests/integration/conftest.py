from __future__ import annotations

import os

import httpx
import pytest

PROMETHEUS_URL = os.environ.get("PROMETHEUS_URL", "http://localhost:9090")
ORCHESTRATOR_URL = os.environ.get("ORCHESTRATOR_URL", "http://localhost:8095")
LOKI_URL = os.environ.get("LOKI_URL", "http://localhost:3100")


def _reachable(url: str) -> bool:
    try:
        return httpx.get(url, timeout=3).status_code == 200
    except httpx.HTTPError:
        return False


@pytest.fixture(scope="session")
def prometheus_url() -> str:
    if not _reachable(f"{PROMETHEUS_URL}/-/ready"):
        pytest.skip(f"Prometheus not reachable at {PROMETHEUS_URL} (start the sandbox: docker compose up -d)")
    return PROMETHEUS_URL


@pytest.fixture(scope="session")
def loki_url() -> str:
    # Not /ready: this Loki answers 503 "Ingester not ready" on /ready while serving queries normally.
    if not _reachable(f"{LOKI_URL}/loki/api/v1/status/buildinfo"):
        pytest.skip(f"Loki not reachable at {LOKI_URL} (start the sandbox: docker compose up -d)")
    return LOKI_URL


@pytest.fixture(scope="session")
def orchestrator() -> tuple[str, str]:
    # Not ORCHESTRATOR_API_TOKEN: tests/conftest.py removes it so unit tests never see real configuration.
    token = os.environ.get("AGENT_TEST_API_TOKEN", "")
    if not token or not _reachable(f"{ORCHESTRATOR_URL}/health"):
        pytest.skip("orchestrator not running or AGENT_TEST_API_TOKEN not set")
    return ORCHESTRATOR_URL, token
