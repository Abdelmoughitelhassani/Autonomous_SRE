from __future__ import annotations

import os

import pytest

# Unit tests must never read a developer's real configuration (and never need a key).  The values are
# kept aside, in memory only, for the opt-in live LLM tests (tests/live, LLM_LIVE_TESTS=1).
_LLM_VARS = ("LLM_API_KEY", "LLM_PROVIDER", "LLM_MODEL", "LLM_BASE_URL", "ORCHESTRATOR_API_TOKEN")
LIVE_ENV: dict[str, str | None] = {var: os.environ.pop(var, None) for var in _LLM_VARS}

from tests.fakes import FakePrometheus


@pytest.fixture
def prom() -> FakePrometheus:
    return FakePrometheus()
