"""Against the real Loki (read-only GETs): the catalogue is valid LogQL for this Loki, the tools run, and the guard
holds on the real streams - including the restricted ones, fetched here by the test itself (never by a tool)."""

from __future__ import annotations

import json
from datetime import timedelta

import httpx
import pytest

from sre_agents.contracts.common import TimeWindow, utcnow
from sre_agents.tools.base import LokiSource, ObservabilitySources, ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.client import CATEGORIZE, LokiReadClient, normalise_streams
from sre_agents.tools.loki.evidence import LokiEvidenceCollector
from sre_agents.tools.loki.guard import ALLOWED_STREAMS, assert_clean, filter_lines, startup_flags
from sre_agents.tools.loki.tools import DatabaseLogsTool, LogSignaturesTool, NoArgs, SignaturesArgs
from sre_agents.topology import APP_SERVICES

pytestmark = pytest.mark.integration

RESTRICTED = ("incident-simulator", "traffic", "traffic-generator", "agent-orchestrator", "unknown", "tests",
              "otel-collector", "grafana", "tempo", "loki", "prometheus", "redis", "postgres-exporter")
LEAK = ("incident-simulator", "traffic-generator", "agent-orchestrator", "scenario", "fault_", "cpu_burn",
        "/internal/", "pg_sleep", "log_file_name")


def _raw_lines(loki_url: str, query: str, hours: int = 48, limit: int = 500):
    end = utcnow()
    r = httpx.get(f"{loki_url}/loki/api/v1/query_range", headers=CATEGORIZE, timeout=60, params={
        "query": query, "start": str(int((end - timedelta(hours=hours)).timestamp() * 1e9)),
        "end": str(int(end.timestamp() * 1e9)), "limit": str(limit), "direction": "backward"})
    r.raise_for_status()
    return normalise_streams(r.json()["data"])


async def test_the_tools_run_on_the_real_loki_and_their_output_is_clean(loki_url):
    end = utcnow().replace(microsecond=0) - timedelta(minutes=1)
    window = TimeWindow(start=end - timedelta(minutes=60), end=end)
    client = LokiReadClient(loki_url, timeout_s=30)
    ctx = ToolContext(window=window, ledger=EvidenceLedger(),
                      sources=ObservabilitySources(loki=LokiSource(client, LokiEvidenceCollector(client))))
    outs = [await LogSignaturesTool().run(SignaturesArgs(), ctx), await DatabaseLogsTool().run(NoArgs(), ctx)]
    await client.aclose()
    assert all(e.status in ("ok", "empty") for e in ctx.ledger.all()), [e.error for e in ctx.ledger.all()]
    blob = json.dumps([o.content for o in outs]).lower() + "".join(r.decode().lower() for r in ctx.ledger.raw.values())
    for marker in LEAK:
        assert marker not in blob, marker


def test_every_entry_of_every_restricted_stream_is_dropped(loki_url):
    seen = 0
    for stream in RESTRICTED:
        assert stream not in ALLOWED_STREAMS
        lines = _raw_lines(loki_url, f'{{service_name="{stream}"}}', limit=200)
        seen += len(lines)
        kept, dropped = filter_lines(lines)
        assert kept == [] and dropped == len(lines), stream
    if seen == 0:
        pytest.skip("no restricted stream has entries in the last 48 h: nothing to prove on real data")


def test_the_real_application_and_database_streams_pass_the_guard_cleanly(loki_url):
    lines = [e for s in (*APP_SERVICES, "postgres") for e in _raw_lines(loki_url, f'{{service_name="{s}"}}')]
    if not lines:
        pytest.skip("no application or database log in the last 48 h")
    kept, _ = filter_lines(lines)
    assert_clean([v for _, v in kept])
    sleeps = [e for e in lines if "pg_sleep" in e.line]
    if sleeps:                                    # pg_sleep present in the real log: it must be masked
        views = [v for _, v in filter_lines(sleeps)[0]]
        assert views and "sleep" not in json.dumps(views).lower()


def test_the_real_start_up_entries_are_recognised_and_show_no_configuration(loki_url):
    lines = [e for s in APP_SERVICES
             for e in _raw_lines(loki_url, f'{{service_name="{s}"}} | event="service_starting"', hours=24 * 7)]
    if not lines:
        pytest.skip("no service_starting entry in the last 7 days")
    assert all(startup_flags(e) == {"internal_admin_enabled", "internal_admin_token"} for e in lines)
    kept, dropped = filter_lines(lines)
    assert dropped == 0 and len(kept) == len(lines)
    views = [v for _, v in kept]
    assert_clean(views)
    assert all(set(v) == {"service", "event", "level"} and v["event"] == "service_starting" for v in views)
