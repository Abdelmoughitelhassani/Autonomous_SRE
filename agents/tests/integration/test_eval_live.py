"""Against the real Prometheus: a reconstructed capture replays exactly what a live collection returns."""

from __future__ import annotations

from datetime import timedelta

import pytest

from sre_agents.contracts.common import TimeWindow, utcnow
from sre_agents.tools.prometheus import catalog
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import EvidenceLedger, PrometheusEvidenceCollector
from sre_eval.capture import ReplayTransport
from sre_eval.sweep import capture_window, collector_settings

pytestmark = pytest.mark.integration


async def test_capture_then_offline_replay_matches_live(prometheus_url):
    end = utcnow().replace(microsecond=0) - timedelta(minutes=2)
    window = TimeWindow(start=end - timedelta(minutes=5), end=end)       # fully in the past: stable samples
    cap = await capture_window(prometheus_url, window, source="reconstructed_from_tsdb")
    cs = collector_settings()
    live = PrometheusEvidenceCollector(PrometheusReadClient(prometheus_url), **cs)
    replay_t = ReplayTransport(cap)
    offline = PrometheusEvidenceCollector(PrometheusReadClient("http://prometheus:9090", transport=replay_t), **cs)
    for tid in ("triage.error_ratio", "triage.db_pool_utilization", "triage.alerts", "pg.connections_utilization"):
        t = catalog.ALL_TEMPLATES[tid]
        a = await live.collect(t, tool="t", window=window, ledger=EvidenceLedger())
        b = await offline.collect(t, tool="t", window=window, ledger=EvidenceLedger())
        assert a.evidence_id == b.evidence_id and a.raw_sha256 == b.raw_sha256, tid
    assert replay_t.misses == []
