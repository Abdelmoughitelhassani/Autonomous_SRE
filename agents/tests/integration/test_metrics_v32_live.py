"""Metrics v3.2 against the REAL Prometheus parser (read-only): the refusal kinds the v3.2 runtime relies on.

Pilot r2 W07 wrote catalogue query ids as PromQL ("triage.client_latency_p95"): Prometheus' own parser must reject
them as SYNTAX (recoverable), while a denied component stays a SECURITY refusal whatever the profile.
"""

from __future__ import annotations

import asyncio

import pytest

from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import PrometheusEvidenceCollector
from sre_agents.tools.prometheus.explore import EXPLORE_ALLOWED
from sre_agents.tools.prometheus.guard import QueryDenied

CASES = [
    ("triage.client_latency_p95", "syntax"),
    ("rt.container_cpu", "syntax"),
    ("rate(container_cpu_usage_seconds_total[1m])", "unknown_metric"),
    ('up{job="incident-simulator"}', "security"),
    ("fault_injection_active", "security"),
    ('label_replace(up, "a", "b", "c", "d")', "security"),
    # final code review (2026-12-05): mixed and unparsable texts with a security signal stay SECURITY
    ('nope_total + up{job="incident-simulator"}', "security"),
    ('{__name__=~"fault.+"}', "security"),
    ('{__name__=~"fault.+"', "security"),                     # unparsable + name regex
    ('up{job=~"incident.*"', "security"),                     # unparsable + identity regex reaching a denied job
    ("label_replace(up", "security"),                         # unparsable + label-rewriting function
    ("rate(http_requests_total[1m]", "syntax"),               # unparsable, nothing denied: recoverable
]


@pytest.mark.parametrize(("promql", "kind"), CASES)
def test_real_parser_refusal_kinds(prometheus_url, promql, kind):
    async def check():
        client = PrometheusReadClient(prometheus_url)
        try:
            with pytest.raises(QueryDenied) as e:
                await PrometheusEvidenceCollector(client, max_series=50, max_points=240, min_step_s=15).check(promql, EXPLORE_ALLOWED)
            return e.value.kind
        finally:
            await client.aclose()
    assert asyncio.run(check()) == kind


def test_a_valid_allowlisted_query_is_not_refused(prometheus_url):
    async def check():
        client = PrometheusReadClient(prometheus_url)
        try:
            return await PrometheusEvidenceCollector(client, max_series=50, max_points=240, min_step_s=15).check(
                'service:db_pool_utilization{service="order-service"}', EXPLORE_ALLOWED)
        finally:
            await client.aclose()
    assert asyncio.run(check()) is not None
