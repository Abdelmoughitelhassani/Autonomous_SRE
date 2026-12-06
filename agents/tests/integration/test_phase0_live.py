"""Phase 0 (P4) tools against the REAL Prometheus (read-only, 2026-12-05): robust scan, executable catalogue,
client / server pairs - the guard, the denied-series filter and the evidence records of the real stack."""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta

import pytest
from pydantic import ValidationError

from sre_agents.contracts.common import TimeWindow, utcnow
from sre_agents.tools.base import ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import PrometheusEvidenceCollector
from sre_agents.tools.prometheus.guard import QueryDenied
from sre_agents.tools.prometheus.p0 import (CatalogQueryArgs, CompareClientServerTool, PairArgs,
                                             RunCatalogQueryTool, ScanAnomaliesRobustTool)
from sre_agents.tools.prometheus.tools import NoArgs

DENIED = ("fault_", "incident-simulator", "chaos")


def run(tool, args, url):
    async def go():
        client = PrometheusReadClient(url)
        try:
            end = utcnow() - timedelta(seconds=30)
            ctx = ToolContext.for_prometheus(TimeWindow(start=end - timedelta(minutes=5), end=end), EvidenceLedger(),
                                             client, PrometheusEvidenceCollector(client, max_series=50,
                                                                                  max_points=240, min_step_s=15))
            out = await tool.run(args, ctx)
            return out, ctx
        finally:
            await client.aclose()
    return asyncio.run(go())


def _no_denied(ctx: ToolContext, content: dict) -> None:
    text = json.dumps(content) + "".join(str(v) for v in ctx.ledger.raw.values())
    assert not any(d in text for d in DENIED)


def test_robust_scan_live(prometheus_url):
    out, ctx = run(ScanAnomaliesRobustTool(), NoArgs(), prometheus_url)
    c = out.content
    assert c["tool"] == "scan_anomalies_robust" and out.evidence_ids
    assert all(ctx.ledger.get(i) is not None for i in out.evidence_ids)
    for a in c["anomalies"]:
        assert a["evidence_id"] in out.evidence_ids and a["severity"] >= 3.5
    _no_denied(ctx, c)


def test_catalogue_query_live_and_refusals(prometheus_url):
    out, ctx = run(RunCatalogQueryTool(), CatalogQueryArgs(query_id="rt.container_cpu", service="order-service"),
                   prometheus_url)
    assert out.content["status"] == "ok" and len(out.evidence_ids) == 1
    _no_denied(ctx, out.content)
    with pytest.raises(QueryDenied) as e:
        run(RunCatalogQueryTool(), CatalogQueryArgs(query_id="rt.no_such_query"), prometheus_url)
    assert e.value.kind == "unknown_metric"
    for bad in ('up{job="incident-simulator"}', "rate(x[1m])", "fault_injection_active"):
        with pytest.raises(ValidationError):                    # PromQL never reaches the collector
            CatalogQueryArgs(query_id=bad)


def test_client_server_pairs_live(prometheus_url):
    out, ctx = run(CompareClientServerTool(), PairArgs(), prometheus_url)
    edges = out.content["edges"]
    assert edges and all({"caller", "callee", "comparable"} <= set(e) for e in edges)
    assert any(e["caller"] == "api-gateway" and e["callee"] == "order-service" for e in edges)
    _no_denied(ctx, out.content)
