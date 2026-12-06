"""Build a capture for a time window by running the WHOLE catalogue (v1 + v2 templates, every service).

``source="live"``                    : the window is now (an investigation running at the same time).
``source="reconstructed_from_tsdb"`` : the window is in the past; Prometheus still holds the samples
                                       (7 d retention), so the queries return what an agent would
                                       have seen, give or take samples ingested late.

The requests go through the agent's own collector (same parse_query AST check, same step, same keys),
so a replay serves exactly what the agent will ask for.  ``/api/v1/alerts`` is not historical: for a
past window it is reconstructed from the ``ALERTS`` series at the window end (``activeAt`` unknown).
"""

from __future__ import annotations

import json
import uuid

import httpx

from sre_agents.contracts.common import TimeWindow
from sre_agents.settings import Settings
from sre_agents.tools.prometheus import catalog
from sre_agents.tools.prometheus.client import PrometheusReadClient
from sre_agents.tools.prometheus.evidence import EvidenceLedger, PrometheusEvidenceCollector
from sre_agents.topology import APP_SERVICES

from .capture import Capture, CaptureMeta, CaptureSource, Interaction, RecordingTransport


def collector_settings(settings: Settings | None = None) -> dict[str, int]:
    s = settings or Settings()
    return {"max_series": s.prom_max_series, "max_points": s.prom_max_points, "min_step_s": s.prom_min_step_s}


async def capture_window(prometheus_url: str, window: TimeWindow, *, source: CaptureSource,
                         settings: Settings | None = None,
                         transport: httpx.AsyncBaseTransport | None = None) -> Capture:
    """``transport``: the real transport by default; tests inject a fake Prometheus."""
    cs = collector_settings(settings)
    capture = Capture(meta=CaptureMeta(capture_id=uuid.uuid4().hex[:12], source=source, window=window,
                                       collector=cs))
    rec = RecordingTransport(transport or httpx.AsyncHTTPTransport(), capture)
    client = PrometheusReadClient(prometheus_url, transport=rec)
    collector = PrometheusEvidenceCollector(client, **cs)
    ledger = EvidenceLedger()
    errors = 0
    try:
        for t in catalog.ALL_TEMPLATES.values():
            for svc in (APP_SERVICES if t.needs_service else (None,)):
                ev = await collector.collect(t, tool="capture", window=window, service=svc, ledger=ledger)
                errors += ev.status == "error"
        await _alerts_at(prometheus_url, window, capture, transport)
    finally:
        await client.aclose()
    capture.meta.notes.append(f"{len(capture.interactions)} interactions, {errors} query errors")
    if source == "reconstructed_from_tsdb":
        capture.meta.notes.append("alerts endpoint reconstructed from ALERTS series at window end (activeAt unknown)")
    return capture


async def _alerts_at(prometheus_url: str, window: TimeWindow, capture: Capture,
                     transport: httpx.AsyncBaseTransport | None = None) -> None:
    """Record /api/v1/alerts as it was at the window end (raw: the agent's guard filters it on replay)."""
    async with httpx.AsyncClient(base_url=prometheus_url, timeout=10, transport=transport) as http:
        r = await http.get("/api/v1/query", params={"query": 'ALERTS{alertstate=~"firing|pending"}',
                                                    "time": f"{window.end.timestamp():.3f}"})
        result = r.json().get("data", {}).get("result", [])
    alerts = [{"labels": {k: v for k, v in s["metric"].items() if k not in ("__name__", "alertstate")},
               "annotations": {}, "state": s["metric"].get("alertstate", ""), "activeAt": "", "value": "1"}
              for s in result]
    capture.interactions.append(Interaction(
        method="GET", path="/api/v1/alerts", params={}, status=200,
        body=json.dumps({"status": "success", "data": {"alerts": alerts}})))
