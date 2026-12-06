"""DET-2 - deterministic incident detection for Metrics v3.1, run by the HARNESS after the agent submits.

Pre-registered on 2026-12-03 (``eval-data/campaigns/dynamic-agents-upgrade/pilot-v31-preflight/
DET2-RULE-PREREGISTERED.md``, sha256 0c5c59dd...) BEFORE it was evaluated on any window.  Every threshold and
duration below is copied verbatim from the platform's own SLO alert rules (``observability/prometheus/rules/
platform.yml``, slo-alerts, Phase 1 sandbox): none was chosen from experiment data.

Data: Prometheus ``query_range`` at a 15 s step over the investigation window W and its baseline B (the equal window
just before).  Investigation data only: no label, no ground truth, no scenario, no score is read here.

Levels:
* ``confirmed``  - an SLO alert condition holds on consecutive samples covering >= its ``for`` duration inside W
  (``ContainerRestarting`` has no ``for``: any sample of W where it holds);
* ``persistent`` - no condition confirmed, but a series of the condition metrics (or inbound traffic) stays outside
  its baseline range [min(B), max(B)] for >= 2 min consecutively (2 min = the shortest ``for`` of these alerts);
* ``spike``      - some such series leaves its baseline range, for less than 2 min;
* ``none``       - nothing leaves its baseline range;
* ``unknown``    - Prometheus could not answer: DET-2 decides nothing (the v3.1 summary rule stands).

``n`` consecutive samples cover ``(n - 1) x 15 s`` (a single sample covers 0 s).  Non-finite values (NaN: no data)
are ignored.  A run must be CONSECUTIVE: repeated short excursions separated by in-range samples stay a spike.

Mapping onto the v3.1 contract (``apply_det2``): confirmed -> ``incident_detected = yes``; persistent or spike ->
``uncertain`` (``anomaly_observed = true``); none -> ``no`` (``uncertain`` if the agent still names a suspected cause,
the contract forbidding a cause without an incident).  The agent's own claim is kept in ``harness_adjustments``.
DET-2 never touches the RCA axes (suspected / verified cause, confidence).
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from ...contracts.common import TimeWindow
from ...contracts.findings_v31 import MetricsAnalysisOutputV31

STEP_S = 15
PERSISTENT_MIN_S = 120
Level = Literal["confirmed", "persistent", "spike", "none", "unknown"]


@dataclass(frozen=True)
class SloCondition:
    alert: str
    expr: str            # the alert expression, verbatim
    for_s: int           # the alert's ``for`` (0: none)
    metric: str | None   # the series whose baseline-range excursions are measured (persistent / spike)


SLO_CONDITIONS: tuple[SloCondition, ...] = (
    SloCondition("HighLatencyP95", "service:http_latency_p95:rate1m > 1.5 and service:http_requests:rate1m > 0.5",
                 180, "service:http_latency_p95:rate1m"),
    SloCondition("HighErrorRate", "service:http_error_ratio:rate1m > 0.05 and service:http_requests:rate1m > 0.5",
                 120, "service:http_error_ratio:rate1m"),
    SloCondition("DbPoolSaturated", "service:db_pool_utilization > 0.9", 120, "service:db_pool_utilization"),
    SloCondition("PostgresConnectionsHigh", "postgres:connections_utilization > 0.85", 120,
                 "postgres:connections_utilization"),
    SloCondition("ServiceDown", 'up{job=~"api-gateway|order-service|payment-service|inventory-service|postgres"} == 0',
                 60, None),
    SloCondition("ServiceNotReady", "service_ready == 0", 120, None),
    SloCondition("PaymentSuccessRateLow",
                 "business:payment_success_ratio:rate5m < 0.85 and sum(rate(payments_total[5m])) > 0.05", 300,
                 "business:payment_success_ratio:rate5m"),
    SloCondition("EventConsumerLagging", "event_consumer_lag > 100", 120, "event_consumer_lag"),
    SloCondition("ContainerRestarting", "increase(container_restarts_total[10m]) > 2", 0, None),
)
EXTRA_PERSISTENCE_METRICS: tuple[str, ...] = ("service:http_requests:rate1m",)
_SUBJECT_LABELS = ("service", "container_name", "job", "application_name")


def _subject(labels: dict[str, str]) -> str:
    for k in _SUBJECT_LABELS:
        if labels.get(k):
            return labels[k]
    return "-"


def _values(series: dict[str, Any]) -> list[tuple[float, float]]:
    out = []
    for t, v in series.get("values", []):
        try:
            x = float(v)
        except (TypeError, ValueError):
            continue
        if math.isfinite(x):
            out.append((float(t), x))
    return out


def longest_run_s(times: list[float], step_s: int = STEP_S) -> int:
    """Duration covered by the longest run of consecutive samples (``n`` samples cover ``(n - 1) x step``)."""
    best = cur = 0
    prev: float | None = None
    for t in sorted(times):
        cur = cur + 1 if prev is not None and abs(t - prev - step_s) < 1 else 1
        best = max(best, cur)
        prev = t
    return max(best - 1, 0) * step_s if best else -1


@dataclass
class Det2Result:
    level: Level
    confirmed: list[dict[str, Any]] = field(default_factory=list)
    persistent: list[dict[str, Any]] = field(default_factory=list)
    spikes: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None

    def basis(self, limit: int = 8) -> list[str]:
        if self.level == "unknown":
            return [f"DET-2 unavailable: {self.error}"[:200]]
        items = ([f"{c['alert']} {c['subject']} held {c['held_s']}s (for {c['for_s']}s)" for c in self.confirmed]
                 + [f"{p['metric']} {p['subject']} outside baseline {p['outside_s']}s" for p in self.persistent]
                 + [f"{p['metric']} {p['subject']} spike {p['outside_s']}s" for p in self.spikes])
        return [f"DET-2 level {self.level}", *items[:limit - 1]]


def classify(conditions: dict[str, list[dict[str, Any]]],
             ranges: dict[str, tuple[list[dict[str, Any]], list[dict[str, Any]]]],
             step_s: int = STEP_S) -> Det2Result:
    """Pure classification.  ``conditions``: alert -> matrix of the alert expression over W (only samples where it
    holds are returned by Prometheus).  ``ranges``: metric -> (matrix over B, matrix over W)."""
    res = Det2Result(level="none")
    for c in SLO_CONDITIONS:
        for s in conditions.get(c.alert, []):
            times = [t for t, _ in _values(s)]
            if not times:
                continue
            held = longest_run_s(times, step_s)
            if (c.for_s == 0) or held >= c.for_s:
                res.confirmed.append({"alert": c.alert, "subject": _subject(s.get("metric", {})), "held_s": held,
                                      "for_s": c.for_s})
    for metric, (base, win) in ranges.items():
        base_by = {json.dumps(s.get("metric", {}), sort_keys=True): [v for _, v in _values(s)] for s in base}
        for s in win:
            b = base_by.get(json.dumps(s.get("metric", {}), sort_keys=True))
            vals = _values(s)
            if not b or not vals:
                continue
            lo, hi = min(b), max(b)
            outside = [t for t, v in vals if not (lo <= v <= hi)]
            if not outside:
                continue
            item = {"metric": metric, "subject": _subject(s.get("metric", {})),
                    "outside_s": longest_run_s(outside, step_s), "baseline_range": [lo, hi],
                    "window_max": max(v for _, v in vals)}
            (res.persistent if item["outside_s"] >= PERSISTENT_MIN_S else res.spikes).append(item)
    res.level = ("confirmed" if res.confirmed else "persistent" if res.persistent else "spike" if res.spikes
                 else "none")
    return res


async def assess(client, window: TimeWindow, step_s: int = STEP_S) -> Det2Result:
    """Query Prometheus (read-only, fixed expressions) and classify.  Any failure -> ``unknown``."""
    start: datetime = window.start
    end: datetime = window.end
    base_start = start - (end - start)
    try:
        conditions = {}
        for c in SLO_CONDITIONS:
            data, _ = await client.query_range(c.expr, start, end, step_s)
            conditions[c.alert] = data.get("result", []) if isinstance(data, dict) else []
        ranges = {}
        for metric in [c.metric for c in SLO_CONDITIONS if c.metric] + list(EXTRA_PERSISTENCE_METRICS):
            b, _ = await client.query_range(metric, base_start, start, step_s)
            w, _ = await client.query_range(metric, start, end, step_s)
            ranges[metric] = (b.get("result", []), w.get("result", []))
    except Exception as exc:  # noqa: BLE001 - fail-safe by design: whatever fails, DET-2 decides nothing
        return Det2Result(level="unknown", error=f"{type(exc).__name__}: {str(exc)[:120]}")
    return classify(conditions, ranges, step_s)


def apply_det2(output: MetricsAnalysisOutputV31, det: Det2Result) -> MetricsAnalysisOutputV31:
    """Set the detection axis from DET-2 (harness decision); the RCA axes are never touched."""
    data = output.model_dump(mode="json", exclude={"status", "confidence", "rca_status"})
    adj: list[str] = list(data.get("harness_adjustments") or [])
    data["detection_level"] = det.level
    data["detection_basis"] = det.basis()
    if det.level == "unknown":
        adj.append("DET-2 unavailable: detection left to the summary rule")
        data["harness_adjustments"] = adj[:20]
        return MetricsAnalysisOutputV31.model_validate(data)
    claimed = data["incident_detected"]
    reason = None
    if det.level == "confirmed":
        if data.get("observations"):
            final = "yes"
            data["anomaly_observed"] = True
        else:
            final = "uncertain"
            reason = "an SLO alert condition held, but the report cites no observation"
    elif det.level in ("persistent", "spike"):
        final = "uncertain"
        data["anomaly_observed"] = True
        reason = (f"DET-2: {det.level} deviation without any SLO alert condition held for its duration")
    else:
        final = "no" if data.get("suspected_root_cause") is None else "uncertain"
        if final == "uncertain":
            reason = "DET-2: no deviation from the baseline, yet a cause is suspected"
    if final != claimed:
        adj.append(f"incident_detected {claimed} -> {final} (DET-2 level {det.level}; agent claim kept here)")
    data["incident_detected"] = final
    if final == "uncertain":
        base = data.get("inconclusive_reason") or ""
        if reason and reason not in base:
            data["inconclusive_reason"] = ((base + "; ") if base else "") + reason
        data["inconclusive_reason"] = (data["inconclusive_reason"] or "detection uncertain")[:400]
    data["harness_adjustments"] = adj[:20]
    return MetricsAnalysisOutputV31.model_validate(data)
