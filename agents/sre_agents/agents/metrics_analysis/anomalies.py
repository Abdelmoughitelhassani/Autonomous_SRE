"""Metrics v2 deviation rules: does a series deviate from its baseline, and how strongly?

These rules decide what the harness *shows first* to the model and what the validator considers
"evidence that was available".  They flag deviations, never causes: a strong pool-saturation
deviation is a fact about the pool, not a proof that the pool is the root cause.

``deviation`` returns ``None`` (no rule for this query: unknown), ``("flat", "")`` or
``("moderate" | "strong", reason)``.
"""

from __future__ import annotations

from typing import Any

from ...contracts.evidence import Evidence, SeriesSummary
from ...tools.prometheus.families import family_of_query
from ...topology import series_subject

Strength = str


def _n(v: float | None) -> float:
    return 0.0 if v is None else float(v)


def _rule(query_id: str, s: SeriesSummary) -> tuple[Strength, str] | None:
    base, mean, mx, mn, ch = s.baseline_mean, s.incident_mean, s.incident_max, s.incident_min, s.change_ratio
    q = query_id
    # --- inbound RED + health (same thresholds as the v1 triage) -----------------------------------
    if q in ("triage.error_ratio", "golden.error_ratio"):
        if _n(mx) >= 0.02 and (base is None or _n(mean) > 1.5 * _n(base) + 0.005):
            return ("strong" if _n(mean) >= 0.1 else "moderate"), "5xx ratio above baseline"
        return "flat", ""
    if q in ("triage.latency_p95", "golden.latency_p95", "golden.latency_p99"):
        if _n(mean) >= 0.2 and (ch is None or ch >= 0.5):
            return ("strong" if ch is None or ch >= 1.0 else "moderate"), "inbound latency above baseline"
        return "flat", ""
    if q in ("triage.request_rate", "golden.request_rate"):
        if ch is not None and abs(ch) >= 0.5 and max(_n(base), _n(mean)) >= 0.2:
            return "moderate", "request rate changed"
        return "flat", ""
    if q in ("triage.scrape_up", "triage.ready", "rt.up", "rt.ready", "dep.dependency_up"):
        if mn is not None and mn < 1:
            return "moderate", "health check failing at times"
        return "flat", ""
    # --- connection pool ---------------------------------------------------------------------------
    if q in ("triage.db_pool_utilization", "db.pool_utilization"):
        if _n(mx) >= 0.9 or (_n(mean) >= 0.7 and _n(mean) > _n(base) + 0.2):
            return "strong", "connection pool at or near capacity"
        return "flat", ""
    if q in ("triage.db_acquire_timeouts", "db.acquire_timeouts"):
        if _n(mx) > 0 and (_n(base) == 0 or _n(mean) > 2 * _n(base)):
            return "strong", "pool acquire timeouts"
        return "flat", ""
    if q == "db.acquire_wait_p95":
        if _n(mean) >= 0.1 and (ch is None or ch >= 1.0):
            return "strong", "waiting for a pooled connection"
        return "flat", ""
    # --- queries / PostgreSQL ----------------------------------------------------------------------
    if q in ("triage.db_query_latency_p95", "db.query_latency_p95_by_operation"):
        if _n(mean) >= 0.1 and ch is not None and ch >= 1.0:
            return "moderate", "database query latency above baseline"
        return "flat", ""
    if q in ("triage.pg_connections", "pg.connections_utilization"):
        if _n(mx) >= 0.85:
            return "strong", "PostgreSQL connections near max_connections"
        if ch is not None and ch >= 0.5 and _n(mean) >= 0.5:
            return "moderate", "PostgreSQL connections rising"
        return "flat", ""
    if q == "pg.backends_by_state":
        if s.labels.get("state") != "active":
            return None
        if _n(mean) >= 5 and (ch is None or ch >= 1.0):
            return "moderate", "more active PostgreSQL backends"
        return "flat", ""
    # --- outbound calls ------------------------------------------------------------------------------
    if q in ("triage.client_error_ratio", "dep.client_error_ratio"):
        if _n(mx) >= 0.05 and _n(mean) > 1.5 * _n(base) + 0.01:
            return "strong", "outbound calls failing"
        return "flat", ""
    if q in ("triage.client_latency_p95", "dep.client_latency_p95"):
        if _n(mean) >= 0.2 and (ch is None or ch >= 1.0):
            return "moderate", "outbound call latency above baseline"
        return "flat", ""
    if q in ("dep.client_errors_by_type", "dep.client_retries"):
        if _n(mx) > 0 and (_n(base) == 0 or _n(mean) > 2 * _n(base)):
            return ("strong" if _n(mean) >= 0.1 else "moderate"), "outbound failures / retries"
        return "flat", ""
    # --- external payment provider -----------------------------------------------------------------------
    if q == "biz.provider_outcomes":
        if s.labels.get("outcome") in ("timeout", "error"):
            if _n(mx) > 0 and (_n(base) == 0 or _n(mean) > 2 * _n(base)):
                return "strong", f"payment provider calls ending in {s.labels.get('outcome')}"
            return "flat", ""
        return None
    if q == "biz.provider_latency_p95":
        if _n(mean) >= 0.5 and (ch is None or ch >= 1.0):
            return "strong", "payment provider latency above baseline"
        return "flat", ""
    if q == "biz.payment_failures_by_reason":
        if _n(mx) > 0 and (_n(base) == 0 or _n(mean) > 2 * _n(base)):
            return "moderate", f"payment failures ({s.labels.get('reason', '?')})"
        return "flat", ""
    # --- runtime ---------------------------------------------------------------------------------------
    if q == "rt.process_cpu":
        if _n(mean) >= 0.5 and (ch is None or ch >= 1.0):
            return "moderate", "process CPU time above baseline"
        return "flat", ""
    if q in ("triage.container_cpu", "rt.container_cpu"):
        if _n(mean) >= 0.5 and (ch is None or ch >= 0.5):
            return "moderate", "CPU utilisation above baseline"
        return "flat", ""
    if q in ("triage.process_restarts", "rt.process_restarts", "rt.container_restarts"):
        if _n(mx) >= 1:
            return "strong", "process restarted"
        return "flat", ""
    if q in ("triage.consumer_lag", "biz.event_consumer_lag"):
        if _n(mean) >= 50 and (ch is None or ch >= 1.0):
            return "moderate", "consumer lag growing"
        return "flat", ""
    # --- alerts -----------------------------------------------------------------------------------------
    if q == "triage.alerts":
        state = s.labels.get("alertstate", "")
        if _n(mx) >= 1:
            return ("strong" if state == "firing" else "moderate"), f"alert {s.labels.get('alertname', '?')} {state}"
        return "flat", ""
    return None


def deviation(query_id: str, s: SeriesSummary) -> tuple[Strength, str] | None:
    return _rule(query_id, s)


# --- direction of a series (incident vs baseline) ------------------------------------------------------
# Same +/-10 % band as the offline heuristic's own direction rule (llm/offline.py ``_Builder.observe``), so a
# direction it derives from a series is always one this rule accepts.
DIRECTION_REL_TOL = 0.10
DIRECTION_ABS_TOL = 1e-9
SeriesDirection = str      # "increase" | "decrease" | "flat" | "unknown"


def _above(v: float | None, ref: float) -> bool:
    return v is not None and v > ref + abs(ref) * DIRECTION_REL_TOL + DIRECTION_ABS_TOL


def _below(v: float | None, ref: float) -> bool:
    return v is not None and v < ref - abs(ref) * DIRECTION_REL_TOL - DIRECTION_ABS_TOL


def series_shows(direction: str, s: SeriesSummary) -> bool | None:
    """Do this series' statistics show ``direction`` ("increase" / "decrease") between baseline and incident?

    True  - the incident mean moved that way beyond the band, or an extreme did (a spike above the baseline
            maximum for an increase, a dip below the baseline mean for a decrease); a series present only in
            the incident window counts as an increase;
    False - it did not (flat, or moved the other way);
    None  - cannot tell (no incident data).
    """
    inc, base = s.incident_mean, s.baseline_mean
    if inc is None or s.points == 0:
        return None
    if base is None:                     # the series did not exist in the baseline: it appeared
        return direction == "increase"
    if direction == "increase":
        return _above(inc, base) or (s.baseline_max is not None and _above(s.incident_max, s.baseline_max))
    if direction == "decrease":
        return _below(inc, base) or _below(s.incident_min, base)
    raise ValueError(f"not a directional claim: {direction!r}")


def series_direction(s: SeriesSummary) -> SeriesDirection:
    """The direction of the means alone (what a contradicting series did)."""
    inc, base = s.incident_mean, s.baseline_mean
    if inc is None or s.points == 0:
        return "unknown"
    if base is None:
        return "increase"
    if _above(inc, base):
        return "increase"
    if _below(inc, base):
        return "decrease"
    return "flat"


def subject(s: SeriesSummary) -> str | None:
    """The component a series is about (the caller for outbound metrics); see ``topology.series_subject``."""
    return series_subject(s.labels)


def anomalies(evidence: list[Evidence], limit: int = 20) -> list[dict[str, Any]]:
    """Ranked deviations over evidence (strong first), each pointing at its evidence id."""
    items = []
    for ev in evidence:
        if ev.status != "ok":
            continue
        for s in ev.series:
            d = deviation(ev.query_id, s)
            if not d or d[0] == "flat":
                continue
            strength, reason = d
            items.append({
                "service": subject(s), "target": s.labels.get("target"), "query": ev.query_id,
                "family": sorted(family_of_query(ev.query_id))[0], "evidence_id": ev.evidence_id,
                "strength": strength, "reason": reason, "baseline_mean": s.baseline_mean,
                "incident_mean": s.incident_mean, "incident_max": s.incident_max, "change_ratio": s.change_ratio,
                "_score": (10 if strength == "strong" else 0) + min(abs(s.change_ratio or 1.0), 100.0)})
    items.sort(key=lambda a: (-a["_score"], a["service"] or "", a["query"]))
    out = []
    for a in items[:limit]:
        out.append({k: v for k, v in a.items() if not k.startswith("_") and v is not None})
    return out
