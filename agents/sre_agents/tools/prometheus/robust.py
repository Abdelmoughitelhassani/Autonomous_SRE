"""Robust deviation statistics over raw Prometheus points (Phase 0 / P4, 2026-12-05).  Deterministic, no LLM.

Why: the v2/v3.x triage ranks deviations by ``change_ratio`` = (incident mean - baseline mean) / |baseline mean|.
A ratio is not comparable across signal families (a latency x199 and a CPU x22 say nothing about which moved more
*relative to its own normal noise*), explodes on near-zero baselines (clamped at 1e6) and ignores how variable the
baseline already was.  This module scores every series against the dispersion of its OWN baseline.

Rules (fixed a priori, before any benchmark run; generic by unit, never by scenario, service or metric name):

* centre and dispersion of the baseline: median ``m`` and MAD (median absolute deviation), scaled to a standard
  deviation for normal data (x 1.4826).
* scale = max(1.4826 * MAD, ABS_FLOOR[unit], REL_FLOOR * |m|).  The floors keep a constant baseline (MAD = 0, e.g. an
  error ratio stuck at 0) from producing an infinite score: a change must exceed the unit's smallest meaningful step
  (ABS_FLOOR) and 5 % of the baseline level (REL_FLOOR) to count.  When the floor is the binding term the status is
  ``constant_baseline`` (the score is then a distance in floor units, not in observed noise units).
* robust z of a point x: (x - m) / scale.  ``severity`` = |z| of the incident point at the 75th percentile of the
  absolute deviations: a quarter of the incident window is at least that far from normal.  A single spike does not
  make a severity; a sustained shift or a flapping that covers >= 25 % of the window does.
* ``within_normal`` = severity < Z_ANOMALY (3.5, the usual modified-z outlier threshold of Iglewicz & Hoaglin).
* ``onset``: the first incident point that starts a run of ONSET_RUN (2) consecutive points beyond Z_ANOMALY on the
  same side as the deviation.  ``None`` when there is no such run: no onset is ever invented.
* not scored (``severity`` None): ``insufficient_data`` (fewer than MIN_BASELINE_POINTS baseline points or
  MIN_INCIDENT_POINTS incident points) and ``no_baseline`` (the series did not exist in the baseline: it appeared).
"""

from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

MAD_TO_SIGMA = 1.4826
Z_ANOMALY = 3.5
Z_STRONG = 10.0
# "strong" also needs a MATERIAL change: |incident median - baseline median| >= STRONG_MIN_RELATIVE x the larger of
# |baseline median| and the unit's absolute floor (x1.5 or more for a positive series).  A very stable baseline makes
# a small drift look extreme in z (dev control W11 of dynamic-compare-2026-12: p95 0.193 s -> 0.258 s, +33%, z=11.8);
# set on the DEVELOPMENT lot, Phase 0, 2026-12-05 - the held-out lot measures it.
STRONG_MIN_RELATIVE = 0.5
REL_FLOOR = 0.05
ONSET_RUN = 2
MIN_BASELINE_POINTS = 5
MIN_INCIDENT_POINTS = 4
SEVERITY_QUANTILE = 0.75
SEVERITY_CAP = 1000.0        # display / sort bound only (a floor-scaled score can be huge)

# Smallest meaningful step per catalogue unit (operations convention, not fitted to any data).
ABS_FLOOR: dict[str, float] = {
    "ratio": 0.01,            # one percentage point
    "s": 0.005,               # 5 ms
    "cores": 0.05,
    "bytes": 1_048_576.0,     # 1 MiB
    "bool": 0.1,
}
RATE_FLOOR = 0.05             # any "<thing>/s" unit: 0.05 per second (3 per minute)
COUNT_FLOOR = 0.5             # counts / gauges of discrete things (restarts, connections, messages, orders, alerts)
DEFAULT_FLOOR = 1e-6


def abs_floor(unit: str) -> float:
    if unit in ABS_FLOOR:
        return ABS_FLOOR[unit]
    if unit.endswith("/s"):
        return RATE_FLOOR
    if unit.endswith("/min"):
        return COUNT_FLOOR
    if unit in ("restarts", "connections", "backends", "messages", "orders", "requests", "alert"):
        return COUNT_FLOOR
    return DEFAULT_FLOOR


def _finite(raw: list[Any]) -> list[tuple[float, float]]:
    out = []
    for pair in raw or []:
        try:
            t, v = float(pair[0]), float(pair[1])
        except (TypeError, ValueError, IndexError):
            continue
        if math.isfinite(t) and math.isfinite(v):
            out.append((t, v))
    return out


def _median(xs: list[float]) -> float:
    s = sorted(xs)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


def _quantile(xs: list[float], q: float) -> float:
    """Linear interpolation between closest ranks (numpy's default)."""
    s = sorted(xs)
    if len(s) == 1:
        return s[0]
    pos = q * (len(s) - 1)
    lo = math.floor(pos)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def _r(v: float | None) -> float | None:
    return None if v is None else float(f"{v:.4g}")


@dataclass(frozen=True)
class RobustStats:
    status: str                       # ok | constant_baseline | insufficient_data | no_baseline
    baseline_points: int
    incident_points: int
    baseline_median: float | None = None
    baseline_mad: float | None = None
    scale: float | None = None
    incident_median: float | None = None
    z_center: float | None = None     # robust z of the incident median
    severity: float | None = None     # |z| at the 75th percentile of the absolute deviations
    direction: str | None = None      # increase | decrease | flat
    excursion_share: float | None = None    # share of incident points with |z| >= Z_ANOMALY
    within_normal: bool | None = None
    onset_at: str | None = None       # ISO time of the first point of the first sustained excursion
    onset_offset_s: float | None = None     # seconds from the incident window start
    note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {k: (_r(v) if isinstance(v, float) else v) for k, v in asdict(self).items()
                if v is not None and v != ""}

    @property
    def scored(self) -> bool:
        return self.severity is not None


def robust_stats(baseline: list[Any], incident: list[Any], *, unit: str, window_start: float | None = None
                 ) -> RobustStats:
    """``baseline`` / ``incident``: Prometheus ``values`` lists ([[ts, "v"], ...]) of ONE series."""
    b = _finite(baseline)
    inc = _finite(incident)
    nb, ni = len(b), len(inc)
    if ni < MIN_INCIDENT_POINTS:
        return RobustStats("insufficient_data", nb, ni, note=f"{ni} incident points (< {MIN_INCIDENT_POINTS})")
    if nb == 0:
        return RobustStats("no_baseline", nb, ni, incident_median=_median([v for _, v in inc]),
                           note="series absent from the baseline window (it appeared): no reference, not scored")
    if nb < MIN_BASELINE_POINTS:
        return RobustStats("insufficient_data", nb, ni, note=f"{nb} baseline points (< {MIN_BASELINE_POINTS})")
    bv = [v for _, v in b]
    m = _median(bv)
    mad = _median([abs(v - m) for v in bv])
    sigma = MAD_TO_SIGMA * mad
    floor = max(abs_floor(unit), REL_FLOOR * abs(m))
    scale = max(sigma, floor)
    status = "ok" if sigma >= floor else "constant_baseline"
    iv = [v for _, v in inc]
    med_i = _median(iv)
    z_center = (med_i - m) / scale
    devs = [(v - m) / scale for v in iv]
    q_abs = _quantile([abs(d) for d in devs], SEVERITY_QUANTILE)
    severity = min(q_abs, SEVERITY_CAP)
    # the side of the deviation: that of the median shift, or (flapping) that of the larger excursions
    if abs(z_center) >= 1e-12:
        sign = 1 if z_center > 0 else -1
    else:
        big = [d for d in devs if abs(d) >= q_abs] or devs
        s = sum(big)
        sign = 0 if abs(s) < 1e-12 else (1 if s > 0 else -1)
    direction = "flat" if severity < Z_ANOMALY or sign == 0 else ("increase" if sign > 0 else "decrease")
    excursion = sum(1 for d in devs if abs(d) >= Z_ANOMALY) / ni
    onset_at = onset_off = None
    if direction != "flat":
        run = 0
        for i, d in enumerate(devs):
            run = run + 1 if d * sign >= Z_ANOMALY else 0
            if run == ONSET_RUN:
                t0 = inc[i - ONSET_RUN + 1][0]
                onset_at = datetime.fromtimestamp(t0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                if window_start is not None:
                    onset_off = t0 - window_start
                break
    note = ""
    if status == "constant_baseline":
        note = "baseline (almost) constant: scored against the unit / level floor, not observed noise"
    if direction != "flat" and onset_at is None:
        note = (note + "; " if note else "") + "no sustained excursion (no 2 consecutive points beyond 3.5): no onset"
    return RobustStats(status, nb, ni, baseline_median=m, baseline_mad=mad, scale=scale, incident_median=med_i,
                       z_center=max(min(z_center, SEVERITY_CAP), -SEVERITY_CAP), severity=severity,
                       direction=direction, excursion_share=excursion, within_normal=severity < Z_ANOMALY,
                       onset_at=onset_at, onset_offset_s=onset_off, note=note)


def strength(st: RobustStats) -> str | None:
    """strong / moderate / None (not anomalous or not scored)."""
    if not st.scored or st.within_normal:
        return None
    material = abs(st.incident_median - st.baseline_median) >= STRONG_MIN_RELATIVE * max(
        abs(st.baseline_median), st.scale)
    return "strong" if st.severity >= Z_STRONG and st.onset_at is not None and material else "moderate"


def _key(labels: dict[str, Any]) -> tuple:
    return tuple(sorted((k, str(v)) for k, v in labels.items() if k != "__name__"))


def series_stats(raw: bytes | str | None, *, unit: str, window_start: float | None = None
                 ) -> list[tuple[dict[str, str], RobustStats]]:
    """Robust statistics of every incident series of one evidence record, from the ledger's raw bytes (the
    filtered responses the evidence was summarised from).  Matching baseline series = same labels."""
    if raw is None:
        return []
    data = json.loads(raw)
    base = {_key(s.get("metric", {})): s.get("values", []) for s in data.get("baseline", [])}
    out = []
    for s in data.get("incident", []):
        labels = {k: str(v) for k, v in s.get("metric", {}).items() if k != "__name__"}
        out.append((labels, robust_stats(base.get(_key(labels), []), s.get("values", []), unit=unit,
                                         window_start=window_start)))
    return out
