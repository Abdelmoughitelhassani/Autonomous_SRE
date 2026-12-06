"""Executes catalogue queries through the guard and records them as evidence."""

from __future__ import annotations

import hashlib
import json
import math
import time
from typing import Any

from ...contracts.common import TimeWindow, utcnow
from ...contracts.evidence import Evidence, SeriesSummary, make_evidence_id
from ..ledger import EvidenceLedger  # noqa: F401 - historical import path (sre_eval, tests)
from .catalog import ALLOWED_METRICS, QueryTemplate
from .client import PrometheusError, PrometheusReadClient
from .guard import QueryDenied, check_ast, choose_step, filter_series, text_security_signal


def evidence_id(query_id: str, promql: str, window: TimeWindow) -> str:
    """Prometheus evidence id (``ev-``): unchanged key, so recorded ids and captures stay valid."""
    return make_evidence_id("prometheus", query_id, promql, window)


def _values(series: dict[str, Any]) -> list[float]:
    out = []
    for _, raw in series.get("values", []):
        try:
            v = float(raw)
        except (TypeError, ValueError):
            continue
        if math.isfinite(v):
            out.append(v)
    return out


def _key(labels: dict[str, str]) -> tuple:
    return tuple(sorted((k, v) for k, v in labels.items() if k != "__name__"))


def _r(v: float | None) -> float | None:
    if v is None:
        return None
    return float(f"{v:.6g}")


def summarise(incident: list[dict[str, Any]], baseline: list[dict[str, Any]]) -> list[SeriesSummary]:
    base = {_key(s.get("metric", {})): _values(s) for s in baseline}
    out = []
    for s in incident:
        labels = {k: str(v) for k, v in s.get("metric", {}).items() if k != "__name__"}
        vals = _values(s)
        bvals = base.get(_key(labels), [])
        mean = sum(vals) / len(vals) if vals else None
        bmean = sum(bvals) / len(bvals) if bvals else None
        change = None
        if mean is not None and bmean is not None:
            change = (mean - bmean) / max(abs(bmean), 1e-9)
            change = max(min(change, 1e6), -1e6)
        out.append(SeriesSummary(
            labels=labels, points=len(vals),
            incident_mean=_r(mean), incident_min=_r(min(vals)) if vals else None,
            incident_max=_r(max(vals)) if vals else None, incident_last=_r(vals[-1]) if vals else None,
            baseline_mean=_r(bmean), baseline_max=_r(max(bvals)) if bvals else None, change_ratio=_r(change)))
    return out


class PrometheusEvidenceCollector:
    def __init__(self, client: PrometheusReadClient, *, max_series: int, max_points: int, min_step_s: int) -> None:
        self._client = client
        self._max_series = max_series
        self._max_points = max_points
        self._min_step_s = min_step_s
        self._ast_ok: set[tuple[str, int]] = set()

    @property
    def max_series(self) -> int:
        return self._max_series

    async def check(self, promql: str, allowed: frozenset[str] = ALLOWED_METRICS) -> dict[str, Any] | None:
        """Guard layer 1: Prometheus parses the query, we walk the AST against ``allowed``.  Returns the AST when
        it had to be parsed (None when this exact query was already checked against this allowlist)."""
        key = (promql, id(allowed))
        if key in self._ast_ok:
            return None
        try:
            ast = await self._client.parse_query(promql)
        except PrometheusError as exc:
            raise QueryDenied(f"query could not be parsed: {exc}",
                               kind="security" if text_security_signal(promql) else "syntax") from None
        check_ast(ast, allowed)
        self._ast_ok.add(key)
        return ast

    async def collect(self, template: QueryTemplate, *, tool: str, window: TimeWindow,
                      service: str | None = None, ledger: EvidenceLedger) -> Evidence:
        promql = template.render(service)
        await self.check(promql)                         # raises QueryDenied
        eid = evidence_id(template.id, promql, window)
        baseline_window = window.baseline()
        step = choose_step(window.duration_s, self._min_step_s, self._max_points)
        started = time.perf_counter()
        common = dict(evidence_id=eid, tool=tool, query_id=template.id, description=template.description,
                      unit=template.unit, promql=promql, window=window, baseline_window=baseline_window,
                      step_s=step, executed_at=utcnow())
        try:
            inc, _ = await self._client.query_range(promql, window.start, window.end, step)
            base, _ = await self._client.query_range(promql, baseline_window.start, baseline_window.end, step)
        except PrometheusError as exc:
            ev = Evidence(**common, status="error", error=str(exc)[:300],
                          duration_ms=int((time.perf_counter() - started) * 1000))
            return ledger.add(ev)

        inc_series, dropped_inc = filter_series(inc.get("result", []))     # guard layer 2
        base_series, _ = filter_series(base.get("result", []))
        inc_series.sort(key=lambda s: _key(s.get("metric", {})))
        truncated = len(inc_series) > self._max_series
        inc_series = inc_series[: self._max_series]
        raw = json.dumps({"promql": promql, "step_s": step, "incident": inc_series, "baseline": base_series},
                         sort_keys=True, separators=(",", ":")).encode()
        series = summarise(inc_series, base_series)
        ev = Evidence(**common, status="ok" if any(s.points for s in series) else "empty",
                      series=series, filtered_series=dropped_inc, truncated=truncated,
                      raw_sha256=hashlib.sha256(raw).hexdigest(),
                      duration_ms=int((time.perf_counter() - started) * 1000))
        return ledger.add(ev, raw)


# --- dynamic queries (Metrics v3) ------------------------------------------------------------------------------
def scrub_series(result: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Same isolation policy as the Loki guard, for label VALUES of model-chosen queries: a series whose labels
    carry an injection marker is dropped; a ``pg_sleep`` wait event (the injection mechanism of the database
    scenarios) is masked.  Returns the kept series and the number dropped."""
    # local import: the loki package imports this one
    from ..loki.guard import DROP_MARKERS, PG_SLEEP, REDACTED, normalise_text

    kept, dropped = [], 0
    for r in result:
        labels = {k: str(v) for k, v in r.get("metric", {}).items()}
        if any(DROP_MARKERS.search(normalise_text(f"{k}={v}")) for k, v in labels.items()):
            dropped += 1
            continue
        clean = {k: (REDACTED if PG_SLEEP.search(normalise_text(v)) else v) for k, v in labels.items()}
        kept.append({**r, "metric": clean})
    return kept, dropped


async def collect_dynamic(collector: PrometheusEvidenceCollector, promql: str, *, query_id: str,
                          description: str, unit: str, tool: str, window: TimeWindow,
                          baseline_window: TimeWindow | None, step: int, ledger: EvidenceLedger,
                          allowed: frozenset[str]) -> tuple[Evidence, list[dict[str, Any]], list[dict[str, Any]]]:
    """Run a guarded, model-written query over ``window`` (and ``baseline_window``) and record it as evidence.

    Returns the evidence and the kept incident / reference series (raw points, for trend views).  The guard's
    three layers apply: AST against ``allowed``, denied-series filter, label scrubbing, series limit."""
    await collector.check(promql, allowed)                                   # raises QueryDenied
    eid = evidence_id(query_id, promql, window)
    started = time.perf_counter()
    common: dict[str, Any] = {"evidence_id": eid, "tool": tool, "query_id": query_id, "description": description[:200],
                              "unit": unit, "promql": promql, "window": window, "baseline_window": baseline_window,
                              "step_s": step, "executed_at": utcnow()}
    client = collector._client
    try:
        inc, _ = await client.query_range(promql, window.start, window.end, step)
        base = {"result": []}
        if baseline_window is not None:
            base, _ = await client.query_range(promql, baseline_window.start, baseline_window.end, step)
    except PrometheusError as exc:
        ev = Evidence(**common, status="error", error=str(exc)[:300],
                      duration_ms=int((time.perf_counter() - started) * 1000))
        return ledger.add(ev), [], []
    inc_series, dropped = filter_series(inc.get("result", []))
    base_series, _ = filter_series(base.get("result", []))
    inc_series, scrubbed = scrub_series(inc_series)
    base_series, _ = scrub_series(base_series)
    inc_series.sort(key=lambda r: _key(r.get("metric", {})))
    truncated = len(inc_series) > collector.max_series
    inc_series = inc_series[: collector.max_series]
    raw = json.dumps({"promql": promql, "step_s": step, "incident": inc_series, "baseline": base_series},
                     sort_keys=True, separators=(",", ":")).encode()
    series = summarise(inc_series, base_series)
    ev = Evidence(**common, status="ok" if any(x.points for x in series) else "empty", series=series,
                  filtered_series=dropped + scrubbed, truncated=truncated,
                  raw_sha256=hashlib.sha256(raw).hexdigest(),
                  duration_ms=int((time.perf_counter() - started) * 1000))
    return ledger.add(ev, raw), inc_series, base_series
