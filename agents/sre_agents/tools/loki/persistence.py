"""Persistent-issue CANDIDATES, computed deterministically from the signature overview.

A persistent issue is a problem present in BOTH windows (not a change).  The system, not the model, finds the
candidates: ERROR-level signatures of a successful overview record with at least the persistent minimum of lines
in the incident window AND in the baseline, whose contrast is not a rise (NEW / UP are changes: findings).  For
each, it gives the counts, the rates per minute, the contrast and whether its volume makes it MUST-report.

The model only SELECTS and interprets candidates (``PersistentIssue.candidate_ids``); it never copies their
numbers.  A candidate id is a hash of (evidence id, signature labels): the validator re-computes the candidates
from the ledger, so an id cannot be invented, and a candidate is never a finding by itself.

The thresholds are HEURISTIC and configurable (``LOGS_PERSISTENT_*``, see docs/logs-agent.md).
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from ...contracts.common import TimeWindow
from ...contracts.evidence import LogEvidence
from .stats import contrast

OVERVIEW_QUERY = "logs.signature_counts"
# Persistent issues are ERROR-level only: steady warnings (business conflicts...) are normal in healthy windows.
PERSISTENT_LEVELS = frozenset({"ERROR", "CRITICAL", "FATAL", "PANIC"})
CANDIDATE_PATTERN = r"^pc-[0-9a-f]{8}$"
MAX_CANDIDATES_SHOWN = 12
_RISE = frozenset({"NEW", "UP"})


@dataclass(frozen=True)
class PersistenceThresholds:
    """When a problem present in both windows is a persistent issue.  HEURISTIC values (see docs): per window,
    at least ``min_lines`` lines and ``min_per_min`` lines/min to be reported; ERROR signatures at or above
    ``required_per_min`` lines/min in both windows MUST be reported."""

    min_lines: int = 10
    min_per_min: float = 1.0
    required_per_min: float = 10.0

    def eligible_lines(self, minutes: float) -> int:
        return max(self.min_lines, math.ceil(self.min_per_min * minutes))

    def required_lines(self, minutes: float) -> int:
        return max(self.min_lines, math.ceil(self.required_per_min * minutes))


DEFAULT_THRESHOLDS = PersistenceThresholds()


@dataclass(frozen=True)
class Candidate:
    candidate_id: str
    evidence_id: str
    labels: dict[str, str]
    incident: int
    baseline: int
    change: str
    must_report: bool

    @property
    def service(self) -> str:
        return self.labels.get("service", "")


def window_minutes(window: TimeWindow) -> float:
    return (window.end - window.start).total_seconds() / 60


def candidate_id(evidence_id: str, labels: dict[str, str]) -> str:
    key = json.dumps([evidence_id, sorted(labels.items())], separators=(",", ":"))
    return "pc-" + hashlib.sha256(key.encode()).hexdigest()[:8]


def severe(labels: dict[str, str] | None) -> bool:
    if not labels:
        return False
    return str(labels.get("level") or labels.get("severity") or "").upper() in PERSISTENT_LEVELS


def candidates(ev: LogEvidence, thresholds: PersistenceThresholds = DEFAULT_THRESHOLDS) -> list[Candidate]:
    """The candidates of ONE overview record (none for any other record, or a failed / empty one)."""
    if ev.query_id != OVERVIEW_QUERY or ev.status != "ok":
        return []
    minutes = window_minutes(ev.window)
    eligible, required = thresholds.eligible_lines(minutes), thresholds.required_lines(minutes)
    out = []
    for c in ev.counts:
        base = c.baseline_count or 0
        if not severe(c.labels) or c.incident_count < eligible or base < eligible:
            continue
        cls = contrast(c.incident_count, base)[0]
        if cls in _RISE:
            continue                                   # a rise is a change: a finding, never a persistent issue
        out.append(Candidate(candidate_id(ev.evidence_id, c.labels), ev.evidence_id, dict(c.labels),
                             c.incident_count, base, cls, c.incident_count >= required and base >= required))
    return out


def all_candidates(records: Iterable[LogEvidence],
                   thresholds: PersistenceThresholds = DEFAULT_THRESHOLDS) -> dict[str, Candidate]:
    return {c.candidate_id: c for ev in records for c in candidates(ev, thresholds)}


def candidates_view(evs: list[LogEvidence], window: TimeWindow, thresholds: PersistenceThresholds) -> dict[str, Any]:
    """The compact, verifiable structure the overview tool returns to the model."""
    minutes = window_minutes(window)
    found = [c for ev in evs for c in candidates(ev, thresholds)]
    found.sort(key=lambda c: (not c.must_report, -(c.incident + c.baseline), c.candidate_id))
    rows = [{"candidate_id": c.candidate_id, "evidence_id": c.evidence_id, **c.labels, "incident": c.incident,
             "baseline": c.baseline, "incident_per_min": round(c.incident / minutes, 1) if minutes else None,
             "baseline_per_min": round(c.baseline / minutes, 1) if minutes else None, "change": c.change,
             "must_report": c.must_report} for c in found[:MAX_CANDIDATES_SHOWN]]
    view: dict[str, Any] = {"window_minutes": round(minutes, 2),
                            "min_lines_each_window": thresholds.eligible_lines(minutes),
                            "must_report_lines_each_window": thresholds.required_lines(minutes),
                            "candidates": rows}
    if len(found) > MAX_CANDIDATES_SHOWN:
        view["more_candidates_not_shown"] = len(found) - MAX_CANDIDATES_SHOWN
    return view
