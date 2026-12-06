"""Severe CHANGES that must be reported, computed deterministically from the signature overview.

Business rule (docs/logs-agent.md): a signature at WARNING level or above whose contrast is NEW or UP is an
anomaly, whatever its volume beyond the contrast rule.  The contrast (``stats.contrast``) is the only
statistical judgement: the model never re-judges significance.  The tool lists these rows as ready-to-copy
observations (``changes_to_report``), and the validator re-computes them from the ledger and rejects any
output that leaves one out (``severe_change_unreported``).  INFO / DEBUG changes are context: they may be
reported (e.g. a disappeared heartbeat) but never have to be.

``suggested_calls`` are deterministic hints for the deep-dive, never obligations: the timeline of the main
severe changes, and the PostgreSQL summary when the incident window carries an ERROR-or-above signature or a
database-related warning (the database may explain it, and its logs are not in the overview).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ...contracts.evidence import LogEvidence
from .stats import contrast

OVERVIEW_QUERY = "logs.signature_counts"
# Levels whose NEW / UP rows are anomalies.  ERROR and above are also the persistent-issue levels.
CHANGE_LEVELS = frozenset({"WARN", "WARNING", "ERROR", "CRITICAL", "FATAL", "PANIC"})
ERROR_LEVELS = frozenset({"ERROR", "CRITICAL", "FATAL", "PANIC"})
RISE = frozenset({"NEW", "UP"})
DB_HINTS = ("db_", "database", "pool", "postgres", "sql", "lock", "connection")
MAX_SHOWN = 12
MAX_DETAIL_HINTS = 3


def level_of(labels: dict[str, str]) -> str:
    return str(labels.get("level") or "").upper()


def severe_changes(records: Iterable[LogEvidence]) -> list[tuple[str, dict[str, str], int, int, str]]:
    """``(evidence_id, labels, incident, baseline, change)`` of every severe NEW/UP row of the successful
    overview records, errors first, then by volume."""
    out = []
    for ev in records:
        if ev.query_id != OVERVIEW_QUERY or ev.status != "ok":
            continue
        for c in ev.counts:
            base = c.baseline_count or 0
            cls = contrast(c.incident_count, base)[0]
            if cls in RISE and level_of(c.labels) in CHANGE_LEVELS:
                out.append((ev.evidence_id, dict(c.labels), c.incident_count, base, cls))
    out.sort(key=lambda r: (level_of(r[1]) not in ERROR_LEVELS, -r[2], r[0], sorted(r[1].items())))
    return out


def covers(cited: dict[str, str], row: dict[str, str]) -> bool:
    """A finding's verified labels designate this row: same service and event, no conflicting label (a
    timeline asked without a level still selects the row's lines)."""
    return bool(cited.get("service")) and bool(cited.get("event")) and all(row.get(k) == v for k, v in cited.items())


def _db_related(records: Iterable[LogEvidence]) -> bool:
    for ev in records:
        if ev.query_id != OVERVIEW_QUERY or ev.status != "ok":
            continue
        for c in ev.counts:
            lvl = level_of(c.labels)
            text = " ".join(f"{k}={v}" for k, v in c.labels.items()).lower()
            if c.incident_count and (lvl in ERROR_LEVELS or (lvl in CHANGE_LEVELS and any(h in text for h in DB_HINTS))):
                return True
    return False


def changes_view(evs: list[LogEvidence]) -> dict[str, Any]:
    """What the overview tool returns: the observations to copy into findings, plus deep-dive hints."""
    found = severe_changes(evs)
    items = [{"evidence_id": eid, "labels": labels, "incident_count": inc, "baseline_count": base, "change": cls}
             for eid, labels, inc, base, cls in found[:MAX_SHOWN]]
    hints = []
    for _, labels, *_rest in found[:MAX_DETAIL_HINTS]:
        args = {k: labels[k] for k in ("service", "event", "level") if k in labels}
        args.update({k: labels[k] for k in ("status", "code", "target", "error_type") if k in labels})
        hints.append({"tool": "get_log_signature_detail", "arguments": args})
    if _db_related(evs):
        hints.append({"tool": "get_database_logs", "arguments": {}})
    view: dict[str, Any] = {
        "rule": "Every item is a WARNING-or-above signature that is NEW or UP: each MUST be covered by a finding "
                "(copy the item as an observation). Empty list: no severe change.",
        "items": items}
    if len(found) > MAX_SHOWN:
        view["more_not_shown"] = len(found) - MAX_SHOWN
    return {"changes_to_report": view, "suggested_calls": hints}
