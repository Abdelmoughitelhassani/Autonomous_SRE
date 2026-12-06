"""Deterministic validation of a Logs Analysis output against the evidence ledger.

Nothing the model writes is trusted: every cited id must be a Loki record of the ledger produced by this
investigation, every number of an observation must be the number in that record, a failed query can never
support anything, and no text may carry SQL.

Findings are CHANGES: each anomaly type needs at least one cited observation whose contrast - re-computed here
from the record, never taken from the model - is a change of the right direction (``CHANGE_REQUIRED``).
Changing the type cannot get around it: every type needs a verified change.  Samples and request / trace logs
may be cited for context but never demonstrate a change.

Persistent issues are problems present in BOTH windows; their minimum volume and the volume above which they
MUST be reported are ``PersistenceThresholds`` (heuristic, configurable).  The candidates are computed by the
system (``tools.loki.persistence``) and re-computed here from the ledger: a selected candidate id must exist.

Consistency is checked on the STRUCTURED fields (status, findings, persistent issues, baseline assessment,
evidence ids anywhere in the text); the free summary is only checked for a few explicit contradictions of them.

``no_anomaly`` means "no new anomaly", not "healthy"; it needs a successful overview of EVERY application
service.  Failed queries must be acknowledged in the limitations.

Errors make the output invalid (the runner may ask for one corrected submission); warnings are kept with it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from ...contracts.common import TimeWindow
from ...contracts.evidence import LogCount, LogEvidence
from ...contracts.logs_findings import LogObservation, LogsAnalysisOutput
from ...contracts.report import ValidationIssue, ValidationVerdict
from ...tools.ledger import EvidenceLedger
from ...tools.loki.changes import covers as _covers_row
from ...tools.loki.changes import CHANGE_LEVELS, level_of, severe_changes
from ...tools.loki.persistence import (DEFAULT_THRESHOLDS, OVERVIEW_QUERY, PERSISTENT_LEVELS,  # noqa: F401
                                       PersistenceThresholds, all_candidates)
from ...tools.loki.persistence import severe as _severe
from ...tools.loki.stats import contrast
from ...topology import APP_SERVICES

SIGNATURE_QUERIES = ("logs.signature_timeline", "logs.signature_samples")    # one signature, from the LogQL
# The contrast(s) an anomaly type announces.  Every type announces a change.
_RISE = frozenset({"NEW", "UP"})
_FALL = frozenset({"GONE", "DOWN"})
CHANGE_REQUIRED: dict[str, frozenset[str]] = {
    "new_error": frozenset({"NEW"}), "error_increase": _RISE, "error_decrease": _FALL,
    "event_disappeared": _FALL, "restart": _RISE, "latency": _RISE, "dependency_failure": _RISE,
    "database": _RISE, "lock_wait": _RISE, "resource_saturation": _RISE, "behaviour_change": _RISE | _FALL,
}
# SQL statements (not prose such as "slow SELECT statements from order-service"): clause structure,
# placeholders, or the injection's functions.
RAW_SQL = re.compile(
    r"\bselect\s+[\w*.,\s()]+?\s+from\s+\w+(?:\.\w+)?(?:\s+\w+)?\s+(?:where|join|group\s+by|order\s+by|limit)\b"
    r"|\binsert\s+into\s+\w+\s*(?:\(|values\b)|\bupdate\s+\w+\s+set\s+\w+\s*="
    r"|\bdelete\s+from\s+\w+\s+where\b|=\s*\$\d+|\bpg_sleep|\bpg_terminate_backend", re.IGNORECASE)
_FILTER = re.compile(r'\| ([a-z_]+)="([^"]*)"')
_SERVICE = re.compile(r'\{service_name="([a-z-]+)"\}')
_LABEL_OF = {"event": "event", "level": "level", "status_code": "status", "code": "code", "target": "target",
             "error_type": "error_type"}
CAUSAL = re.compile(r"\b(the\s+root\s+cause\s+(is|was)|is\s+the\s+root\s+cause|root\s+cause:)", re.IGNORECASE)
FIX_HINT = ("Do not just change anomaly_type: every type needs a verified change. Remove the finding; mention a "
            "weak signal in conclusion.further_investigation, or a problem present in both windows in "
            "persistent_issues.")


# every evidence-like token of the text: a well-formed id must exist, a truncated one is an error
EVIDENCE_TOKEN = re.compile(r"\blg-[0-9a-f]+\b")
_LG_ID = re.compile(r"^lg-[0-9a-f]{10}$")
# explicit statements about the baseline / persistent issues in the free summary (no negation in between):
# "baseline is healthy", "baseline assessment is healthy", "baseline_assessment: unknown", "the baseline window
# appears healthy", "baseline health is unknown", "a healthy baseline" ...
_BASELINE_CLAIM = re.compile(
    r"\bbaseline(?:[ _](?:window|assessment|health|state|status|condition))?"
    r"(?:\s*(?::|=)|\s+(?:is|was|remains|appears|seems|looks)(?:\s+to\s+be)?)?"
    r"(?:\s+(?:assessed|considered|deemed|classified|rated|marked)(?:\s+as)?|\s+as)?\s+(healthy|degraded|unknown)\b"
    r"|(?<!not )(?<!not a )(?<!no )\b(healthy|degraded) baseline\b", re.IGNORECASE)
_NO_PERSISTENT = re.compile(r"\bno persistent (?:error |ERROR |error-level )?(?:issues?|problems?|errors?)\b",
                            re.IGNORECASE)
# an unqualified "no (new) anomaly" in the summary of an output that reports findings
_NO_ANOMALY_CLAIM = re.compile(r"\bno (?:new )?(?:log )?anomal(?:y|ies)\b(?!\s+(?:other|besides|apart|except|beyond))",
                               re.IGNORECASE)
_DB_WORDS = re.compile(r"\b(postgres(?:ql)?|database|db)\b", re.IGNORECASE)


class _Item(Protocol):          # a finding or a persistent issue
    id: str
    service: str


@dataclass(frozen=True)
class _Checked:
    """What a valid observation designates, from the record: contrast, counts and labels (None if unknown)."""

    change: str | None
    incident: int | None
    baseline: int | None
    labels: dict[str, str] | None


def record_signature(ev: LogEvidence) -> dict[str, str] | None:
    """The signature a timeline / samples record selects (service + its catalogue filters), else None."""
    if ev.query_id not in SIGNATURE_QUERIES:
        return None
    m = _SERVICE.search(ev.logql)
    sig = {"service": m.group(1)} if m else {}
    sig.update({_LABEL_OF[k]: v for k, v in _FILTER.findall(ev.logql) if k in _LABEL_OF})
    return sig


def _issue(issues: list[ValidationIssue], severity: str, code: str, message: str, ref: str | None = None) -> None:
    issues.append(ValidationIssue(severity=severity, code=code,  # type: ignore[arg-type]
                                  message=message[:500], ref=ref))


def _row(ev: LogEvidence, labels: dict[str, str]) -> tuple[LogCount | None, bool]:
    """The count row with exactly these labels; else the single row they identify (partial: True)."""
    exact = [c for c in ev.counts if c.labels == labels]
    if exact:
        return exact[0], False
    partial = [c for c in ev.counts if labels.items() <= c.labels.items()]
    return (partial[0], True) if len(partial) == 1 else (None, False)


def _cls(inc: int, bas: int | None) -> str | None:
    return contrast(inc, bas or 0)[0] if bas is not None else None


def _check_totals(f: _Item, o: LogObservation, ev: LogEvidence, sig: dict[str, str],
                  issues: list[ValidationIssue]) -> _Checked | None:
    """An observation on a whole one-signature record: its numbers are the record's totals."""
    ref = f"{f.id}:{o.evidence_id}"
    inc, bas = ev.entries, ev.baseline_entries
    if ev.query_id == "logs.signature_samples":
        if o.incident_count is not None or o.baseline_count is not None or o.change is not None:
            _issue(issues, "error", "observation_mismatch", f"{o.evidence_id} is a samples result: it has no counts "
                   f"to cite. Remove incident_count / baseline_count / change from this observation (or remove the "
                   f"observation and keep {o.evidence_id} in evidence_ids); numbers come from the overview row or "
                   f"the timeline (get_log_signature_detail)", ref)
        return None
    if o.incident_count is not None and o.incident_count != inc:
        _issue(issues, "error", "observation_mismatch", f"incident_count {o.incident_count} != {inc} "
               f"(incident_lines of {o.evidence_id})", ref)
    if o.baseline_count is not None and o.baseline_count != (bas or 0):
        _issue(issues, "error", "observation_mismatch", f"baseline_count {o.baseline_count} != {bas or 0} "
               f"(baseline_lines of {o.evidence_id})", ref)
    cls = _cls(inc, bas)
    if o.change is not None and cls is not None and o.change != cls:
        _issue(issues, "error", "observation_mismatch", f"change {o.change} != {cls} for {o.evidence_id}", ref)
    return _Checked(cls, inc, bas or 0 if bas is not None else None, sig)


def _where(labels: dict[str, str], records: dict[str, LogEvidence]) -> str:
    """Which records of this investigation DO have a row with these labels (a hint for the correction)."""
    ids = sorted(i for i, e in records.items() if any(c.labels == labels for c in e.counts))
    return f"this row is in {', '.join(ids)}" if ids else ""


def _check_observation(f: _Item, o: LogObservation, ev: LogEvidence, issues: list[ValidationIssue],
                       records: dict[str, LogEvidence] | None = None) -> _Checked | None:
    """Checks one observation against its record; returns what it designates (None if it is not valid)."""
    ref = f"{f.id}:{o.evidence_id}"
    sig = record_signature(ev)
    if sig is not None:                       # timeline / samples of ONE signature: labels name that signature
        if o.labels and any(o.labels.get(k) != v for k, v in sig.items()):
            _issue(issues, "error", "observation_not_in_evidence",
                   f"{o.evidence_id} selects {sig}, not {o.labels}", ref)
            return None
        if set(o.labels) - set(sig):
            _issue(issues, "warning", "observation_labels_partial",
                   f"{o.evidence_id} selects {sig}; {sorted(set(o.labels) - set(sig))} not verified", ref)
        return _check_totals(f, o, ev, sig, issues)
    if not o.labels:
        inc, bas = ev.entries, ev.baseline_entries
        if o.incident_count is not None and o.incident_count != inc:
            _issue(issues, "error", "observation_mismatch", f"incident_count {o.incident_count} != {inc} lines "
                   f"in {o.evidence_id}", ref)
        if o.baseline_count is not None and o.baseline_count != (bas or 0):
            _issue(issues, "error", "observation_mismatch", f"baseline_count {o.baseline_count} != {bas or 0} "
                   f"lines in {o.evidence_id}", ref)
        if o.change is not None and o.change != contrast(inc, bas or 0)[0] and ev.query_id == OVERVIEW_QUERY:
            _issue(issues, "error", "observation_mismatch", f"change {o.change} does not match the totals", ref)
        return _Checked(_cls(inc, bas), inc, bas or 0 if bas is not None else None, None)
    row, partial = _row(ev, o.labels)
    if row is None:
        n = sum(o.labels.items() <= c.labels.items() for c in ev.counts)
        hint = (f"{n} rows match: copy every label of the row" if n > 1 else
                _where(o.labels, records or {}) or
                "cite the evidence id of the result that shows this row (get_log_signatures: one per service)")
        _issue(issues, "error", "observation_not_in_evidence",
               f"no row of {o.evidence_id} ({ev.query_id}) has labels {o.labels}; {hint}", ref)
        return None
    if partial:
        _issue(issues, "warning", "observation_labels_partial", f"labels {o.labels} only identify {row.labels}", ref)
    base = row.baseline_count or 0
    cls = contrast(row.incident_count, base)[0]
    if o.incident_count is not None and o.incident_count != row.incident_count:
        _issue(issues, "error", "observation_mismatch",
               f"incident_count {o.incident_count} != {row.incident_count} in {o.evidence_id}", ref)
    if o.baseline_count is not None and o.baseline_count != base:
        _issue(issues, "error", "observation_mismatch",
               f"baseline_count {o.baseline_count} != {base} in {o.evidence_id}", ref)
    if o.change is not None and o.change != cls:
        _issue(issues, "error", "observation_mismatch", f"change {o.change} != {cls} for {row.labels}", ref)
    service = row.labels.get("service") or row.labels.get("app")
    if row.labels.get("service") and service != f.service:
        _issue(issues, "warning", "observation_other_service",
               f"finding on {f.service} cites a row of {service}", ref)
    return _Checked(cls, row.incident_count, base, dict(row.labels))


def _texts(out: LogsAnalysisOutput) -> Iterable[tuple[str, str]]:
    yield "summary", out.summary
    for f in out.findings:
        yield f.id, f"{f.title} {f.description} {f.justification}"
    for p in out.persistent_issues:
        yield p.id, f"{p.title} {p.description}"
    for h in out.conclusion.hypotheses:
        yield "hypothesis", f"{h.statement} {' '.join(h.to_verify)}"
    lim = out.limitations
    for x in (*lim.unavailable_sources, *lim.missing_data, *lim.time_limits, *lim.unverified,
              *out.conclusion.further_investigation, *out.conclusion.insufficient_information):
        yield "limitations", x


def _cited(item: _Item, evidence_ids: list[str], ledger: EvidenceLedger, records: dict[str, LogEvidence],
           failed: set[str], issues: list[ValidationIssue]) -> None:
    for eid in evidence_ids:
        ev = ledger.get(eid)
        if ev is None:
            _issue(issues, "error", "unknown_evidence", f"{eid} is not in the evidence ledger", item.id)
        elif ev.source != "loki":
            _issue(issues, "error", "wrong_source", f"{eid} is {ev.source} evidence, not a log query", item.id)
        elif eid not in records:
            _issue(issues, "error", "not_this_investigation", f"{eid} was not produced by this agent", item.id)
        elif eid in failed:
            _issue(issues, "error", "failed_query_as_evidence",
                   f"{eid} is a failed query: list it in limitations.failed_queries, never as evidence", item.id)


def _observations(item: _Item, observations: list[LogObservation], evidence_ids: list[str],
                  records: dict[str, LogEvidence], issues: list[ValidationIssue]) -> list[_Checked]:
    checked = []
    for o in observations:
        if o.evidence_id not in evidence_ids:
            _issue(issues, "error", "observation_not_cited", f"{o.evidence_id} is not in evidence_ids", item.id)
        ev = records.get(o.evidence_id)
        if ev is None or ev.status == "error":
            continue                                  # already reported by _cited
        if ev.query_id == "logs.signature_samples" and _duplicates_counted(o, observations, records):
            # the same numbers on a samples record as on a counted record of the same signature in this item:
            # nothing new is claimed (the counted observation is checked on its own), so it is only noted
            _issue(issues, "warning", "observation_counts_on_samples",
                   f"{o.evidence_id} is a samples record: its counts duplicate another observation and are ignored",
                   f"{item.id}:{o.evidence_id}")
            continue
        c = _check_observation(item, o, ev, issues, records)
        if c is not None:
            checked.append(c)
    return checked


def _duplicates_counted(o: LogObservation, observations: list[LogObservation], records: dict[str, LogEvidence]) -> bool:
    if o.incident_count is None and o.baseline_count is None and o.change is None:
        return False
    return any(x is not o and x.labels == o.labels and x.incident_count == o.incident_count
               and x.baseline_count == o.baseline_count and x.change == o.change
               and (r := records.get(x.evidence_id)) is not None and r.query_id != "logs.signature_samples"
               for x in observations)


def _unreported_message(unreported: list) -> str:
    """Every missing item, compactly, within the 500-character issue limit (11-25 full-b W02: with 9 severe
    changes the old message listed 4 and asked for one finding each; the model kept dropping some)."""
    head = (f"{len(unreported)} changes_to_report item(s) in no finding (never re-judge the contrast). Copy each "
            f"as an observation into the finding of its problem or a new one (up to 10 observations per finding); "
            f"keep the covered ones. Missing: ")
    parts, used = [], len(head)
    for n, (eid, labels, inc, base, _cls) in enumerate(unreported):
        part = f"{labels.get('service')} {labels.get('event')} {labels.get('level')} {inc}v{base} {eid}; "
        rest = len(unreported) - n
        if used + len(part) + 40 > 500 and rest > 1:
            parts.append(f"+{rest} more (all in changes_to_report)")
            break
        parts.append(part)
        used += len(part)
    return (head + "".join(parts))[:500]


def _sig(labels: dict[str, str]) -> str:
    return "|".join(labels.get(k, "") for k in ("service", "event", "level")) + "".join(
        f"|{k}={v}" for k, v in sorted(labels.items()) if k not in ("service", "event", "level"))


def validate_logs_findings(out: LogsAnalysisOutput | None, ledger: EvidenceLedger,
                           run_evidence_ids: Iterable[str] | None = None, *,
                           thresholds: PersistenceThresholds = DEFAULT_THRESHOLDS,
                           final_attempt_ids: Iterable[str] | None = None,
                           window: TimeWindow | None = None) -> ValidationVerdict:
    """``run_evidence_ids``: the Loki records produced by this Logs investigation (all attempts).  A record of
    the ledger that this investigation did not produce (another agent's) cannot be cited.
    ``final_attempt_ids``: the records of the attempt that submitted ``out`` (default: all of them); a failure
    the model could not see (an earlier attempt's) is not held against it."""
    issues: list[ValidationIssue] = []
    if out is None:
        _issue(issues, "error", "no_output", "the agent produced no findings")
        return ValidationVerdict(verdict="invalid", issues=issues)
    produced = (set(run_evidence_ids) if run_evidence_ids is not None
                else {e.evidence_id for e in ledger.of_source("loki")})
    records = {e.evidence_id: e for e in ledger.of_source("loki") if e.evidence_id in produced}
    failed = {i for i, e in records.items() if e.status == "error"}
    # a failure later retried successfully (same query) is resolved
    unresolved = {i for i in failed if not any(r.status == "ok" and r.query_id == records[i].query_id
                                               and r.logql == records[i].logql for r in records.values())}
    seen = set(final_attempt_ids) if final_attempt_ids is not None else set(records)
    overview_ok = [e for e in records.values() if e.query_id == OVERVIEW_QUERY and e.status == "ok"]
    # a service is covered when its overview query SUCCEEDED ("ok", or "empty": it logged nothing); "error" is
    # an unavailable source.  At least one "ok" overview is still needed for "no_anomaly" (no data is not calm).
    covered = {s for e in records.values() if e.query_id == OVERVIEW_QUERY and e.status in ("ok", "empty")
               and (s := _overview_service(e))}
    # Logs v2: an UNFILTERED dynamic count over the whole investigation window is a survey of its services, with
    # the same weight as the overview (coverage, "data was there", severe rows that must be reported).
    surveys = [e for e in records.values() if window is not None and is_survey(e, window)]
    for e in surveys:
        covered |= set(APP_SERVICES) if APP_SELECTOR in e.logql else {s for s in [_overview_service(e)] if s}
    survey_ok = [e for e in surveys if e.status == "ok"]
    minutes = (window.duration_s / 60 if window is not None else None) or _minutes(
        [e for e in records.values() if e.query_id == OVERVIEW_QUERY] or list(records.values()))
    eligible = thresholds.eligible_lines(minutes) if minutes else None
    required = thresholds.required_lines(minutes) if minutes else None

    finding_ids = {f.id for f in out.findings} | {p.id for p in out.persistent_issues}   # referable items
    finding_labels: list[dict[str, str]] = []          # the rows the findings verifiably designate
    for f in out.findings:
        _cited(f, f.evidence_ids, ledger, records, failed, issues)
        checked = _observations(f, f.observations, f.evidence_ids, records, issues)
        finding_labels += [c.labels for c in checked if c.labels]
        needed = CHANGE_REQUIRED[f.anomaly_type]
        shown = sorted({c.change or "none" for c in checked})
        if not any(c.change in needed for c in checked):
            why = (f"the cited observations show {shown}" if checked else
                   "it has no valid quantitative observation (samples / request logs never show a change)")
            _issue(issues, "error", "change_not_demonstrated",
                   f"'{f.anomaly_type}' announces a change {sorted(needed)} but {why}. {FIX_HINT}", f.id)
        if f.period is not None and records:
            lo = min(e.baseline_window.start if e.baseline_window else e.window.start for e in records.values())
            hi = max(e.window.end for e in records.values())
            if f.period.start < lo or f.period.end > hi:
                _issue(issues, "error", "period_out_of_range", "period outside the baseline + incident windows",
                       f.id)

    cands = all_candidates((e for e in overview_ok), thresholds)
    reported: list[dict[str, str]] = []
    for p in out.persistent_issues:
        _cited(p, p.evidence_ids, ledger, records, failed, issues)
        selected = []
        for cid in p.candidate_ids:
            c = cands.get(cid)
            if c is None:
                _issue(issues, "error", "unknown_candidate",
                       f"{cid} is not a persistent candidate of this investigation (use the candidate_id values of "
                       f"persistent_candidates in the get_log_signatures result)", p.id)
                continue
            if c.evidence_id not in p.evidence_ids:
                _issue(issues, "error", "candidate_evidence_not_cited",
                       f"{cid} comes from {c.evidence_id}: add it to evidence_ids", p.id)
            if c.service != p.service:
                _issue(issues, "error", "candidate_other_service",
                       f"{cid} is a signature of {c.service}, not of {p.service}: one issue per component", p.id)
            selected.append(c)
            reported.append(c.labels)
        for o in p.observations:
            if o.incident_count is None or o.baseline_count is None:
                _issue(issues, "error", "persistent_counts_missing",
                       f"{o.evidence_id}: a persistent issue gives incident_count AND baseline_count", p.id)
        checked = _observations(p, p.observations, p.evidence_ids, records, issues)
        for c in checked:
            if c.labels:
                reported.append(c.labels)
        ok = [c for c in checked if _severe(c.labels) and eligible is not None and c.incident is not None
              and c.baseline is not None and c.incident >= eligible and c.baseline >= eligible]
        if any(c.change in _RISE for c in checked):
            _issue(issues, "error", "persistent_is_a_change",
                   "this signature is NEW/UP: it is a change, report it as a finding", p.id)
        elif not ok and not selected:
            why = ("" if any(_severe(c.labels) for c in checked) else
                   " The cited rows have no ERROR level (warnings and database groups such as slow statements "
                   "are not persistent issues).")
            _issue(issues, "error", "persistent_below_minimum",
                   f"a persistent issue needs an ERROR-level signature with at least {eligible} lines in the "
                   f"incident window AND in the baseline (heuristic minimum).{why} Remove it; mention a weak "
                   f"signal in conclusion.further_investigation.", p.id)

    # ERROR signatures massive in both windows must be reported as persistent issues (whatever the status)
    if required is not None:
        must = {_sig(c.labels): c for c in cands.values() if c.must_report}
        missing = [(s, c) for s, c in must.items() if not any(c.labels.items() <= r.items() for r in reported)]
        if missing:
            _issue(issues, "error", "persistent_issue_unreported",
                   f"persistent candidates with must_report=true (>= {required} lines in BOTH windows) are missing "
                   f"from persistent_issues: select them by candidate_ids (with baseline_assessment 'degraded'): "
                   + ", ".join(f"{c.candidate_id} ({s})" for s, c in missing[:4]))
        if must and out.baseline_assessment != "degraded":
            _issue(issues, "error", "baseline_assessment_contradicted",
                   "the baseline has frequent ERROR signatures: baseline_assessment must be 'degraded'")
    if out.baseline_assessment == "healthy":
        sick = [c for e in overview_ok for c in e.counts if eligible is not None and _severe(c.labels)
                and c.labels.get("level") == "ERROR" and (c.baseline_count or 0) >= eligible]
        if not set(APP_SERVICES) <= covered:
            _issue(issues, "error", "baseline_assessment_unsupported",
                   "'healthy' needs a successful overview of every service; use 'unknown'")
        elif sick:
            _issue(issues, "error", "baseline_assessment_contradicted",
                   f"'healthy' while the baseline has {len(sick)} ERROR signature(s) with >= {eligible} lines: use "
                   f"'unknown', or 'degraded' with those persistent_candidates selected in persistent_issues")

    concl = out.conclusion
    for fid in concl.most_significant:
        if fid not in finding_ids:
            _issue(issues, "error", "unknown_finding", f"most_significant names unknown finding / issue {fid}")
    for h in concl.hypotheses:
        for fid in h.supporting_finding_ids:
            if fid not in finding_ids:
                _issue(issues, "error", "unknown_finding", f"hypothesis cites unknown finding {fid}")

    lim = out.limitations
    listed = set(lim.failed_queries)
    for eid in sorted(listed - failed):
        if eid in records:
            _issue(issues, "warning", "failed_query_unknown", f"{eid} is not a failed query of this investigation")
        else:
            _issue(issues, "error", "unknown_evidence", f"limitations.failed_queries cites {eid}, which this "
                   f"investigation did not produce")
    for eid in sorted((unresolved & seen) - listed):
        _issue(issues, "warning", "failed_query_unreported", f"{eid} failed and is not in limitations.failed_queries")
    if unresolved & seen and not (listed & failed) and not lim.unavailable_sources and not lim.missing_data:
        _issue(issues, "error", "failures_not_acknowledged",
               f"{len(unresolved & seen)} query(ies) failed but the limitations say nothing: list their evidence ids "
               f"in limitations.failed_queries and what is missing in unavailable_sources / missing_data")
    # a source is unavailable only when a query to it FAILED: "empty" (no matching line) is an answer
    down = {c for i in unresolved & seen if (c := _component_of(records[i]))}
    if lim.unavailable_sources and not unresolved & seen:
        _issue(issues, "error", "unavailable_source_without_failure",
               "limitations.unavailable_sources lists sources but every query of this attempt succeeded (status "
               "'ok' or 'empty': an empty result means no matching log line, not an unavailable source). Leave "
               "unavailable_sources empty; say what had no log lines in missing_data")
    elif lim.unavailable_sources:
        for entry in lim.unavailable_sources:
            named = {s for s in APP_SERVICES if s in entry.lower()} | ({"postgres"} if _DB_WORDS.search(entry) else set())
            wrong = sorted(named - down)
            if wrong:
                _issue(issues, "error", "unavailable_source_contradicted",
                       f"'{entry[:80]}' is listed as unavailable but no query of {', '.join(wrong)} failed (their "
                       f"queries answered, possibly with no lines). Only name the sources whose queries failed: "
                       f"{', '.join(sorted(down)) or 'none'}", "limitations")
                break

    seen_data = overview_ok or survey_ok
    if out.status == "no_anomaly" and not seen_data:
        _issue(issues, "error", "no_anomaly_without_data",
               "'no_anomaly' needs a successful signature overview; use 'insufficient_data' or 'inconclusive'")
    elif out.status == "no_anomaly" and not set(APP_SERVICES) <= covered:
        _issue(issues, "error", "no_anomaly_incomplete_overview",
               f"'no_anomaly' needs the overview of EVERY service; missing or failed: "
               f"{sorted(set(APP_SERVICES) - covered)}. Use 'inconclusive' and say what is missing")
    if out.status == "anomaly_found" and not seen_data:
        _issue(issues, "warning", "no_overview", "no successful signature overview in this investigation")
    if out.status == "insufficient_data" and seen_data:
        _issue(issues, "error", "insufficient_data_with_data",
               "'insufficient_data' while the overview returned log lines: analyse them ('no_anomaly', "
               "'anomaly_found', or 'inconclusive' if part of the overview failed)")
    # every WARNING-or-above signature that is NEW / UP in the overview (contrast re-computed here) is an anomaly:
    # a finding must cover it, whatever the status
    severe = severe_changes(overview_ok) + survey_severe(survey_ok)
    unreported = [(eid, labels, inc, base, cls) for eid, labels, inc, base, cls in severe
                  if not any(_covers_row(c, labels) for c in finding_labels)]
    if unreported:
        code = "no_anomaly_with_new_errors" if out.status == "no_anomaly" else "severe_change_unreported"
        _issue(issues, "error", code, _unreported_message(unreported))

    # evidence ids written anywhere in the text must be real ids of this investigation
    for where, text in _texts(out):
        for tok in sorted(set(EVIDENCE_TOKEN.findall(text))):
            if not _LG_ID.match(tok):
                _issue(issues, "error", "malformed_evidence_id", f"'{tok}' is not a complete evidence id", where)
            elif tok not in records:
                _issue(issues, "error", "unknown_evidence", f"the text cites {tok}, which this investigation "
                       f"did not produce", where)
    # the free summary must not contradict the structured fields (explicit statements only)
    for m in _BASELINE_CLAIM.finditer(out.summary):
        said = (m.group(1) or m.group(2)).lower()
        if said != out.baseline_assessment:
            _issue(issues, "error", "summary_contradicts_fields",
                   f"the summary says the baseline is '{said}' but baseline_assessment is "
                   f"'{out.baseline_assessment}': make them agree", "summary")
            break
    if out.persistent_issues and _NO_PERSISTENT.search(out.summary):
        _issue(issues, "error", "summary_contradicts_fields",
               f"the summary says there is no persistent issue but {len(out.persistent_issues)} are listed", "summary")
    if out.findings and (m := _NO_ANOMALY_CLAIM.search(out.summary)):
        _issue(issues, "error", "summary_contradicts_fields",
               f"the summary says '{m.group(0)}' but {len(out.findings)} finding(s) are reported", "summary")

    for where, text in _texts(out):
        if RAW_SQL.search(text):
            _issue(issues, "error", "raw_sql", "output text carries SQL; describe statements by kind/table", where)
        if where not in ("hypothesis",) and CAUSAL.search(text):
            _issue(issues, "warning", "causal_claim", "a root cause is asserted outside the hypotheses", where)

    verdict = ("invalid" if any(i.severity == "error" for i in issues)
               else "valid_with_warnings" if issues else "valid")
    return ValidationVerdict(verdict=verdict, issues=issues)  # type: ignore[arg-type]


APP_SELECTOR = 'service_name=~"'


def is_survey(ev: LogEvidence, window: TimeWindow) -> bool:
    """An unfiltered dynamic count (``count_logs`` without filter or keyword) over the investigation window."""
    if ev.query_id != "logs.dyn_counts" or ev.status not in ("ok", "empty") or ev.window != window:
        return False
    inner = ev.logql.split("count_over_time(", 1)[-1]
    return "|" not in inner.split("}", 1)[-1] and "!=" not in inner


def survey_severe(records: Iterable[LogEvidence]) -> list[tuple[str, dict[str, str], int, int, str]]:
    """Severe NEW/UP rows (WARNING or above) of survey records grouped by event and level (same rule as the
    overview's): a survey that shows a new error obliges the agent to report it."""
    out = []
    for ev in records:
        for c in ev.counts:
            if "event" not in c.labels or "level" not in c.labels or c.baseline_count is None:
                continue
            cls = contrast(c.incident_count, c.baseline_count)[0]
            if cls in _RISE and level_of(c.labels) in CHANGE_LEVELS:
                out.append((ev.evidence_id, dict(c.labels), c.incident_count, c.baseline_count, cls))
    return out


def _overview_service(ev: LogEvidence) -> str | None:
    m = _SERVICE.search(ev.logql)
    return m.group(1) if m else None


def _component_of(ev: LogEvidence) -> str | None:
    """The component whose logs a record reads: one application service, 'postgres', or None (several)."""
    if ev.query_id == "logs.database":
        return "postgres"
    return _overview_service(ev)


# --- deterministic pruning of unsupported findings ---------------------------------------------------------
_FINDING_REF = re.compile(r"^(f[0-9]{1,2})(?::|$)")


def structured_summary(out: LogsAnalysisOutput) -> str:
    """A summary written from the structured fields only (used when the model's own summary contradicts them)."""
    titles = "; ".join(f"{f.id} {f.title}" for f in out.findings)
    issues = "; ".join(f"{p.id} {p.title}" for p in out.persistent_issues)
    return (f"status {out.status}: {len(out.findings)} finding(s)" + (f" ({titles})" if titles else "")
            + f", {len(out.persistent_issues)} persistent issue(s)" + (f" ({issues})" if issues else "")
            + f"; baseline: {out.baseline_assessment}.")


def prune_unsupported(out: LogsAnalysisOutput, verdict: ValidationVerdict
                      ) -> tuple[LogsAnalysisOutput, list[str], list[str]] | None:
    """A repaired output when EVERY error of ``verdict`` is local to a finding (ref ``fN`` / ``fN:lg-...``) or to
    the summary (ref ``summary``); else None.

    * findings with errors are removed (at least one finding must survive), and their ids are dropped from the
      conclusion's references;
    * a summary with errors (contradicting the structured fields) is replaced by ``structured_summary``.
    Nothing is invented: what remains is the model's, and every repair is named at the head of the summary.  The
    caller must validate the result again (it may still be invalid, e.g. a removed finding was the only cover of
    a severe change).  Returns (repaired output, repaired refs, reasons)."""
    errors = [i for i in verdict.issues if i.severity == "error"]
    if not errors:
        return None
    bad: dict[str, list[str]] = {}
    summary_codes: list[str] = []
    for i in errors:
        if i.ref == "summary":
            summary_codes.append(i.code)
            continue
        m = _FINDING_REF.match(i.ref or "")
        if m is None:
            return None                                # a global error: nothing to repair, the output is wrong
        bad.setdefault(m.group(1), []).append(i.code)
    keep = [f for f in out.findings if f.id not in bad]
    if bad and not keep:
        return None
    concl = out.conclusion.model_copy(update={
        "most_significant": [x for x in out.conclusion.most_significant if x not in bad],
        "hypotheses": [h.model_copy(update={"supporting_finding_ids": [x for x in h.supporting_finding_ids
                                                                       if x not in bad]})
                       for h in out.conclusion.hypotheses]})
    data = out.model_dump(mode="json")
    data.update(findings=[f.model_dump(mode="json") for f in keep], conclusion=concl.model_dump(mode="json"))
    repaired = LogsAnalysisOutput.model_validate(data)
    notes, reasons = [], [f"{fid}: {', '.join(sorted(set(codes)))}" for fid, codes in sorted(bad.items())]
    if bad:
        notes.append(f"validator removed unsupported finding(s) {', '.join(sorted(bad))}")
    if summary_codes:
        notes.append("validator replaced a summary that contradicted the structured fields")
        reasons.append(f"summary: {', '.join(sorted(set(summary_codes)))}")
    body = structured_summary(repaired) if summary_codes else out.summary
    data["summary"] = (f"[{'; '.join(notes)}] " + body)[:1200]
    return LogsAnalysisOutput.model_validate(data), [*sorted(bad), *(["summary"] if summary_codes else [])], reasons


def _minutes(records: Iterable[LogEvidence]) -> float | None:
    for e in records:
        return (e.window.end - e.window.start).total_seconds() / 60
    return None


def overview_coverage(ledger: EvidenceLedger, ids: Iterable[str]) -> tuple[list[str], list[str]]:
    """(services whose overview succeeded - "ok" or "empty" -, services whose overview only failed)."""
    ok, bad = set(), set()
    for i in ids:
        ev = ledger.get(i)
        if isinstance(ev, LogEvidence) and ev.query_id == OVERVIEW_QUERY and (s := _overview_service(ev)):
            (ok if ev.status in ("ok", "empty") else bad).add(s)
    return sorted(ok), sorted(bad - ok)
