"""Validation of a Metrics v3.1 report: the v2 evidence rules + the journal rules + the detection / RCA contract.

The harness already enforced the contract when the report was submitted (``agents.metrics_analysis.v31``); the
rules are checked AGAIN here, independently, from the final journal and the evidence ledger (defence in depth: a
report that bypassed or predates the enforcement is still caught):

* ``checks_not_from_ledger`` (error): executed / open / impossible checks differ from the harness check ledger;
* ``verified_without_checks`` (error): a verified root cause whose checks are not all done and supporting, with no
  executed refutation / discrimination check, or not ``well_supported`` in the journal;
* ``confidence_above_cap`` (error): the suspected cause exceeds the cap while one of its checks is not done (0.7) or
  after one of its checks refuted it (0.4);
* ``detection_not_harness_confirmed`` (error): incident_detected "yes" while DET-2 ran and confirmed no SLO condition;
* ``detection_not_supported`` (error, DET-2 unavailable): incident_detected "yes" but no cited series shows a strong
  deviation;
* ``unknown_rca_evidence`` (error): supporting / contradicting evidence the attempt never obtained.

``attempt_ids`` covers the attempt AND its repair (same run context): evidence of the first pass stays valid after
a repair, never evidence of another agent or of a discarded run.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..agents.metrics_analysis.v31 import (
    CONFIDENCE_CAP_OPEN_CHECK,
    CONFIDENCE_CAP_REFUTED,
    VERIFYING_KINDS,
    detection_supported,
    linked_checks,
)
from ..contracts.findings_v31 import MetricsAnalysisOutputV31
from ..contracts.report import ValidationIssue, ValidationVerdict
from ..tools.ledger import EvidenceLedger
from .journal_checks import journal_issues, merge
from .validation import validate_findings


def _checks(journal: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    for e in journal:
        if e.get("type") == "check_ledger":
            return {c["id"]: c for c in e.get("checks", [])}
    return {}


def _hypotheses(journal: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    for e in journal:
        if e.get("type") == "check_ledger":
            return {h["id"]: h for h in e.get("hypotheses", [])}
    return {}


def v31_issues(f: MetricsAnalysisOutputV31, journal: list[dict[str, Any]], scope: EvidenceLedger,
               attempt_ids: set[str] | None) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []

    def err(code: str, msg: str, ref: str | None = None) -> None:
        issues.append(ValidationIssue(severity="error", code=code, message=msg[:500], ref=ref))

    checks = _checks(journal)
    done = sorted(i for i, c in checks.items() if c["status"] == "done")
    pending = sorted(i for i, c in checks.items() if c["status"] in ("open", "unresolved"))
    impossible = sorted(i for i, c in checks.items() if c["status"] == "not_possible")
    if (sorted(f.executed_checks), sorted(f.open_checks), sorted(f.impossible_checks)) != (done, pending, impossible):
        err("checks_not_from_ledger", f"report checks {f.executed_checks}/{f.open_checks}/{f.impossible_checks} differ "
                                      f"from the harness ledger {done}/{pending}/{impossible}")
    for name in ("supporting_evidence", "contradicting_evidence"):
        bad = [e for e in getattr(f, name) if (attempt_ids is not None and e not in attempt_ids) or e not in scope]
        if bad:
            err("unknown_rca_evidence", f"{name} cites evidence this attempt never obtained: {bad[:5]}")
    sid = f.suspected_root_cause
    if sid is not None and f.hypotheses:
        top = f.hypotheses[0]
        linked = linked_checks(sid, top.refutation_checks, checks)
        not_done = [c for c in linked if c["status"] != "done"]
        refuting = [c for c in linked if c["status"] == "done" and c.get("effect") == "refutes"]
        cap = CONFIDENCE_CAP_REFUTED if refuting else (CONFIDENCE_CAP_OPEN_CHECK if not_done else None)
        if cap is not None and top.confidence > cap:
            err("confidence_above_cap", f"{sid}: confidence {top.confidence} > {cap} with checks "
                                        f"{[c['id'] for c in (refuting or not_done)]} not done or refuting", sid)
        if f.verified_root_cause is not None:
            verifying = [c for c in linked if c["status"] == "done" and c["kind"] in VERIFYING_KINDS]
            jh = _hypotheses(journal).get(sid)
            if not_done or refuting or not verifying or jh is None or jh.get("status") != "well_supported":
                err("verified_without_checks", f"{sid} is declared verified without executed, supporting checks "
                                               "(and a well_supported journal state)", sid)
    if f.detection_level is not None and f.detection_level != "unknown":
        # DET-2 ran: "yes" only when an SLO alert condition held for its duration in the window
        if f.incident_detected == "yes" and f.detection_level != "confirmed":
            err("detection_not_harness_confirmed",
                f"incident_detected 'yes' but DET-2 found level {f.detection_level!r} (no SLO condition held)")
    elif f.incident_detected == "yes" and not detection_supported(f, scope)[0]:
        err("detection_not_supported", "incident_detected 'yes' but no cited series shows a strong deviation")
    return issues


def validate_v31(findings: MetricsAnalysisOutputV31 | None, ledger: EvidenceLedger, journal: list[dict[str, Any]],
                 attempt_ids: Iterable[str] | None = None) -> ValidationVerdict:
    ids = list(attempt_ids) if attempt_ids is not None else None
    verdict = validate_findings(findings, ledger, profile="v2", attempt_ids=ids)   # type: ignore[arg-type]
    if findings is None:
        return verdict
    scope = ledger if ids is None else ledger.subset(ids)
    extra = [*journal_issues(journal, findings), *v31_issues(findings, journal, scope, set(ids) if ids else None)]
    return merge(verdict, extra)
