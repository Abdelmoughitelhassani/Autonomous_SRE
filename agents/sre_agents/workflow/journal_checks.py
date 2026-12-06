"""Validation rules on the investigation journal of dynamic agents (Metrics v3, Logs v2).

Deterministic, independent of the model.  The runtime already refused unsupported journal entries (unknown
evidence, a "done" check without evidence obtained after it was planned); here the FINAL state is checked:

* ``no_investigation_journal`` (warning): the run recorded no investigation step;
* ``unexecuted_verification`` (warning): checks the agent committed to were neither run nor declared impossible
  (closed by the harness at submission or at the forced finalisation);
* ``refutation_check_unknown`` (error, Metrics): a hypothesis lists a refutation check whose journal id does not
  exist - it claims a verification that was never planned;
* ``refutation_check_unresolved`` (warning, Metrics): it refers to a check that was not resolved;
* ``refutation_check_not_tracked`` (warning, Metrics): a refutation check without a journal id ("c2: ...").

Nothing here judges WHICH checks were useful: that is the evaluator's job (``sre_eval.autonomy``).
"""

from __future__ import annotations

import re
from typing import Any

from ..contracts.report import ValidationIssue, ValidationVerdict

_CHECK_REF = re.compile(r"^\s*(c[0-9]{1,2})\s*:")


def _ledger(journal: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    for e in journal:
        if e.get("type") == "check_ledger":
            return {c["id"]: c for c in e.get("checks", [])}
    return {}


def journal_issues(journal: list[dict[str, Any]], output: Any = None) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []

    def add(sev: str, code: str, msg: str, ref: str | None = None) -> None:
        issues.append(ValidationIssue(severity=sev, code=code, message=msg[:500], ref=ref))  # type: ignore[arg-type]

    if not any(e.get("type") == "step" for e in journal):
        add("warning", "no_investigation_journal", "the run recorded no investigation step")
    checks = _ledger(journal)
    unresolved = [c for c in checks.values() if c.get("status") in ("open", "unresolved")]
    if unresolved:
        add("warning", "unexecuted_verification",
            "committed checks neither run nor declared impossible: "
            + "; ".join(f"{c['id']} ({c.get('goal', '')[:80]})" for c in unresolved[:5]))
    for h in getattr(output, "hypotheses", None) or []:
        refs = getattr(h, "refutation_checks", None)
        if refs is None:
            continue                       # Logs hypotheses carry "to_verify" (other sources), not commitments
        for text in refs:
            m = _CHECK_REF.match(text)
            if m is None:
                add("warning", "refutation_check_not_tracked",
                    f"hypothesis {h.id}: refutation check without a journal check id: {text[:80]!r}", h.id)
                continue
            c = checks.get(m.group(1))
            if c is None:
                add("error", "refutation_check_unknown",
                    f"hypothesis {h.id} lists {m.group(1)}, a check that was never planned in the journal: plan and "
                    "run it, or remove it", h.id)
            elif c.get("status") in ("open", "unresolved"):
                add("warning", "refutation_check_unresolved",
                    f"hypothesis {h.id} lists {m.group(1)}, which was not run", h.id)
    return issues


def merge(verdict: ValidationVerdict, extra: list[ValidationIssue]) -> ValidationVerdict:
    issues = [*verdict.issues, *extra]
    if any(i.severity == "error" for i in issues):
        v = "invalid"
    elif issues:
        v = "valid_with_warnings"
    else:
        v = "valid"
    return ValidationVerdict(verdict=v, issues=issues)  # type: ignore[arg-type]


def with_journal_issues(verdict: ValidationVerdict, journal: list[dict[str, Any]], output: Any) -> ValidationVerdict:
    return merge(verdict, journal_issues(journal, output))
