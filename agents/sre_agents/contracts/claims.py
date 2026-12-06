"""Shared claims: one source-agnostic, typed form for what every investigation agent asserts about a signal.

A **claim** is one structured, checkable statement of an agent - "this component's <signal> moved in <direction>
between the baseline and the incident window, as shown by these evidence records" - built *deterministically* by
the harness from the agent's own validated output (``agents/*/claims.py``), never written by a model.  An
**evidence** record (``contracts/evidence.py``) is what a query returned; a claim only points at evidence by id.

What a claim may carry is bounded by what can be checked:

* ``component`` / ``signal`` / ``direction`` use the vocabularies of the existing agent contracts;
* ``measures`` are numbers COPIED from ledger records (never from the model's text): no measure is better than
  an invented one;
* ``evidence_ids`` are ids that resolve in the investigation's ledger (an adapter drops the others and, when
  nothing resolves, emits no claim but a ``DroppedClaim``);
* ``validation_status`` / ``issue_codes`` come from the agent's deterministic validator verdict.  They say
  whether the claim passed the *validator* - not that an independent verifier confirmed it (a later phase).

Free text (statements, summaries) is deliberately absent: it cannot be checked and stays in the agent output,
reachable through ``origin``.  Causal hypotheses are not signal claims either (RCA is a later phase).
"""

from __future__ import annotations

import hashlib
from collections.abc import Container
from typing import Literal

from pydantic import Field, model_validator

from ..topology import ComponentName
from .common import Strict, TimeWindow
from .evidence import AGENT_NAME_PATTERN, EVIDENCE_ID_RE
from .findings import Direction, SignalKind
from .logs_findings import LogAnomalyType

CLAIM_SCHEMA_VERSION = 1
CLAIM_ID_PATTERN = r"^cl-[0-9a-f]{12}$"

OriginKind = Literal["observation", "finding", "persistent_issue"]
ValidationStatus = Literal["passed", "passed_with_warnings", "failed", "not_validated"]
ReportVerdict = Literal["valid", "valid_with_warnings", "invalid"]
DropReason = Literal["no_resolvable_evidence"]
# Caps sized on the agent contracts, with headroom: a Logs finding cites up to 12 evidence ids + 10 observations
# (22 distinct ids); a validator may emit many distinct issue codes for one item.  An adapter never slices.
MAX_CLAIM_EVIDENCE = 32
MAX_ISSUE_CODES = 64


class ClaimOrigin(Strict):
    """Where the claim comes from in its agent's output (e.g. Metrics observation ``o1``, Logs finding ``f2``)."""

    kind: OriginKind
    id: str = Field(pattern=r"^[a-z]{1,3}[0-9]{1,3}$")


def make_claim_id(source_agent: str, attempt: int | None, origin: ClaimOrigin, period: TimeWindow) -> str:
    """Stable id: same agent, attempt, origin and window -> same id."""
    key = f"{source_agent}|{attempt or 0}|{origin.kind}|{origin.id}|{period.start.isoformat()}|{period.end.isoformat()}"
    return "cl-" + hashlib.sha256(key.encode()).hexdigest()[:12]


class ClaimMeasure(Strict):
    """Numbers of one ledger row: a Prometheus series or a Loki count row (labels as recorded)."""

    evidence_id: str = Field(pattern=EVIDENCE_ID_RE.pattern)
    labels: dict[str, str] = Field(default_factory=dict, max_length=16)
    baseline_value: float | None = None
    incident_value: float | None = None
    unit: str | None = Field(default=None, max_length=20)


class SignalClaim(Strict):
    claim_id: str = Field(pattern=CLAIM_ID_PATTERN)
    source_agent: str = Field(pattern=AGENT_NAME_PATTERN)
    origin: ClaimOrigin
    component: ComponentName | None = Field(default=None, description="None when the evidence does not pin one.")
    signal: SignalKind | None = Field(default=None, description="None when the source does not determine one.")
    anomaly_type: LogAnomalyType | None = Field(default=None, description="Logs findings only: the agent's type.")
    direction: Direction | None = Field(default=None, description="None when it cannot be established.")
    period: TimeWindow = Field(description="The incident window of the cited evidence.")
    baseline_period: TimeWindow | None = None
    measures: list[ClaimMeasure] = Field(default_factory=list, max_length=10)
    evidence_ids: list[str] = Field(min_length=1, max_length=MAX_CLAIM_EVIDENCE)
    agent_confidence: float | None = Field(default=None, ge=0.0, le=1.0,
                                           description="The agent's own confidence, when its contract has one.")
    validation_status: ValidationStatus
    issue_codes: list[str] = Field(default_factory=list, max_length=MAX_ISSUE_CODES,
                                   description="Codes of the validator issues that reference this claim's origin.")

    @model_validator(mode="after")
    def _check(self) -> SignalClaim:
        bad = [e for e in self.evidence_ids if not EVIDENCE_ID_RE.fullmatch(e)]
        if bad:
            raise ValueError(f"not evidence ids: {bad[:5]}")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("duplicate evidence ids")
        stray = [m.evidence_id for m in self.measures if m.evidence_id not in self.evidence_ids]
        if stray:
            raise ValueError(f"measures must come from the claim's own evidence (not {stray[:5]})")
        if self.anomaly_type is not None and self.origin.kind != "finding":
            raise ValueError("anomaly_type is only defined for logs findings")
        if self.baseline_period is not None and self.baseline_period.end > self.period.start:
            raise ValueError("baseline_period must end before the incident period starts")
        if self.validation_status in ("passed", "not_validated") and self.issue_codes:
            raise ValueError(f"validation_status {self.validation_status!r} cannot carry issue codes")
        return self


def origin_status(verdict_issues: list | None, origin_id: str) -> tuple[ValidationStatus, list[str]]:
    """Validation status of one origin from its validator verdict's issues (``None`` = not validated).

    An issue concerns the origin when its ``ref`` is the origin id or ``<origin id>:<detail>`` (the Logs
    validator's per-observation refs).  Issues without a ref (report-level) do not change a claim's status:
    they are in ``ClaimSet.report_verdict``."""
    if verdict_issues is None:
        return "not_validated", []
    mine = [i for i in verdict_issues
            if i.ref is not None and (i.ref == origin_id or i.ref.startswith(origin_id + ":"))]
    codes = sorted({i.code for i in mine})
    if any(i.severity == "error" for i in mine):
        return "failed", codes
    return ("passed_with_warnings", codes) if mine else ("passed", [])


class DroppedClaim(Strict):
    """An origin of the agent output that produced no claim, and why (kept for transparency)."""

    origin: ClaimOrigin
    reason: DropReason
    cited: list[str] = Field(default_factory=list, max_length=MAX_CLAIM_EVIDENCE,
                             description="What it cited (unresolved).")


class ClaimSet(Strict):
    """Every claim of one agent's final output in one investigation."""

    schema_version: Literal[1] = CLAIM_SCHEMA_VERSION
    source_agent: str = Field(pattern=AGENT_NAME_PATTERN)
    attempt: int | None = Field(default=None, ge=1, description="Agent attempt whose output the claims come from.")
    report_verdict: ReportVerdict | None = Field(default=None, description="The validator verdict of that output.")
    claims: list[SignalClaim] = Field(default_factory=list, max_length=60)
    dropped: list[DroppedClaim] = Field(default_factory=list, max_length=60)

    @model_validator(mode="after")
    def _check(self) -> ClaimSet:
        ids = [c.claim_id for c in self.claims]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate claim ids")
        origins = [(c.origin.kind, c.origin.id) for c in self.claims]
        if len(origins) != len(set(origins)):
            raise ValueError("two claims from the same origin")
        others = sorted({c.source_agent for c in self.claims} - {self.source_agent})
        if others:
            raise ValueError(f"claims of other agents in a {self.source_agent} claim set: {others}")
        if self.report_verdict is None and any(c.validation_status != "not_validated" for c in self.claims):
            raise ValueError("without a report verdict, no claim can be marked as validated")
        return self

    def evidence_ids(self) -> list[str]:
        return list(dict.fromkeys(e for c in self.claims for e in c.evidence_ids))

    def unresolved(self, ledger: Container[str]) -> list[str]:
        """Cited evidence ids absent from ``ledger`` (empty for a claim set built against that ledger)."""
        return [e for e in self.evidence_ids() if e not in ledger]
