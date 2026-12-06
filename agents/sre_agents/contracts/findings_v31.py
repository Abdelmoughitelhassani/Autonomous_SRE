"""Output contract of Metrics v3.1: detection and root-cause analysis are two separate axes.

Metrics v3 had a single ``status`` for both "is something wrong?" and "do I know why?": an unverified cause turned
the whole report into ``inconclusive`` even when an anomaly was plainly observed (Experiment 1 post-mortem, R5).
Here:

* ``incident_detected`` (yes / no / uncertain) and ``anomaly_observed`` describe DETECTION;
* ``suspected_root_cause`` / ``verified_root_cause`` (hypothesis ids), ``confidence`` and the derived ``rca_status``
  (verified / probable / unverified / none) describe the RCA;
* ``executed_checks`` / ``open_checks`` / ``impossible_checks`` are filled by the HARNESS from its check ledger (what
  the model writes there is overwritten), ``harness_adjustments`` lists every correction the harness applied
  (confidence cap, verified -> probable, detection downgraded...);
* ``detection_level`` / ``detection_basis`` are filled by the HARNESS (DET-2, ``agents.metrics_analysis.det2``):
  ``incident_detected`` is then the harness's deterministic decision, the agent's own claim being kept in
  ``harness_adjustments``.

Rules enforced by the model validator (a schema-level contract, independent of the harness):

* ``verified_root_cause`` is the suspected one; both name a listed hypothesis; the suspected one is ranked first;
* a "no" detection has no suspected cause; a "yes" detection has an observed anomaly and observations;
* an unverified suspected cause or an "uncertain" detection states ``inconclusive_reason``.

Compatibility: ``status`` (anomaly_found / no_anomaly / inconclusive) is derived from ``incident_detected`` and
serialised, so every consumer of ``MetricsAnalysisOutput`` (validators, scorers, reports) reads a v3.1 output the
same way.  ``Observation`` and ``Hypothesis`` are the v2 models, unchanged.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import Field, computed_field, model_validator

from ..topology import ComponentName
from .common import Strict
from .findings import Hypothesis, Observation

Detection = Literal["yes", "no", "uncertain"]
RcaStatus = Literal["verified", "probable", "unverified", "none"]
PROBABLE_CONFIDENCE = 0.5
_STATUS: dict[str, str] = {"yes": "anomaly_found", "no": "no_anomaly", "uncertain": "inconclusive"}
_EV = r"^ev-[0-9a-z]{4,40}$"


class MetricsAnalysisOutputV31(Strict):
    incident_detected: Detection = Field(description=(
        "yes: an incident (user-facing impact or a saturated/failing resource) is shown by the metrics; "
        "no: nothing beyond normal variation; uncertain: deviations seen but not enough to tell"))
    anomaly_observed: bool = Field(description="At least one series deviates from its baseline (even if benign).")
    summary: str = Field(min_length=5, max_length=800)
    observations: list[Observation] = Field(default_factory=list, max_length=25)
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=3,
                                         description="Ranked; the suspected root cause first.")
    suspected_root_cause: str | None = Field(default=None, pattern=r"^[a-z]{1,3}[0-9]{1,3}$",
                                             description="Id of the leading hypothesis, if any.")
    verified_root_cause: str | None = Field(default=None, pattern=r"^[a-z]{1,3}[0-9]{1,3}$", description=(
        "Same id only when its checks were run and support it; otherwise null."))
    supporting_evidence: list[str] = Field(default_factory=list, max_length=12, description="Evidence ids.")
    contradicting_evidence: list[str] = Field(default_factory=list, max_length=12, description="Evidence ids.")
    executed_checks: list[str] = Field(default_factory=list, max_length=20, description="Filled by the harness.")
    open_checks: list[str] = Field(default_factory=list, max_length=20, description="Filled by the harness.")
    impossible_checks: list[str] = Field(default_factory=list, max_length=20, description="Filled by the harness.")
    inconclusive_reason: str | None = Field(default=None, max_length=400, description=(
        "Why detection is uncertain or the cause is not verified (e.g. which check could not be run)."))
    affected_services: list[ComponentName] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list, max_length=10)
    harness_adjustments: list[str] = Field(default_factory=list, max_length=20,
                                           description="Corrections applied by the harness (never by the model).")
    detection_level: Literal["confirmed", "persistent", "spike", "none", "unknown"] | None = Field(
        default=None, description="Filled by the harness (DET-2): leave null.")
    detection_basis: list[str] = Field(default_factory=list, max_length=8,
                                       description="Filled by the harness (DET-2): leave empty.")

    # --- derived fields (serialised; not part of the input schema the model fills) -----------------------
    @computed_field  # type: ignore[prop-decorator]
    @property
    def status(self) -> str:
        """Compatibility with ``MetricsAnalysisOutput.status``."""
        return _STATUS[self.incident_detected]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def confidence(self) -> float:
        """Confidence of the suspected root cause (0 when there is none)."""
        top = self._hypothesis(self.suspected_root_cause)
        return top.confidence if top is not None else 0.0

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rca_status(self) -> RcaStatus:
        if self.verified_root_cause is not None:
            return "verified"
        if self.suspected_root_cause is None:
            return "none"
        return "probable" if self.confidence >= PROBABLE_CONFIDENCE else "unverified"

    def _hypothesis(self, hid: str | None) -> Hypothesis | None:
        return next((h for h in self.hypotheses if h.id == hid), None) if hid else None

    @model_validator(mode="before")
    @classmethod
    def _drop_derived(cls, data):
        # A stored (serialised) report carries the derived fields: they are recomputed, never trusted.
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if k not in ("status", "confidence", "rca_status")}
        return data

    @model_validator(mode="after")
    def _rules(self) -> MetricsAnalysisOutputV31:
        for kind, ids in (("observation", [o.id for o in self.observations]),
                          ("hypothesis", [h.id for h in self.hypotheses])):
            if len(ids) != len(set(ids)):
                raise ValueError(f"duplicate {kind} ids")
        hyp_ids = [h.id for h in self.hypotheses]
        if self.suspected_root_cause is not None:
            if self.suspected_root_cause not in hyp_ids:
                raise ValueError("suspected_root_cause must be the id of a listed hypothesis")
            if hyp_ids[0] != self.suspected_root_cause:
                raise ValueError("the suspected root cause must be ranked first in hypotheses")
        if self.verified_root_cause is not None and self.verified_root_cause != self.suspected_root_cause:
            raise ValueError("verified_root_cause must equal suspected_root_cause")
        if self.incident_detected == "no" and self.suspected_root_cause is not None:
            raise ValueError("incident_detected 'no' cannot have a suspected root cause")
        if self.incident_detected == "yes" and not (self.anomaly_observed and self.observations):
            raise ValueError("incident_detected 'yes' requires anomaly_observed and at least one observation")
        unverified = self.suspected_root_cause is not None and self.verified_root_cause is None
        if (self.incident_detected == "uncertain" or unverified) and not self.inconclusive_reason:
            raise ValueError("inconclusive_reason is required when detection is uncertain or the cause unverified")
        for name in ("supporting_evidence", "contradicting_evidence"):
            bad = [e for e in getattr(self, name) if not re.match(_EV, e)]
            if bad:
                raise ValueError(f"{name}: not evidence ids: {bad[:3]}")
        return self
