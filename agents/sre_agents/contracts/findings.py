"""Output contract of the Metrics Analysis Agent.

The categories are a generic SRE taxonomy, not the simulator's list of root
causes: the agent describes where and what, the evaluator (a later increment)
maps that to its own ground truth.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator

from ..topology import ComponentName, ServiceName
from .common import Strict

SignalKind = Literal["traffic", "errors", "latency", "saturation", "availability", "dependency",
                     "database", "runtime", "business"]
Direction = Literal["increase", "decrease", "flat", "absent"]
Category = Literal["database", "dependency", "network", "compute", "traffic", "process", "messaging"]
ComponentKind = Literal["service", "database", "cache", "external_dependency", "network_path", "ingress"]
Subsystem = Literal["db_pool", "db_queries", "request_handling", "process", "cpu", "outbound_client", "consumer"]

_ID = r"^[a-z]{1,3}[0-9]{1,3}$"


class Observation(Strict):
    id: str = Field(pattern=_ID, description="e.g. 'o1'")
    statement: str = Field(min_length=5, max_length=300)
    service: ServiceName | None = None
    signal: SignalKind
    direction: Direction
    baseline_value: float | None = None
    incident_value: float | None = None
    unit: str | None = Field(default=None, max_length=20)
    evidence_ids: list[str] = Field(min_length=1, max_length=5)


class ComponentRef(Strict):
    kind: ComponentKind
    name: ComponentName
    subsystem: Subsystem | None = None
    peer: ServiceName | None = Field(default=None, description="Other end of a network path / outbound call.")


class Hypothesis(Strict):
    id: str = Field(pattern=_ID, description="e.g. 'h1'")
    summary: str = Field(min_length=5, max_length=400)
    component: ComponentRef
    category: Category
    confidence: float = Field(ge=0.0, le=1.0)
    supporting_observation_ids: list[str] = Field(min_length=1, max_length=10)
    contradicting_observation_ids: list[str] = Field(default_factory=list, max_length=10)
    refutation_checks: list[str] = Field(default_factory=list, max_length=5,
                                         description="What would prove this hypothesis wrong.")


class MetricsAnalysisOutput(Strict):
    status: Literal["anomaly_found", "no_anomaly", "inconclusive"]
    summary: str = Field(min_length=5, max_length=800)
    observations: list[Observation] = Field(default_factory=list, max_length=25)
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=3, description="Ranked, most likely first.")
    affected_services: list[ComponentName] = Field(
        default_factory=list, description="Services and infrastructure components whose signals degrade.")
    uncertainties: list[str] = Field(default_factory=list, max_length=10,
                                     description="What could not be established from metrics alone.")

    @model_validator(mode="after")
    def _ids_unique(self) -> MetricsAnalysisOutput:
        for kind, ids in (("observation", [o.id for o in self.observations]),
                          ("hypothesis", [h.id for h in self.hypotheses])):
            if len(ids) != len(set(ids)):
                raise ValueError(f"duplicate {kind} ids")
        return self
