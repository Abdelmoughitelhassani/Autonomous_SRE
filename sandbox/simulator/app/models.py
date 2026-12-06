"""Scenario model of the Incident Simulator.

A *scenario* is a declarative, reproducible incident: which allowlisted fault
primitives to enable on which sandbox component, what an observer should see,
what the true root cause is (ground truth, kept separate from the symptoms),
what fixes it, when it counts as recovered and how it is restored.

The model is deliberately explicit so that the evaluation framework (later
phases) can score an agent's diagnosis / remediation against it without
inferring anything from symptoms.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

# Components the simulator is allowed to talk to (compose service names on sre-net).
TargetName = Literal["api-gateway", "order-service", "payment-service", "inventory-service", "traffic-generator"]
SignalKind = Literal["metric", "log", "trace", "health", "business"]
Lifecycle = Literal["continuous", "repeating", "one_shot"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FaultAction(Strict):
    """One primitive to enable on one component (``PUT /internal/faults/{fault}`` or the
    traffic generator's ``PUT /control/load``)."""

    service: TargetName
    fault: str = Field(min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    repeat_every_s: int | None = Field(default=None, ge=10, le=600,
                                       description="Re-apply periodically while active (crash loops).")


class Symptom(Strict):
    signal: SignalKind
    description: str
    query: str | None = Field(default=None, description="PromQL / LogQL / TraceQL an observer can run.")


class GroundTruth(Strict):
    """What actually went wrong.  Never derived from symptoms."""

    root_cause: str = Field(pattern=r"^[a-z0-9_]+$", description="Machine-readable root-cause identifier.")
    category: Literal["database", "dependency", "network", "compute", "traffic", "process", "messaging"]
    component: str = Field(description="Where the fault lives, e.g. 'order-service.db_pool'.")
    summary: str
    evidence: list[str] = Field(default_factory=list, description="Signals that discriminate this cause from look-alikes.")


class Remediation(Strict):
    action: str = Field(pattern=r"^[a-z0-9_]+$")
    target: str
    note: str = ""


class RecoveryCriterion(Strict):
    signal: SignalKind
    description: str
    query: str | None = None
    condition: str | None = Field(default=None, description="e.g. '< 0.01 for 60s'")


class Restore(Strict):
    method: Literal["disable_faults", "self_healing", "reset_load"]
    description: str
    reapply_on_restart: bool = Field(
        default=False,
        description="If the target restarts (e.g. an agent restarts it), re-inject the fault: the cause "
                    "is external to the process (a broken provider, a slow network) and a restart must not fix it.")


class ParamSpec(Strict):
    description: str
    default: int | float
    minimum: int | float
    maximum: int | float

    def check(self, value: Any) -> int | float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("must be a number")
        if not (self.minimum <= value <= self.maximum):
            raise ValueError(f"must be between {self.minimum} and {self.maximum}")
        return value


class Evaluation(Strict):
    difficulty: Literal["easy", "medium", "hard"]
    blast_radius: list[str] = Field(default_factory=list, description="Services whose SLIs degrade.")
    tags: list[str] = Field(default_factory=list)
    detection_hint_s: int = Field(default=60, description="Roughly how long until the symptoms are unambiguous.")
    ineffective_remediations: list[Remediation] = Field(
        default_factory=list, description="Plausible actions that do NOT fix this cause (for scoring).")


class Scenario(Strict):
    scenario_id: str = Field(pattern=r"^[a-z0-9_]+$")
    name: str
    description: str
    target: str = Field(description="Component under fault, e.g. 'order-service' or 'payment-service -> PSP'.")
    lifecycle: Lifecycle = "continuous"
    injection_mechanism: str
    actions: list[FaultAction] = Field(min_length=1)
    parameters: dict[str, ParamSpec] = Field(
        default_factory=dict,
        description="Tunable action params (by name) with bounds; anything else is rejected.")
    expected_symptoms: list[Symptom] = Field(min_length=1)
    ground_truth: GroundTruth
    acceptable_remediations: list[Remediation] = Field(min_length=1)
    recovery_criteria: list[RecoveryCriterion] = Field(min_length=1)
    restore: Restore
    evaluation: Evaluation
    default_duration_s: int = Field(default=600, ge=10, le=3600)
    max_duration_s: int = Field(default=1800, ge=10, le=3600)
    preconditions: list[str] = Field(default_factory=list, description="Human-readable requirements.")

    @model_validator(mode="after")
    def _consistent(self) -> "Scenario":
        if self.default_duration_s > self.max_duration_s:
            raise ValueError("default_duration_s must not exceed max_duration_s")
        for name in self.parameters:
            if not any(name in a.params for a in self.actions):
                raise ValueError(f"parameter '{name}' is not used by any action")
        if self.lifecycle == "repeating" and not any(a.repeat_every_s for a in self.actions):
            raise ValueError("a repeating scenario needs an action with repeat_every_s")
        return self

    # --- views ---------------------------------------------------------------------------
    def public(self) -> dict[str, Any]:
        """Everything except the ground truth (what a future agent harness may see)."""
        return self.model_dump(exclude={"ground_truth": True, "evaluation": {"ineffective_remediations"}})

    def summary(self) -> dict[str, Any]:
        return {"scenario_id": self.scenario_id, "name": self.name, "target": self.target,
                "lifecycle": self.lifecycle, "category": self.ground_truth.category,
                "difficulty": self.evaluation.difficulty, "default_duration_s": self.default_duration_s,
                "parameters": {k: v.model_dump() for k, v in self.parameters.items()},
                "preconditions": self.preconditions}

    def resolve_actions(self, overrides: dict[str, Any] | None) -> list[FaultAction]:
        """Apply validated parameter overrides to a copy of the actions."""
        overrides = dict(overrides or {})
        unknown = set(overrides) - set(self.parameters)
        if unknown:
            raise ValueError(f"unknown parameter(s): {sorted(unknown)}; tunable: {sorted(self.parameters)}")
        clean = {k: self.parameters[k].check(v) for k, v in overrides.items()}
        actions = []
        for a in self.actions:
            params = dict(a.params)
            for k, v in clean.items():
                if k in params:
                    params[k] = v
            actions.append(a.model_copy(update={"params": params}))
        return actions


class StartRequest(Strict):
    duration_s: int | None = Field(default=None, ge=10, le=3600, description="Auto-restore after this long.")
    parameters: dict[str, Any] = Field(default_factory=dict)
