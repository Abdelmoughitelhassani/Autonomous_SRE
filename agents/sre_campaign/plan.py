"""Campaign manifest (what will run) and cost model (what it can cost at worst).  No I/O beyond reading files.

The manifest is EVALUATOR-SIDE: it names scenarios and their expected signals, so it is never shown to an agent.
An agent only ever receives the neutral ``IncidentInput`` of a window (``inputs/Wxx.json``).

Worst case of one agent run (the runtime's own budgets, never loosened):
  input  = max_input_tokens x (1 + INPUT_OVERSHOOT)   - the runtime projects every request: an exploration call
                                                         never overruns max_input_tokens (it is replaced by the
                                                         forced submission), and the submission is sent only within
                                                         this margin (else the run stops, explicitly incomplete).
                                                         The projection uses an estimate: the guard's per-
                                                         investigation cap is the backstop and the campaign guard's
                                                         guaranteed bounds are the financial limit
  output = max_output_tokens + max_tokens_per_call    - same, for the output
Attempts: Metrics = ``workflow.graph.MAX_ATTEMPTS`` runs at the full budget; Logs = 1 run + 1 corrective run at
``REPAIR_BUDGET_SHARE``.  The ``CampaignBudget`` guard is the hard limit; this model is for planning and caps.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from sre_agents.agents.logs_analysis.agent import DEFAULT_BUDGET as LOGS_DEFAULT_BUDGET
from sre_agents.agents.logs_analysis.runner import MAX_ATTEMPTS as LOGS_MAX_ATTEMPTS
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.common import Strict
from sre_agents.llm.budget import ModelPrice, PricingTable, price_from_entry
from sre_agents.runtime.runtime import FINAL_CALL_OVERSHOOT
from sre_agents.settings import Settings
from sre_agents.workflow.graph import MAX_ATTEMPTS as METRICS_MAX_ATTEMPTS

# A: Metrics (manifest profile) alone, B: Logs v1 alone, C: both on the same window (side by side);
# D: Metrics v3 (dynamic) alone, E: Logs v2 (dynamic) alone - the dynamic agents, for before/after comparisons.
Mode = Literal["A", "B", "C", "D", "E"]
MODES: tuple[Mode, ...] = ("A", "B", "C", "D", "E")
DYNAMIC_FIELDS = frozenset({"metrics_dynamic_budget", "logs_dynamic_budget"})
# Runtime identity (2026-12-05): optional, left out of the approval hash when unset (every manifest written before
# keeps its approved hash); REQUIRED for the profiles listed below.
IDENTITY_FIELDS = frozenset({"image_digest", "runtime_fingerprint"})
IDENTITY_REQUIRED_PROFILES = frozenset({"v3.2", "v3.2-p0"})
OPENAI_BASE_URL = "https://api.openai.com/v1"
CAP_EUR_MAX = 10.0                     # the authorised campaign maximum
MIN_RESERVE_SHARE = 0.20               # at least 20 % of the cap is kept as a safety reserve
INPUT_OVERSHOOT = FINAL_CALL_OVERSHOOT   # enforced by the runtime's input projection (no longer an assumption)
REASONING_MODEL_PREFIXES = ("o1", "o3", "o4", "gpt-5", "gpt-6")
LIMIT_FIELDS = ("max_llm_calls", "max_tool_calls", "max_input_tokens", "max_output_tokens", "max_tokens_per_call",
                "wall_clock_s", "llm_call_timeout_s", "tool_call_timeout_s", "max_llm_retries")


class ProviderConfig(Strict):
    """The campaign's model and request shape (Chat Completions).  The defaults are the historical gpt-4.1-mini
    request; reasoning models need ``max_tokens_param="max_completion_tokens"``, ``temperature=None`` and an
    explicit ``reasoning_effort`` (see ``sre_agents/llm/openai_compat.py``)."""

    base_url: Literal["https://api.openai.com/v1"] = OPENAI_BASE_URL
    model: str = Field(min_length=1, max_length=80, pattern=r"^[a-z0-9][a-z0-9.:-]*$")
    temperature: float | None = Field(default=0.0, ge=0.0, le=1.0, description="None: not sent.")
    final_output_mode: Literal["tool", "json_schema"] = "tool"
    reasoning_effort: Literal["", "none", "low", "medium", "high"] = Field(
        default="", description="'' = not sent (non-reasoning models).")
    max_tokens_param: Literal["max_tokens", "max_completion_tokens"] = "max_tokens"
    service_tier: Literal["default"] | None = Field(
        default=None, description="'default' pins standard pricing; None = not sent (the project's tier applies).")

    @model_validator(mode="after")
    def _reasoning_models(self) -> ProviderConfig:
        reasoning = self.reasoning_effort != "" or self.model.startswith(REASONING_MODEL_PREFIXES)
        if reasoning:
            if self.max_tokens_param != "max_completion_tokens":
                raise ValueError("a reasoning model needs max_tokens_param=max_completion_tokens (max_tokens is "
                                 "deprecated and does not bound reasoning tokens)")
            if self.temperature is not None:
                raise ValueError("a reasoning model is configured without temperature (temperature: null)")
            if not self.reasoning_effort:
                raise ValueError("a reasoning model needs an explicit reasoning_effort (its default is not 'none')")
        if self.model.startswith("gpt-6") and self.reasoning_effort != "none":
            # The agents always call tools, and OpenAI documents Chat Completions function calling for GPT-6
            # models only with reasoning_effort "none" (gpt-6-luna); other efforts need the Responses API.
            raise ValueError("GPT-6 models support Chat Completions function calling only with reasoning_effort=none")
        if self.model.startswith(REASONING_MODEL_PREFIXES) and self.service_tier != "default":
            raise ValueError("pin service_tier=default: 'auto' follows the project's tier, and Fast mode costs 2x")
        return self


class BudgetConfig(Strict):
    cap_eur: float = Field(gt=0, le=CAP_EUR_MAX, description="Authorised maximum (never exceeded by design).")
    internal_eur: float = Field(gt=0, description="What the guard lets the campaign commit.")
    eur_per_usd: float = Field(gt=0, description="Conservative conversion (>= the real rate).")
    input_safety: float = Field(default=1.25, ge=1.0, le=3.0)

    @model_validator(mode="after")
    def _reserve(self) -> BudgetConfig:
        if self.internal_eur > self.cap_eur * (1 - MIN_RESERVE_SHARE):
            raise ValueError(f"internal budget must leave >= {MIN_RESERVE_SHARE:.0%} of the cap as safety reserve")
        return self

    @property
    def reserve_eur(self) -> float:
        return round(self.cap_eur - self.internal_eur, 6)


class ExpectedSignal(Strict):
    signal: str
    description: str


class ScenarioEntry(Strict):
    """One scenario (or the no-incident control) of the campaign.  ``windows``: how many injection windows."""

    scenario_id: str = Field(pattern=r"^[a-z0-9_]+$")
    kind: Literal["incident", "control"]
    name: str
    description: str
    expected_signals: list[ExpectedSignal] = Field(default_factory=list)
    root_cause: str | None = None
    windows: int = Field(default=1, ge=1, le=4)
    window_s: int = Field(ge=60, le=3600)
    repetitions: dict[Mode, int] = Field(description="Investigations per window and mode (0 = mode not run).")
    investigation_timeout_s: float = Field(gt=0, le=1800)

    @model_validator(mode="after")
    def _check(self) -> ScenarioEntry:
        if any(n < 0 or n > 5 for n in self.repetitions.values()) or not any(self.repetitions.values()):
            raise ValueError("repetitions are 0..5 per mode, at least one mode")
        if (self.kind == "control") != (self.root_cause is None):
            raise ValueError("a control has no root cause; an incident has one")
        return self


class CampaignManifest(Strict):
    campaign_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,60}$")
    enabled: bool = Field(description="Must stay false until the operator approved this exact manifest.")
    purpose: str
    dataset: str = Field(description="Windows directory produced by scripts/run_full_campaign.py build-windows.")
    provider: ProviderConfig
    budget: BudgetConfig
    pricing_file: str
    metrics_profile: Literal["v1", "v2"] = "v2"
    metrics_budget: Budget
    logs_budget: Budget
    metrics_dynamic_budget: Budget | None = Field(default=None, description="Mode D (Metrics v3); required for D.")
    metrics_dynamic_profile: Literal["v3", "v3.1", "v3.2", "v3.2-p0"] = Field(
        default="v3", description="Profile of mode D. Left out of the approval hash when 'v3' (manifests written "
                                  "before v3.1 existed keep their approved hash).")
    logs_dynamic_budget: Budget | None = Field(default=None, description="Mode E (Logs v2); required for E.")
    image_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$", description=(
        "Image the campaign must run on (checked on the host by scripts/verify_pilot_image.py, which resolves the "
        "image by this digest only, never by a tag). Inside the approval hash."))
    runtime_fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$", description=(
        "Content fingerprint of that image's runtime (sre_campaign.integrity): the campaign process refuses to "
        "start unless its own fingerprint is identical (fail-closed, before any ledger or provider request). "
        "Inside the approval hash."))
    catalog_sha256: str = Field(pattern=r"^[0-9a-f]{64}$", description="Simulator catalogue the entries came from.")
    scenarios: list[ScenarioEntry] = Field(min_length=1)

    @model_validator(mode="after")
    def _check(self) -> CampaignManifest:
        ids = [s.scenario_id for s in self.scenarios]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate scenario ids")
        if (self.image_digest is None) != (self.runtime_fingerprint is None):
            raise ValueError("image_digest and runtime_fingerprint go together (the image and its runtime content)")
        if self.metrics_dynamic_profile in IDENTITY_REQUIRED_PROFILES and self.runtime_fingerprint is None:
            raise ValueError(f"profile {self.metrics_dynamic_profile} requires image_digest and runtime_fingerprint")
        for name, b, ref in (("metrics_budget", self.metrics_budget, metrics_reference_budget()),
                             ("logs_budget", self.logs_budget, LOGS_DEFAULT_BUDGET)):
            looser = [f for f in LIMIT_FIELDS if getattr(b, f) > getattr(ref, f)]
            if looser:
                raise ValueError(f"{name} loosens the runtime's default limits: {looser}")
            if b.max_policy_violations > ref.max_policy_violations or b.max_output_repairs > ref.max_output_repairs:
                raise ValueError(f"{name} loosens the runtime's policy limits")
        from sre_agents.agents.logs_analysis.agent import DYNAMIC_BUDGET as LOGS_DYNAMIC
        from sre_agents.agents.metrics_analysis.agent import DYNAMIC_BUDGET as METRICS_DYNAMIC
        for name, b, ref, mode in (("metrics_dynamic_budget", self.metrics_dynamic_budget, METRICS_DYNAMIC, "D"),
                                   ("logs_dynamic_budget", self.logs_dynamic_budget, LOGS_DYNAMIC, "E")):
            used = any(s.repetitions.get(mode, 0) for s in self.scenarios)        # type: ignore[call-overload]
            if used and b is None:
                raise ValueError(f"mode {mode} is planned but {name} is missing")
            if b is not None:
                looser = [f for f in LIMIT_FIELDS if getattr(b, f) > getattr(ref, f)]
                if looser or b.max_policy_violations > ref.max_policy_violations \
                        or b.max_output_repairs > ref.max_output_repairs:
                    raise ValueError(f"{name} loosens the dynamic agent's default limits: {looser}")
        return self

    def sha256(self) -> str:
        """Approval hash.  The optional dynamic-agent fields are left out when unset, so a manifest written before
        they existed (e.g. the approved GPT-6 Luna pilot) keeps its approved hash."""
        unset = {f for f in DYNAMIC_FIELDS | IDENTITY_FIELDS if getattr(self, f) is None}
        if self.metrics_dynamic_profile == "v3":
            unset.add("metrics_dynamic_profile")
        return hashlib.sha256(self.model_dump_json(exclude=unset or None).encode()).hexdigest()


def metrics_reference_budget() -> Budget:
    """The production orchestrator's Metrics budget: the CODE defaults of ``Settings`` (``model_construct`` reads
    no environment variable, so the reference cannot be loosened through the environment)."""
    return Settings.model_construct().budget()


def load_manifest(path: Path) -> CampaignManifest:
    return CampaignManifest.model_validate_json(path.read_text(encoding="utf-8"))


def load_pricing(path: Path, *, allow_unverified: bool = False) -> tuple[PricingTable, dict]:
    """The pricing table.  ``allow_unverified``: planning only (dry-run); the guard always needs verified prices."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if allow_unverified:
        table = PricingTable([price_from_entry(m, p) for m, p in data["models"].items()])
    else:
        table = PricingTable.from_json(data)
    return table, data


# --- cost model ------------------------------------------------------------------------------------------------
def run_tokens(b: Budget) -> tuple[int, int]:
    """Worst-case (input, output) tokens of one agent run under budget ``b``."""
    return math.ceil(b.max_input_tokens * (1 + INPUT_OVERSHOOT)), b.max_output_tokens + b.max_tokens_per_call


def _repair(b: Budget) -> Budget:
    from sre_agents.agents.logs_analysis.runner import repair_budget
    return repair_budget(b)


def agent_worst_case(agent: Literal["metrics", "logs", "metrics_dynamic", "logs_dynamic"], m: CampaignManifest) -> dict:
    """Worst case of one agent's investigation (all its attempts): LLM calls and tokens."""
    if agent == "metrics":
        runs = [m.metrics_budget] * METRICS_MAX_ATTEMPTS
    elif agent == "metrics_dynamic":
        if m.metrics_dynamic_budget is None:
            return {"llm_calls": 0, "input_tokens": 0, "output_tokens": 0}
        if m.metrics_dynamic_profile in ("v3.1", "v3.2", "v3.2-p0"):   # the second attempt is a REPAIR (repair budget)
            runs = [m.metrics_dynamic_budget] + [_repair(m.metrics_dynamic_budget)] * (METRICS_MAX_ATTEMPTS - 1)
        else:
            runs = [m.metrics_dynamic_budget] * METRICS_MAX_ATTEMPTS
    elif agent == "logs_dynamic":
        if m.logs_dynamic_budget is None:
            return {"llm_calls": 0, "input_tokens": 0, "output_tokens": 0}
        runs = [m.logs_dynamic_budget] + [_repair(m.logs_dynamic_budget)] * (LOGS_MAX_ATTEMPTS - 1)
    else:
        runs = [m.logs_budget] + [_repair(m.logs_budget)] * (LOGS_MAX_ATTEMPTS - 1)
    tin = sum(run_tokens(b)[0] for b in runs)
    tout = sum(run_tokens(b)[1] for b in runs)
    return {"llm_calls": sum(b.max_llm_calls for b in runs), "input_tokens": tin, "output_tokens": tout}


def mode_worst_case(mode: Mode, m: CampaignManifest, price: ModelPrice) -> dict:
    parts = {"A": ["metrics"], "B": ["logs"], "C": ["metrics", "logs"], "D": ["metrics_dynamic"],
             "E": ["logs_dynamic"]}[mode]
    calls = tin = tout = 0
    for a in parts:
        w = agent_worst_case(a, m)                     # type: ignore[arg-type]
        calls, tin, tout = calls + w["llm_calls"], tin + w["input_tokens"], tout + w["output_tokens"]
    eur = price.micro_eur(tin, tout, m.budget.eur_per_usd) / 1e6
    return {"llm_calls": calls, "input_tokens": tin, "output_tokens": tout, "worst_case_eur": round(eur, 6)}


def plan(m: CampaignManifest, pricing: PricingTable) -> dict:
    """Planned investigations and their worst-case cost (no I/O)."""
    price = pricing.price(m.provider.model)
    per_mode = {mode: mode_worst_case(mode, m, price) for mode in MODES}
    rows, total = [], {"investigations": 0, "llm_calls": 0, "input_tokens": 0, "output_tokens": 0,
                       "worst_case_eur": 0.0}
    for s in m.scenarios:
        n = {mode: s.windows * s.repetitions.get(mode, 0) for mode in MODES}
        row = {"scenario_id": s.scenario_id, "kind": s.kind, "windows": s.windows, "investigations": n,
               "llm_calls": sum(n[k] * per_mode[k]["llm_calls"] for k in MODES),
               "input_tokens": sum(n[k] * per_mode[k]["input_tokens"] for k in MODES),
               "output_tokens": sum(n[k] * per_mode[k]["output_tokens"] for k in MODES),
               "worst_case_eur": round(sum(n[k] * per_mode[k]["worst_case_eur"] for k in MODES), 6)}
        rows.append(row)
        total["investigations"] += sum(n.values())
        for k in ("llm_calls", "input_tokens", "output_tokens", "worst_case_eur"):
            total[k] += row[k]
    total["worst_case_eur"] = round(total["worst_case_eur"], 6)
    return {"per_mode": per_mode, "scenarios": rows, "total": total,
            "fits_internal_budget": total["worst_case_eur"] <= m.budget.internal_eur}
