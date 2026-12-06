"""The contract every agent runs under, enforced by ``runtime.AgentRuntime``."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, SerializeAsAny, model_validator

from .common import Strict
from .findings import MetricsAnalysisOutput
from .findings_v31 import MetricsAnalysisOutputV31
from .logs_findings import LogsAnalysisOutput
from .traces_findings import TracesAnalysisOutput


class Permission(StrEnum):
    """Capabilities a tool requires.  Only read permissions exist; there is no write permission to grant."""

    METRICS_READ = "metrics:read"
    LOGS_READ = "logs:read"        # the Loki tools; granted to the Logs Analysis agent only
    TRACES_READ = "traces:read"    # the Tempo tools (tools/tempo); granted to the Traces Analysis agent only


# Every agent output contract, by class name.  A stored report names the contract of each output
# (``output_model``) and is read back through this registry: an unknown name is a validation error, never a
# silently untyped dict.  A new agent registers its output model here.
OUTPUT_MODELS: dict[str, type[BaseModel]] = {
    MetricsAnalysisOutput.__name__: MetricsAnalysisOutput,
    LogsAnalysisOutput.__name__: LogsAnalysisOutput,
    MetricsAnalysisOutputV31.__name__: MetricsAnalysisOutputV31,     # Metrics v3.1 (detection / RCA axes)
    TracesAnalysisOutput.__name__: TracesAnalysisOutput,             # Traces Analysis agent (Phase 1)
}
# Reports written before ``output_model`` existed only ever held Metrics findings.
LEGACY_OUTPUT_MODEL = MetricsAnalysisOutput.__name__


def typed_output(data: Any, output_key: str, model_key: str = "output_model") -> Any:
    """``mode="before"`` helper: give ``data[output_key]`` its registered contract and name it in ``data[model_key]``.

    * an instance (built in memory by the runtime) keeps its class, which must be registered and must agree
      with an explicit ``model_key``;
    * a dict (read from JSON) is validated against the model named by ``model_key`` (legacy reports without
      the name: Metrics);
    * ``None`` stays ``None``.
    """
    if not isinstance(data, dict):
        return data
    out, name = data.get(output_key), data.get(model_key)
    if out is None:
        return data
    if isinstance(out, BaseModel):
        actual = type(out).__name__
        if OUTPUT_MODELS.get(actual) is not type(out):
            raise ValueError(f"output model {actual} is not registered in OUTPUT_MODELS")
        if name is not None and name != actual:
            raise ValueError(f"{model_key}={name!r} but the output is a {actual}")
        return {**data, model_key: actual}
    name = name or LEGACY_OUTPUT_MODEL
    model = OUTPUT_MODELS.get(name)
    if model is None:
        raise ValueError(f"unknown output model {name!r} (registered: {sorted(OUTPUT_MODELS)})")
    return {**data, model_key: name, output_key: model.model_validate(out)}


class Budget(Strict):
    max_llm_calls: int = Field(default=8, ge=2, le=50, description="Includes the reserved finalisation call.")
    max_tool_calls: int = Field(default=16, ge=0, le=100)
    max_input_tokens: int = Field(default=60_000, ge=1_000, le=1_000_000, description="Cumulated over the run.")
    max_output_tokens: int = Field(default=8_000, ge=500, le=200_000, description="Cumulated over the run.")
    max_tokens_per_call: int = Field(default=2_000, ge=200, le=32_000)
    wall_clock_s: float = Field(default=120.0, gt=0, le=1800)
    llm_call_timeout_s: float = Field(default=30.0, gt=0, le=300)
    tool_call_timeout_s: float = Field(default=10.0, gt=0, le=120)
    max_llm_retries: int = Field(default=2, ge=0, le=5)
    max_policy_violations: int = Field(default=3, ge=1, le=20)
    max_consecutive_tool_errors: int = Field(default=3, ge=1, le=20)
    max_output_repairs: int = Field(default=1, ge=0, le=3)
    max_context_tokens: int = Field(
        default=0, ge=0, le=1_000_000,
        description="Cap on the estimated size of one request (0 = none). Older tool results are summarised "
                    "to stay under it; providers such as Groq reject requests above their per-minute window.")


class AgentSpec(BaseModel):
    """Static, versioned declaration of an agent (not user input, so not ``Strict``)."""

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    name: str = Field(pattern=r"^[a-z0-9_]+$")
    version: str
    prompt_version: str
    input_model: type[BaseModel]
    output_model: type[BaseModel]
    permissions: frozenset[Permission]
    allowed_tools: frozenset[str]
    submit_tool: str = "submit_findings"
    budget: Budget = Field(default_factory=Budget)
    # Dynamic agents (Metrics v3, Logs v2): the structured investigation journal and the verification gate.
    journal_tool: str | None = Field(
        default=None, description="Name of the runtime-provided journal tool (contracts.investigation); None = off.")
    require_verification: bool = Field(
        default=False, description="Refuse a submission while committed checks are open and budget remains.")
    max_commitment_rejections: int = Field(default=2, ge=0, le=5)
    # --- Metrics v3.1 (all defaults = the v3 behaviour, so every existing agent runs exactly as before) ----------
    journal_mode: Literal["v3", "v31"] = Field(default="v3", description=(
        "v3: full-state steps, a check's plan anchored where the step is processed in its turn. v31: delta steps "
        "(contracts.investigation_v31) processed BEFORE the turn's data tools, relevance of resolving evidence."))
    context_policy: Literal["full", "working_memory"] = Field(default="full", description=(
        "working_memory: older tool results are sent as digests, older journal arguments are dropped and the "
        "current state is sent once per request (the full conversation stays in the transcript)."))
    show_token_budget: bool = Field(default=False, description="Tell the model its input-token budget and turns left.")
    finalize_instruction: str | None = Field(default=None, description="Replaces the default forced-submit message.")
    tool_descriptions: dict[str, str] = Field(default_factory=dict, description="Concise per-tool descriptions.")
    compact_schemas: bool = Field(default=False, description=(
        "Send tool / journal / submit parameter schemas without per-field descriptions and titles (names, types, "
        "enums, bounds and patterns are kept; the prompt carries the semantics)."))
    check_families: frozenset[str] = Field(default=frozenset(), description="v31: valid check targets.")
    # v31 hooks (agent-specific, deterministic): does fresh evidence measure a check's targets; post-submission
    # enforcement of the output contract against the harness state (never trusts the model on its checks).
    check_relevance: Any = Field(default=None, description="(fresh_ids, check, ledger) -> bool")
    output_enforcer: Any = Field(default=None, description="(output, journal_state, finalizing, ledger) -> output")
    max_open_checks: int = Field(default=3, ge=1, le=10, description="v31: open checks allowed at once.")
    # --- Metrics v3.2 hardening (2026-12-05; all defaults = the v3.1 behaviour, so v3.1 replays unchanged) ---------
    repeat_policy: Literal["violation", "reuse"] = Field(default="violation", description=(
        "violation: an identical data-tool call is refused and counted as a policy violation (v3.1). reuse: it is "
        "answered from the earlier result (same tool, same canonical arguments, same window, data settled), marked "
        "as reused, costs no tool call and is not a violation - up to max_reused_calls, then it is a violation and "
        "the run must submit."))
    max_reused_calls: int = Field(default=6, ge=0, le=20)
    recoverable_denials: bool = Field(default=False, description=(
        "A query refused for syntax / an unknown (non-denied) metric / a limit is a recoverable formal error "
        "('rejected_query', not counted as a policy violation) answered with a structured error; past "
        "max_rejected_queries the run must submit. Security refusals always stay 'denied_query'."))
    max_rejected_queries: int = Field(default=4, ge=0, le=20)
    denial_help: Any = Field(default=None, description="(tool, arguments, QueryDenied, first) -> dict of hints")
    structured_output_errors: bool = Field(default=False, description=(
        "A rejected submission gets one structured error per field (limit, value received, how to fix); purely "
        "formal errors (lengths, list sizes, patterns, types) use their own bounded correction budget."))
    max_format_repairs: int = Field(default=0, ge=0, le=3, description="Formal-only rejections allowed in a run.")
    partial_journal: bool = Field(default=False, description=(
        "A journal step with invalid items keeps its valid items; each rejected item is returned with its error "
        "and recorded (never silently dropped). The step is refused whole only if its valid part is invalid."))
    strict_policy_stop: bool = Field(default=False, description=(
        "Once max_policy_violations is reached, no further data tool of the turn runs and a submission in that same "
        "turn is NOT accepted: the run stops as aborted_policy (v3.1 accepted a submission sent in the same turn)."))
    journal_description_extra: str = Field(default="", description="v3.2: appended to the journal tool description.")
    repair_enforces_commitments: bool = Field(default=True, description=(
        "False: during a validator repair (resume), open checks do not block the corrected submission; they are "
        "closed as not executed and reported open, so the confidence caps and the 'verified' rule still apply."))
    # --- Phase 0 / P6 (2026-12-05; default None = the v3.2 behaviour, so every existing profile replays unchanged) ----
    output_normalizer: Any = Field(default=None, description=(
        "(arguments_json, model, tool_context | None) -> (arguments_json, notes): applied to submissions and v31 journal steps BEFORE "
        "validation; deterministic, announced normalisation of formal overruns only (contracts.normalize). Every "
        "note is returned to the model and recorded; semantic errors are never fixed."))

    @model_validator(mode="after")
    def _check(self) -> AgentSpec:
        if self.submit_tool in self.allowed_tools:
            raise ValueError("the submit tool is implicit and must not be listed in allowed_tools")
        if self.journal_tool is not None and (self.journal_tool in self.allowed_tools
                                              or self.journal_tool == self.submit_tool):
            raise ValueError("the journal tool is implicit and must not be listed in allowed_tools")
        if self.require_verification and self.journal_tool is None:
            raise ValueError("require_verification needs the journal tool (commitments are recorded there)")
        if self.journal_mode == "v31" and (self.journal_tool is None or self.check_relevance is None):
            raise ValueError("journal_mode v31 needs the journal tool and a check_relevance function")
        if OUTPUT_MODELS.get(self.output_model.__name__) is not self.output_model:
            raise ValueError(f"output model {self.output_model.__name__} is not registered in OUTPUT_MODELS")
        return self


class Usage(Strict):
    llm_calls: int = 0
    llm_retries: int = 0
    tool_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    estimated_cost_usd: float = 0.0
    duration_ms: int = 0


ViolationRule = Literal[
    "tool_not_allowed", "invalid_tool_arguments", "denied_query", "repeated_call",
    "tool_budget_exhausted", "no_tool_call", "invalid_output",
    "invalid_journal", "open_commitments", "journal_only_turn",
    # Metrics v3.2 (recorded, never counted toward max_policy_violations): a recoverable query refusal (syntax,
    # metric outside the curated allowlist, limits) and an identical call answered from its earlier result.
    "rejected_query", "reused_call",
]


class Violation(Strict):
    rule: ViolationRule
    detail: str = Field(max_length=500)
    at: datetime


AgentStatus = Literal["completed", "budget_exhausted", "timeout", "invalid_output", "aborted_policy", "failed"]


class AgentResult(Strict):
    agent: str
    agent_version: str
    prompt_version: str
    status: AgentStatus
    stop_reason: str
    output_model: str | None = Field(default=None, description="Name of the output contract (OUTPUT_MODELS).")
    output: SerializeAsAny[BaseModel] | None = None
    evidence_ids: list[str] = Field(default_factory=list)
    usage: Usage
    violations: list[Violation] = Field(default_factory=list)
    provider: str
    model: str
    error: str | None = None
    transcript: list[dict[str, Any]] = Field(default_factory=list, description="Redacted LLM conversation.")
    journal: list[dict[str, Any]] = Field(
        default_factory=list, description="Structured investigation steps and check ledger (dynamic agents).")
    # In-memory only (never serialised): what ``AgentRuntime.resume`` needs to repair this run without redoing it.
    _session: Any = PrivateAttr(default=None)

    @model_validator(mode="before")
    @classmethod
    def _typed(cls, data: Any) -> Any:
        return typed_output(data, "output")
