"""``AgentRuntime``: the execution harness around one agent run.

Everything the prompt asks for is also enforced here, in code:

* input validated against ``spec.input_model``, output against ``spec.output_model``
  (one repair round, then ``invalid_output``);
* the LLM only sees the tools that are both allowlisted for the agent and covered
  by its permissions; any other tool name is refused and recorded;
* budgets: LLM calls (the last one is reserved for a forced ``submit``), tool
  calls, cumulated input/output tokens, per-call max tokens, wall clock, per-call
  timeouts for LLM and tools;
* retries only for retryable provider errors, with backoff, counted in the budget;
* stop rules: valid submission, budget exhausted, timeout, too many policy
  violations, too many consecutive tool errors (-> forced submission);
* every LLM and tool call is logged and counted, never with secrets;
* dynamic agents (``spec.journal_tool``): a runtime-provided journal tool records the structured investigation
  state (``contracts.investigation``).  Each step is checked against what really happened (cited evidence was
  returned in this run; a check resolved as done cites evidence obtained after it was planned).  With
  ``spec.require_verification`` a submission is refused while committed checks are open and budget remains;
  at a forced finalisation the open checks are closed as "not executed (budget)" and reported.  The journal
  never decides what to investigate: it only keeps the agent to its own commitments.
"""

from __future__ import annotations

import asyncio
import copy
import json
import math
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ValidationError

from ..contracts.agent import AgentResult, AgentSpec, AgentStatus, Budget, Usage, Violation, ViolationRule
from ..contracts.common import utcnow
from ..contracts.investigation import JOURNAL_TOOL_DESCRIPTION, InvestigationStep
from ..contracts.investigation import CheckResolution
from ..contracts.investigation_v31 import (
    JOURNAL_TOOL_DESCRIPTION_V31,
    HypothesisUpdate,
    InvestigationStepV31,
    PlannedCheckV31,
)
from ..llm.base import ChatMessage, LLMError, LLMProvider, LLMResponse, ToolChoice, ToolSpec, estimate_tokens
from ..logs import get_logger, redact
from ..telemetry import LLM_CALLS, LLM_LATENCY, LLM_TOKENS, RUN_DURATION, RUNS, TOOL_CALLS, TOOL_LATENCY, VIOLATIONS
from ..tools.base import Tool, ToolContext, ToolError, ToolRegistry, drop_nulls, inline_schema, strict_schema
from ..tools.prometheus.client import PrometheusError
from ..tools.prometheus.guard import RECOVERABLE_DENIALS, QueryDenied

log = get_logger(__name__)

# Violations that count toward ``max_policy_violations`` (attempts to step outside the contract).
POLICY_RULES: frozenset[ViolationRule] = frozenset({"tool_not_allowed", "denied_query", "repeated_call"})
TOKEN_SOFT_LIMIT = 0.8   # past 80 % of a token budget the agent must submit
FINALIZE_RESERVE = 2     # LLM calls kept for the forced submission: the call itself + one retry
# Input-budget projection (2026-12-03 hardening, F3).  Before each call the runtime projects the cumulative input
# tokens with the next prompt (estimate x PROJECTION_SAFETY): an exploration call that would overrun
# ``max_input_tokens`` is replaced by the forced submission, and the forced submission itself is sent only if the
# projection stays within ``max_input_tokens x (1 + FINAL_CALL_OVERSHOOT)`` - the per-run worst case the campaign
# planner prices.  Otherwise the run stops as ``budget_exhausted`` (explicitly incomplete, no output).
PROJECTION_SAFETY = 1.25
FINAL_CALL_OVERSHOOT = 0.25
# Spending-guard refusals that make the run INCOMPLETE for lack of budget (status ``budget_exhausted``); an uncertain
# billing status (``budget_uncertain``) stays a failure: it is a safety stop, not a budget limit.
GUARD_BUDGET_CODES = frozenset({"budget_exhausted", "budget_investigation_cap", "budget_halted"})
_GUARD_STOP_PREFIX = "spending guard refused the next request ("


def guard_stop_reason(code: str) -> str:
    """The ``stop_reason`` of a run stopped by a spending-guard refusal (single definition, parsed back below)."""
    return f"{_GUARD_STOP_PREFIX}{code}): investigation incomplete"


def guard_stop_code(stop_reason: str | None) -> str | None:
    """The spending-guard code of a run stopped by the guard (None for any other stop)."""
    if not stop_reason or not stop_reason.startswith(_GUARD_STOP_PREFIX):
        return None
    return stop_reason[len(_GUARD_STOP_PREFIX):].split(")", 1)[0]
MAX_PROVIDER_WAIT_S = 60.0   # longest rate-limit wait a provider may ask for (see OpenAICompatProvider)
FINALIZE_TIME_SHARE = 0.3    # ... and at most this share of the wall clock is kept for the submission

FINALIZE_INSTRUCTION = (
    "Budget nearly exhausted. Call submit_findings NOW with what the evidence already shows. "
    "No other tool is available. Use status 'inconclusive' if the evidence is insufficient.")
def compact_schema(schema: Any) -> Any:
    """A JSON schema without ``description`` / ``title`` annotations (structure and constraints unchanged)."""
    if isinstance(schema, dict):
        return {k: compact_schema(v) for k, v in schema.items()
                if not (k in ("description", "title") and isinstance(v, str))}
    if isinstance(schema, list):
        return [compact_schema(v) for v in schema]
    return schema


REPAIR_HEADER = ("Your submission was rejected by the report validator. Your evidence, observations, hypotheses and "
                 "checks are kept: do NOT redo the investigation. Fix exactly these issues (query only what a fix "
                 "needs), then call submit_findings again:")
# Metrics v3.2: an identical call is answered from its earlier result only when the window's data is settled
# (it ended at least this long ago: no sample can still arrive for it).
REUSE_SETTLED_S = 300
FORMAL_ERROR_TYPES = frozenset({
    "too_long", "too_short", "string_too_long", "string_too_short", "string_pattern_mismatch", "missing",
    "extra_forbidden", "literal_error", "enum", "greater_than_equal", "less_than_equal", "greater_than",
    "less_than", "string_type", "int_type", "int_parsing", "float_type", "float_parsing", "bool_type",
    "bool_parsing", "list_type", "dict_type", "model_type", "none_required", "json_invalid", "int_from_float"})


def describe_validation_errors(exc: ValidationError, limit: int = 15) -> list[dict[str, Any]]:
    """One structured entry per error: the field, what is wrong, the limit and the value received, how to fix it,
    and whether it is FORMAL (a size, length, pattern or type - the content can stay the same) or SEMANTIC (fields
    contradict each other: the report itself must change).  Never changes or truncates anything; when there are
    more than ``limit`` errors, a last entry says how many are not listed (and whether any of them is semantic)."""
    out: list[dict[str, Any]] = []
    errors = exc.errors()
    for e in errors[:limit]:
        field_ = ".".join(str(p) for p in e["loc"]) or "(report)"
        ctx = e.get("ctx") or {}
        kind = "formal" if e["type"] in FORMAL_ERROR_TYPES else "semantic"
        item: dict[str, Any] = {"field": field_, "kind": kind, "problem": e["msg"][:300]}
        if e["type"] == "too_long":
            item.update(limit=ctx.get("max_length"), got=ctx.get("actual_length"),
                        fix=(f"at most {ctx.get('max_length')} items: keep the most relevant ones, or split the "
                             "item into several items that each respect the limit; nothing is truncated for you"))
        elif e["type"] == "string_too_long":
            got = len(e["input"]) if isinstance(e.get("input"), str) else None
            item.update(limit=ctx.get("max_length"), got=got,
                        fix=f"at most {ctx.get('max_length')} characters: write a shorter value")
        elif e["type"] in ("too_short", "string_too_short"):
            item.update(limit=ctx.get("min_length"), fix=f"at least {ctx.get('min_length')} (items or characters)")
        elif e["type"] == "string_pattern_mismatch":
            item.update(fix=f"must match the pattern {ctx.get('pattern')}")
        elif e["type"] in ("literal_error", "enum"):
            item.update(fix=f"use one of: {ctx.get('expected')}")
        elif e["type"] == "extra_forbidden":
            item.update(fix="remove this field: it is not part of the schema")
        elif e["type"] == "missing":
            item.update(fix="this field is required")
        elif kind == "semantic":
            item.update(fix=("fields of the report contradict each other: change the report so the rule holds, "
                             "from your evidence; do not invent values"))
        out.append(item)
    rest = errors[limit:]
    if rest:
        semantic = sum(1 for e in rest if e["type"] not in FORMAL_ERROR_TYPES)
        out.append({"field": "(more errors)", "kind": "semantic" if semantic else "formal",
                    "problem": f"{len(rest)} more error(s) not listed here ({semantic} semantic)",
                    "fix": "fix the errors above, then submit again: the remaining ones will be listed"})
    return out


def is_formal_only(exc: ValidationError) -> bool:
    """True when EVERY error (listed or not) is formal."""
    return all(e["type"] in FORMAL_ERROR_TYPES for e in exc.errors())


NO_TOOL_INSTRUCTION = ("Reply only with tool calls. Investigate with the available tools, then call "
                       "submit_findings with your final structured findings.")


def _max_items(model, field_name: str) -> int:
    """The ``max_length`` the schema declares for a list field (single source of truth for the salvage)."""
    return next(m.max_length for m in model.model_fields[field_name].metadata if getattr(m, "max_length", None))


_STEP_LISTS = tuple((name, item_model, _max_items(InvestigationStepV31, name)) for name, item_model in (
    ("hypotheses", HypothesisUpdate), ("planned_checks", PlannedCheckV31), ("resolved_checks", CheckResolution)))
_MAX_CONTRADICTIONS = _max_items(InvestigationStepV31, "contradictions")


def salvage_step(arguments: str) -> tuple[InvestigationStepV31, list[dict[str, Any]]] | None:
    """v3.2: keep the valid items of an invalid journal step; every rejected item is returned with its errors.
    None when the step cannot be read or its valid part is still invalid (it is then refused whole, as in v3.1)."""
    try:
        raw = json.loads(arguments or "{}")
    except ValueError:
        return None
    if not isinstance(raw, dict):
        return None
    kept = dict(raw)
    rejects: list[dict[str, Any]] = []
    for name, model, limit in _STEP_LISTS:
        items = raw.get(name)
        if not isinstance(items, list):
            continue
        good = []
        for i, item in enumerate(items):
            ref = item.get("id") if isinstance(item, dict) else None
            try:
                model.model_validate(item)
            except ValidationError as exc:
                rejects.append({"id": ref, "list": name, "index": i, "reason": "invalid item, not recorded",
                                "errors": describe_validation_errors(exc, 5)})
                continue
            if len(good) >= limit:
                rejects.append({"id": ref, "list": name, "index": i,
                                "reason": f"more than {limit} {name} in one step: not recorded (send it again)"})
                continue
            good.append(item)
        kept[name] = good
    if isinstance(raw.get("contradictions"), list):
        good_c = []
        for i, c in enumerate(raw["contradictions"]):
            if not isinstance(c, str) or len(c) > 160 or len(good_c) >= _MAX_CONTRADICTIONS:
                rejects.append({"id": None, "list": "contradictions", "index": i,
                                "reason": f"contradictions: at most {_MAX_CONTRADICTIONS} strings of at most 160 "
                                          "characters"})
                continue
            good_c.append(c)
        kept["contradictions"] = good_c
    if not rejects:
        return None
    try:
        return InvestigationStepV31.model_validate(kept), rejects
    except ValidationError:
        return None


class InvalidAgentInput(ValueError):
    pass


class _NeedFinalize(Exception):
    """A retry would consume the call reserved for the forced submission: finalise instead."""


class _Stop(Exception):
    def __init__(self, status: AgentStatus, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass
class _RunState:
    llm_calls: int = 0
    llm_retries: int = 0
    tool_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    repairs: int = 0
    no_tool_turns: int = 0
    consecutive_tool_errors: int = 0
    finalizing: bool = False
    deadline: float = float("inf")          # monotonic time at which the wall-clock budget expires
    compacted: int = 0
    finalize_announced: bool = False
    seen_calls: dict[str, list[str]] = field(default_factory=dict)
    evidence_ids: list[str] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)
    # --- dynamic agents: journal and commitments ------------------------------------------------------
    journal: list[dict[str, Any]] = field(default_factory=list)
    checks: dict[str, dict[str, Any]] = field(default_factory=dict)      # check id -> its ledger entry
    evidence_first: dict[str, int] = field(default_factory=dict)         # evidence id -> order of first return
    commitment_rejections: int = 0
    # --- v3.1 ----------------------------------------------------------------------------------------------
    hypotheses: dict[str, dict[str, Any]] = field(default_factory=dict)  # merged state of the delta steps
    journal_only_turns: int = 0
    repairs_started: int = 0
    last_request_tokens: int = 0                                          # estimate of the last request sent
    # --- v3.2 ----------------------------------------------------------------------------------------------
    reused_calls: int = 0
    rejected_queries: int = 0
    format_repairs: int = 0
    refused_calls: dict[str, dict[str, Any]] = field(default_factory=dict)   # call key -> its recoverable refusal
    call_order: dict[str, int] = field(default_factory=dict)                 # call key -> tool call number
    rejected_items: list[dict[str, Any]] = field(default_factory=list)       # what the harness refused, explicitly
    # --- Phase 0 / P6 ---------------------------------------------------------------------------------------
    normalized_items: list[dict[str, Any]] = field(default_factory=list)     # formal overruns the harness fixed

    @property
    def policy_violations(self) -> int:
        return sum(1 for v in self.violations if v.rule in POLICY_RULES)


class AgentRuntime:
    def __init__(self, llm: LLMProvider, registry: ToolRegistry, *, price_input_per_mtok: float = 0.0,
                 price_output_per_mtok: float = 0.0, final_output_mode: str = "tool",
                 sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        if final_output_mode not in ("tool", "json_schema"):
            raise ValueError("final_output_mode must be 'tool' or 'json_schema'")
        # "json_schema": the forced final submission uses a strict structured output instead of a forced
        # tool call (Groq rejects large forced tool calls too often - see README "Groq models").
        self._final_mode = final_output_mode
        self._llm = llm
        self._registry = registry
        self._price_in = price_input_per_mtok
        self._price_out = price_output_per_mtok
        self._sleep = sleep

    @property
    def provider(self) -> LLMProvider:
        return self._llm

    # ------------------------------------------------------------------------------------------
    async def run(self, spec: AgentSpec, agent_input: BaseModel, *, system_prompt: str,
                  user_messages: list[str], ctx: ToolContext) -> AgentResult:
        try:
            spec.input_model.model_validate(agent_input.model_dump())
        except ValidationError as exc:
            raise InvalidAgentInput(f"input does not match {spec.input_model.__name__}: {exc}") from None

        messages = [ChatMessage("system", system_prompt), *(ChatMessage("user", m) for m in user_messages)]
        return await self._execute(spec, messages, _RunState(), ctx)

    async def resume(self, spec: AgentSpec, previous: AgentResult, feedback: list[str], *,
                     ctx: ToolContext, budget: Budget | None = None) -> AgentResult:
        """Repair a completed run instead of redoing it (v3.1): same conversation, same evidence, same journal.

        The previous run's messages, evidence, journal, hypotheses and check ledger are kept; the validator's
        errors are appended as a user message; checks closed as "not executed" at the previous submission are
        reopened (they are still owed, and evidence obtained from now on is after their plan).  Counters restart:
        the repair has its own budget (``spec.budget``), which the campaign planner already prices as a second
        attempt.  Nothing the validator rejected is accepted because of the repair: the report is validated again.
        """
        session = getattr(previous, "_session", None)
        if session is None:
            raise ValueError("this result cannot be resumed (no in-memory session)")
        messages, old = session
        state = _RunState(seen_calls=copy.deepcopy(old.seen_calls), evidence_ids=list(old.evidence_ids),
                          evidence_first=dict(old.evidence_first), journal=copy.deepcopy(old.journal),
                          checks=copy.deepcopy(old.checks), hypotheses=copy.deepcopy(old.hypotheses),
                          repairs_started=old.repairs_started + 1, refused_calls=copy.deepcopy(old.refused_calls),
                          call_order=dict(old.call_order), rejected_items=copy.deepcopy(old.rejected_items),
                          normalized_items=copy.deepcopy(old.normalized_items))
        for c in state.checks.values():
            if c["status"] == "unresolved":
                c.update(status="open", result=None, reopened_for_repair=True)
        messages = [*messages, ChatMessage("user", REPAIR_HEADER + "\n" + "\n".join(f"- {f}" for f in feedback[:20]))]
        if budget is not None:                     # e.g. Metrics v3.1: half the run budget (as the Logs repair)
            spec = spec.model_copy(update={"budget": budget})
        return await self._execute(spec, messages, state, ctx)

    async def _execute(self, spec: AgentSpec, messages: list[ChatMessage], state: _RunState,
                       ctx: ToolContext) -> AgentResult:
        tools = self._registry.resolve(spec.allowed_tools, spec.permissions)
        submit = ToolSpec(spec.submit_tool, "Submit the final structured findings. Ends the investigation.",
                          inline_schema(spec.output_model))
        if spec.compact_schemas:
            submit = ToolSpec(submit.name, submit.description, compact_schema(submit.parameters))
        if spec.journal_mode == "v31":
            journal = ToolSpec(spec.journal_tool, JOURNAL_TOOL_DESCRIPTION_V31 + spec.journal_description_extra,
                               compact_schema(inline_schema(InvestigationStepV31)) if spec.compact_schemas
                               else inline_schema(InvestigationStepV31))
        else:
            journal = (ToolSpec(spec.journal_tool, JOURNAL_TOOL_DESCRIPTION, inline_schema(InvestigationStep))
                       if spec.journal_tool else None)
        started = time.perf_counter()
        output: BaseModel | None = None
        status: AgentStatus
        error: str | None = None
        log.info("agent_run_started", agent=spec.name, version=spec.version, tools=sorted(tools),
                 provider=self._llm.name, model=self._llm.model)
        try:
            state.deadline = time.monotonic() + spec.budget.wall_clock_s
            async with asyncio.timeout(spec.budget.wall_clock_s):
                output = await self._loop(spec, tools, submit, messages, state, ctx, journal)
            status, reason = "completed", "submitted"
        except _Stop as stop:
            status, reason = stop.status, stop.reason
        except TimeoutError:
            status, reason = "timeout", f"wall clock budget of {spec.budget.wall_clock_s}s exceeded"
        except LLMError as exc:
            if exc.code in GUARD_BUDGET_CODES:
                reason = guard_stop_reason(exc.code)
                status, error = "budget_exhausted", str(exc)
            else:
                status, reason, error = "failed", "llm_error", str(exc)
        except Exception as exc:
            log.exception("agent_run_crashed", agent=spec.name)
            status, reason, error = "failed", "internal_error", type(exc).__name__

        duration = time.perf_counter() - started
        usage = Usage(llm_calls=state.llm_calls, llm_retries=state.llm_retries, tool_calls=state.tool_calls,
                      input_tokens=state.input_tokens, output_tokens=state.output_tokens,
                      estimated_cost_usd=round((state.input_tokens * self._price_in
                                                + state.output_tokens * self._price_out) / 1e6, 6),
                      duration_ms=int(duration * 1000))
        RUNS.labels(spec.name, status).inc()
        RUN_DURATION.labels(spec.name).observe(duration)
        log.info("agent_run_finished", agent=spec.name, status=status, stop_reason=reason,
                 llm_calls=usage.llm_calls, tool_calls=usage.tool_calls, input_tokens=usage.input_tokens,
                 output_tokens=usage.output_tokens, violations=len(state.violations), duration_ms=usage.duration_ms)
        result = AgentResult(
            agent=spec.name, agent_version=spec.version, prompt_version=spec.prompt_version, status=status,
            stop_reason=reason if not state.repairs_started else f"{reason} (repair {state.repairs_started})",
            output=output if status == "completed" else None,
            evidence_ids=list(dict.fromkeys(state.evidence_ids)), usage=usage, violations=state.violations,
            provider=self._llm.name, model=self._llm.model, error=error,
            transcript=[redact(m.as_openai()) for m in messages],
            journal=self._journal_record(state) if spec.journal_tool else [])
        if spec.journal_mode == "v31":
            result._session = (list(messages), state)
        return result

    # ------------------------------------------------------------------------------------------
    async def _loop(self, spec: AgentSpec, tools: dict[str, Tool], submit: ToolSpec, messages: list[ChatMessage],
                    state: _RunState, ctx: ToolContext, journal: ToolSpec | None = None) -> BaseModel:
        b = spec.budget
        fin_text = spec.finalize_instruction or FINALIZE_INSTRUCTION
        while True:
            if state.policy_violations >= b.max_policy_violations:
                raise _Stop("aborted_policy", f"{state.policy_violations} policy violations")
            if state.llm_calls >= b.max_llm_calls:
                raise _Stop("budget_exhausted", "LLM call budget exhausted")
            if state.input_tokens >= b.max_input_tokens or state.output_tokens >= b.max_output_tokens:
                raise _Stop("budget_exhausted", "token budget exhausted")
            if not state.finalizing and (
                    state.llm_calls >= b.max_llm_calls - FINALIZE_RESERVE
                    or state.input_tokens >= TOKEN_SOFT_LIMIT * b.max_input_tokens
                    or state.output_tokens >= TOKEN_SOFT_LIMIT * b.max_output_tokens
                    or state.consecutive_tool_errors >= b.max_consecutive_tool_errors
                    or state.no_tool_turns >= 2
                    or self._time_left(state) < self._finalize_margin(b)):
                self._finalize(state, messages, fin_text)

            offered = [submit] if state.finalizing else [*(self._spec_of(spec, t) for t in tools.values()),
                                                         *([journal] if journal else []), submit]
            if b.max_context_tokens and estimate_tokens(messages, offered) > b.max_context_tokens:
                self._compact(spec, messages, offered, state)
                if not state.finalizing and estimate_tokens(messages, offered) > b.max_context_tokens:
                    self._finalize(state, messages, fin_text)      # nothing left to summarise: conclude now
                    offered = [submit]
            request = self._request(spec, messages, state, offered)
            if not state.finalizing and self._projected_input(request, offered, state) > b.max_input_tokens:
                self._finalize(state, messages, fin_text)          # the next exploration call would overrun the input budget
                offered = [submit]
                request = self._request(spec, messages, state, offered)
            choice: ToolChoice = submit.name if state.finalizing else "auto"
            structured = state.finalizing and self._final_mode == "json_schema"
            schema = strict_schema(spec.output_model) if structured else None
            if state.finalizing and self._projected_input(request, [] if structured else offered, state, schema) \
                    > b.max_input_tokens * (1 + FINAL_CALL_OVERSHOOT):
                raise _Stop("budget_exhausted",
                            "the forced submission would exceed the input token budget: investigation incomplete")
            try:
                state.last_request_tokens = estimate_tokens(request, offered)
                resp = await self._call_llm(spec, request, [] if structured else offered, choice, state,
                                            response_schema=schema)
            except _NeedFinalize:
                self._finalize(state, messages, fin_text)
                continue
            except LLMError as exc:
                if exc.code == "budget_investigation_cap" and not state.finalizing:
                    self._finalize(state, messages, fin_text)      # no room for exploration: try to submit what is known
                    continue
                raise

            if structured:
                messages.append(ChatMessage("assistant", (resp.content or "")[:20000]))
                accepted = self._structured_submission(spec, resp.content or "", messages, state)
                if accepted is not None:
                    return accepted
                if state.repairs > b.max_output_repairs:
                    raise _Stop("invalid_output", "submitted findings failed validation after the repair round")
                continue

            if not resp.tool_calls:
                state.no_tool_turns += 1
                self._violate(spec, state, "no_tool_call", "the model answered without calling a tool")
                messages.append(ChatMessage("assistant", (resp.content or "")[:2000]))
                messages.append(ChatMessage("user", NO_TOOL_INSTRUCTION))
                continue

            messages.append(ChatMessage("assistant", resp.content, resp.tool_calls))
            accepted: BaseModel | None = None
            calls = list(resp.tool_calls)
            if spec.journal_mode == "v31" and journal is not None:
                # The step of this turn is recorded BEFORE its data tools run (its plans precede their evidence),
                # and the submission is handled last (it sees this turn's resolutions).
                calls = ([c for c in calls if c.name == journal.name]
                         + [c for c in calls if c.name not in (journal.name, submit.name)]
                         + [c for c in calls if c.name == submit.name])
                if not state.finalizing and calls and all(c.name == journal.name for c in calls):
                    state.journal_only_turns += 1
                    if state.journal_only_turns > 1:
                        self._violate(spec, state, "journal_only_turn",
                                      "a model turn spent only on the journal (it resends the whole context)")
            for call in calls:
                if call.name == submit.name:
                    accepted = accepted or self._submission(spec, call.arguments, call.id, messages, state, ctx)
                    continue
                if journal is not None and call.name == journal.name:
                    entry = (self._journal_step_v31(spec, call.arguments, state, ctx) if spec.journal_mode == "v31"
                             else self._journal_step(spec, call.arguments, state))
                    messages.append(ChatMessage("tool", json.dumps(entry, separators=(",", ":")),
                                                tool_call_id=call.id))
                    continue
                if not state.finalizing and self._time_left(state) < self._finalize_margin(b):
                    state.finalizing = True   # keep the reserved time; announced after this turn's tool replies
                result = await self._tool(spec, tools, call.name, call.arguments, state, ctx)
                messages.append(ChatMessage("tool", json.dumps(result, separators=(",", ":")),
                                            tool_call_id=call.id))
            if spec.strict_policy_stop and state.policy_violations >= b.max_policy_violations:
                raise _Stop("aborted_policy", f"{state.policy_violations} policy violations")
            if accepted is not None:
                return accepted
            if state.finalizing and not state.finalize_announced:
                self._finalize(state, messages, fin_text)
            if state.repairs > b.max_output_repairs:
                raise _Stop("invalid_output", "submitted findings failed validation after the repair round")

    @staticmethod
    def _projected_input(messages: list[ChatMessage], tools: list[ToolSpec], state: _RunState,
                         schema: dict[str, Any] | None = None) -> int:
        """Cumulative input tokens if the next request is sent (estimate x PROJECTION_SAFETY)."""
        n = estimate_tokens(messages, tools)
        if schema is not None:
            n += len(json.dumps(schema, separators=(",", ":"))) // 3
        return state.input_tokens + math.ceil(n * PROJECTION_SAFETY)

    @staticmethod
    def _time_left(state: _RunState) -> float:
        return state.deadline - time.monotonic()

    @staticmethod
    def _finalize_margin(b) -> float:
        """Time kept for the forced submission: one call plus a possible rate-limit wait."""
        return min(FINALIZE_TIME_SHARE * b.wall_clock_s, b.llm_call_timeout_s + MAX_PROVIDER_WAIT_S)

    @staticmethod
    def _compact(spec: AgentSpec, messages: list[ChatMessage], offered: list[ToolSpec], state: _RunState) -> None:
        """Summarise the oldest tool results until the request fits ``max_context_tokens``.

        The digest keeps every evidence id and the exact statistics of the top series, so the model can
        still cite them; the full results stay in the evidence ledger (and in the report).
        """
        cap = spec.budget.max_context_tokens
        for i, m in enumerate(messages):
            if estimate_tokens(messages, offered) <= cap:
                break
            if m.role != "tool" or not m.content or m.content.startswith('{"compacted"'):
                continue
            try:
                body = json.loads(m.content)
            except ValueError:
                continue
            if body.get("status") != "ok" or "evidence" not in body:
                continue
            digest = {"compacted": True, "tool": body.get("tool"), "service": body.get("service"),
                      "evidence": [{"evidence_id": e.get("evidence_id"), "query": e.get("query"),
                                    "unit": e.get("unit"),
                                    "series": [{k: v for k, v in s.items() if k != "change_ratio"}
                                               for s in e.get("series", [])[:2]]}
                                   for e in body["evidence"]]}
            messages[i] = ChatMessage("tool", json.dumps(digest, separators=(",", ":")), tool_call_id=m.tool_call_id)
            state.compacted += 1
        log.info("context_compacted", agent=spec.name, tool_results_summarised=state.compacted,
                 estimated_tokens=estimate_tokens(messages, offered), cap=cap)

    @staticmethod
    def _finalize(state: _RunState, messages: list[ChatMessage], text: str = FINALIZE_INSTRUCTION) -> None:
        state.finalizing = True
        if not state.finalize_announced:
            state.finalize_announced = True
            messages.append(ChatMessage("user", text))

    @staticmethod
    def _normalize(spec: AgentSpec, state: _RunState, kind: str, text: str, model: type[BaseModel],
                   ctx: ToolContext | None = None) -> tuple[str, list[dict[str, Any]]]:
        """Phase 0 / P6: the announced, deterministic normalisation of formal overruns (None = off: v3.2 and older)."""
        if spec.output_normalizer is None:
            return text, []
        text, notes = spec.output_normalizer(text, model, ctx)
        if notes:
            state.normalized_items.append({"type": kind, "llm_call": state.llm_calls, "notes": notes})
        return text, notes

    @staticmethod
    def _adjust(output: BaseModel, notes: list[dict[str, Any]]) -> BaseModel:
        adj = getattr(output, "harness_adjustments", None)
        if not notes or adj is None or len(adj) >= 20:
            return output
        from ..contracts.normalize import describe
        return output.model_copy(update={"harness_adjustments": [*adj, describe(notes)]})

    def _structured_submission(self, spec: AgentSpec, content: str, messages: list[ChatMessage],
                               state: _RunState) -> BaseModel | None:
        content, notes = self._normalize(spec, state, "submission", content, spec.output_model)
        try:
            output = spec.output_model.model_validate(drop_nulls(json.loads(content)))
        except (ValueError, ValidationError) as exc:
            if spec.structured_output_errors and isinstance(exc, ValidationError):
                details = self._count_rejection(spec, state, exc)
                messages.append(ChatMessage("user", "Your findings were rejected (nothing was changed or truncated; "
                                            "your evidence is kept). Fix exactly these errors and answer again with "
                                            "the corrected findings JSON only: "
                                            + json.dumps(details, separators=(",", ":"))[:3000]))
                return None
            state.repairs += 1
            if isinstance(exc, ValidationError):
                errors = [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:15]]
            else:
                errors = [f"not valid JSON: {str(exc)[:200]}"]
            self._violate(spec, state, "invalid_output", "; ".join(errors)[:500])
            messages.append(ChatMessage("user", "Your findings were rejected: " + "; ".join(errors)[:1500]
                                        + ". Answer again with the corrected findings JSON only."))
            return None
        return self._adjust(output, notes)

    def _submission(self, spec: AgentSpec, arguments: str, call_id: str, messages: list[ChatMessage],
                    state: _RunState, ctx: ToolContext | None = None) -> BaseModel | None:
        arguments, notes = self._normalize(spec, state, "submission", arguments, spec.output_model, ctx)
        try:
            output = spec.output_model.model_validate_json(arguments)
        except ValidationError as exc:
            if spec.structured_output_errors:
                details = self._count_rejection(spec, state, exc)
                reply: dict[str, Any] = {
                    "status": "rejected", "reason": "findings do not match the schema", "errors": details,
                    "kept": "your evidence, journal and checks are kept; nothing was changed or truncated",
                    "action": "fix exactly these errors and call submit_findings again"}
                if notes:
                    reply["kept"] = ("your evidence, journal and checks are kept; only the formal overruns listed in "
                                     "'normalized' were changed")
                    reply["normalized"] = notes
                messages.append(ChatMessage("tool", json.dumps(reply, separators=(",", ":")), tool_call_id=call_id))
                return None
            state.repairs += 1
            errors = [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:15]]
            self._violate(spec, state, "invalid_output", "; ".join(errors)[:500])
            messages.append(ChatMessage("tool", json.dumps(
                {"status": "rejected", "reason": "findings do not match the schema", "errors": errors,
                 "action": "fix the errors and call submit_findings again"}), tool_call_id=call_id))
            return None
        if spec.require_verification:
            blocking = self._commitment_problems(state)
            in_repair = state.repairs_started > 0 and not spec.repair_enforces_commitments
            if blocking and not state.finalizing and not in_repair \
                    and state.commitment_rejections < spec.max_commitment_rejections:
                state.commitment_rejections += 1
                self._violate(spec, state, "open_commitments", "; ".join(blocking)[:500])
                messages.append(ChatMessage("tool", json.dumps({
                    "status": "rejected", "reason": "investigation commitments are not met", "problems": blocking,
                    "open_checks": [{"id": c["id"], "goal": c["goal"]} for c in state.checks.values()
                                    if c["status"] == "open"],
                    "action": (f"run the open checks with the data tools, then record them in {spec.journal_tool} "
                               "(resolved_checks: done + the new evidence ids), or resolve them as not_possible "
                               "with the reason; then call submit_findings again")}), tool_call_id=call_id))
                return None
        self._close_open_checks(state, "not executed: budget exhausted (forced submission)" if state.finalizing
                                else "not executed: validator repair (checks not re-enforced)"
                                if state.repairs_started and not spec.repair_enforces_commitments
                                else "not executed: submitted while still open")
        if spec.output_enforcer is not None:
            # v3.1: the harness, not the model, states which checks ran, and caps what the model may conclude.
            output = spec.output_enforcer(output, self._journal_state(state), state.finalizing,
                                          ctx.ledger if ctx is not None else None)
        if notes:
            output = self._adjust(output, notes)
            messages.append(ChatMessage("tool", json.dumps({"status": "accepted", "normalized": notes},
                                                           separators=(",", ":")), tool_call_id=call_id))
            return output
        messages.append(ChatMessage("tool", json.dumps({"status": "accepted"}), tool_call_id=call_id))
        return output

    async def _tool(self, spec: AgentSpec, tools: dict[str, Tool], name: str, arguments: str,
                    state: _RunState, ctx: ToolContext) -> dict[str, Any]:
        b = spec.budget
        if state.finalizing:
            return {"status": "error", "error": "only submit_findings is available now"}
        if spec.strict_policy_stop and state.policy_violations >= b.max_policy_violations:
            return {"status": "error", "error": "policy violation limit reached: no further tool call is executed"}
        tool = tools.get(name)
        if tool is None:
            self._violate(spec, state, "tool_not_allowed", f"tool '{name[:80]}' is not available to this agent")
            TOOL_CALLS.labels("not_allowed", "denied").inc()
            return {"status": "error", "error": f"tool '{name[:80]}' does not exist or is not allowed"}
        if state.tool_calls >= b.max_tool_calls:
            self._violate(spec, state, "tool_budget_exhausted", f"call to {name} refused")
            state.finalizing = True
            return {"status": "error", "error": "tool call budget exhausted; submit your findings"}
        try:
            args = tool.args_model.model_validate_json(arguments or "{}")
        except ValidationError as exc:
            state.consecutive_tool_errors += 1
            msg = "; ".join(f"{'.'.join(str(p) for p in e['loc']) or 'args'}: {e['msg']}" for e in exc.errors()[:5])
            self._violate(spec, state, "invalid_tool_arguments", f"{name}: {msg}"[:500])
            TOOL_CALLS.labels(name, "invalid_args").inc()
            return {"status": "error", "error": f"invalid arguments: {msg}"}
        key = f"{name}:{args.model_dump_json()}"
        if key in state.seen_calls and spec.repeat_policy == "reuse":
            reused = self._reuse(spec, state, key, ctx)
            if reused is not None:
                return self._with_budget(spec, state, reused)
        elif key in state.seen_calls:
            self._violate(spec, state, "repeated_call", key[:200])
            return {"status": "error", "error": "this exact call was already executed; reuse its evidence",
                    "evidence_ids": state.seen_calls[key]}
        if key in state.refused_calls and spec.recoverable_denials:
            # the identical query was already refused: answer with that refusal, nothing is sent again
            state.reused_calls += 1
            self._violate(spec, state, "reused_call", f"refused again: {key[:180]}")
            if state.reused_calls > spec.max_reused_calls:
                self._violate(spec, state, "repeated_call", f"reuse limit {spec.max_reused_calls} reached: {key[:150]}")
                state.finalizing = True
            return self._with_budget(spec, state, {**state.refused_calls[key], "repeated": True,
                                                   "note": "this identical query was already refused: reformulate"})

        state.tool_calls += 1
        started = time.perf_counter()
        outcome = "ok"
        try:
            async with asyncio.timeout(b.tool_call_timeout_s):
                out = await tool.run(args, ctx)
        except QueryDenied as exc:
            outcome = "denied"
            kind = getattr(exc, "kind", "security")
            if spec.recoverable_denials and kind in RECOVERABLE_DENIALS:
                result = self._recoverable_denial(spec, state, name, arguments, exc, kind)
                state.refused_calls[key] = dict(result)
            else:
                self._violate(spec, state, "denied_query", f"{name}: {exc}")
                result = {"status": "error", "error": f"query denied by policy: {exc}"}
        except TimeoutError:
            outcome = "timeout"
            result: dict[str, Any] = {"status": "error", "error": f"tool timed out after {b.tool_call_timeout_s}s"}
        except (ToolError, PrometheusError) as exc:
            outcome = "error"
            result = {"status": "error", "error": str(exc)[:300]}
        except Exception as exc:
            outcome = "error"
            log.exception("tool_crashed", tool=name)
            result = {"status": "error", "error": f"internal tool error ({type(exc).__name__})"}
        else:
            state.seen_calls[key] = out.evidence_ids
            state.call_order[key] = state.tool_calls
            for eid in out.evidence_ids:
                state.evidence_first.setdefault(eid, len(state.evidence_first))
            state.evidence_ids.extend(out.evidence_ids)
            ctx.ledger.mark(out.evidence_ids)    # provenance of records served from the ledger (no new add)
            result = {"status": "ok", **out.content}
        # The model sees what it has left, so it can plan to submit in time.
        result = self._with_budget(spec, state, result)
        state.consecutive_tool_errors = 0 if outcome == "ok" else state.consecutive_tool_errors + 1
        elapsed = time.perf_counter() - started
        TOOL_CALLS.labels(name, outcome).inc()
        TOOL_LATENCY.labels(name).observe(elapsed)
        log.info("tool_call", agent=spec.name, tool=name, args=args.model_dump(), outcome=outcome,
                 duration_ms=int(elapsed * 1000))
        return result

    def _with_budget(self, spec: AgentSpec, state: _RunState, result: dict[str, Any]) -> dict[str, Any]:
        b = spec.budget
        result["budget_left"] = {"tool_calls": max(b.max_tool_calls - state.tool_calls, 0),
                                 "llm_turns_before_forced_submit": max(
                                     b.max_llm_calls - FINALIZE_RESERVE - state.llm_calls, 0)}
        if spec.show_token_budget:
            result["budget_left"].update(self._token_budget(spec, state))
        return result

    # --- v3.2: identical calls, recoverable refusals, structured rejections ------------------------------------
    @staticmethod
    def _settled(ctx: ToolContext) -> bool:
        """The window's data can no longer change (it ended REUSE_SETTLED_S ago): an identical query over it
        returns the identical result, so the earlier one may be reused."""
        return ctx.window.end.timestamp() <= time.time() - REUSE_SETTLED_S

    def _reuse(self, spec: AgentSpec, state: _RunState, key: str, ctx: ToolContext) -> dict[str, Any] | None:
        """Answer an identical call from its earlier result (None: not safe - the call is executed again)."""
        ids = state.seen_calls[key]
        if not ids or not self._settled(ctx) or any(ctx.ledger.get(e) is None for e in ids):
            return None                   # nothing recorded to repeat (e.g. list_metrics), or not provably identical
        state.reused_calls += 1
        if state.reused_calls > spec.max_reused_calls:
            self._violate(spec, state, "repeated_call", f"reuse limit {spec.max_reused_calls} reached: {key[:150]}")
            state.finalizing = True
            return {"status": "error", "error": (f"identical calls repeated more than {spec.max_reused_calls} times: "
                                                 "submit your findings now"), "evidence_ids": ids}
        self._violate(spec, state, "reused_call", key[:200])
        ctx.ledger.mark(ids)              # served again to this attempt (provenance), never re-created
        evidence = []
        for eid in ids:
            ev = ctx.ledger.get(eid)
            series = [{k: v for k, v in s.model_dump(mode="json").items()
                       if k in ("labels", "baseline_mean", "baseline_max", "incident_mean", "incident_min",
                                "incident_max", "incident_last", "change_ratio")} for s in getattr(ev, "series", [])[:3]]
            evidence.append({"evidence_id": eid, "query": getattr(ev, "query_id", None), "status": ev.status,
                             "unit": getattr(ev, "unit", None), "series": series,
                             "more_series": max(len(getattr(ev, "series", [])) - 3, 0)})
        return {"status": "ok", "reused": True,
                "note": (f"identical call already executed in this run (tool call #{state.call_order.get(key, '?')}): "
                         "its result is repeated below, nothing was queried again. Reused evidence keeps the order "
                         "in which it was first obtained: it cannot resolve as done a check planned after that call "
                         "(resolve such a check with new evidence, or as not_possible with the reason)."),
                "evidence_ids": ids, "evidence": evidence}

    def _recoverable_denial(self, spec: AgentSpec, state: _RunState, name: str, arguments: str, exc: QueryDenied,
                            kind: str) -> dict[str, Any]:
        state.rejected_queries += 1
        self._violate(spec, state, "rejected_query", f"{name}: [{kind}] {exc}")
        left = spec.max_rejected_queries - state.rejected_queries
        result: dict[str, Any] = {
            "status": "error", "error": f"query rejected ({kind}): {exc}", "kind": kind, "recoverable": True,
            "explanation": {"syntax": "Prometheus could not parse the text: it is not valid PromQL.",
                            "unknown_metric": "this metric is not in the curated allowlist (list_metrics); the "
                                              "allowlist is never widened.",
                            "limit": "the query exceeds a limit of the tool (see the error)."}.get(kind, "")}
        if spec.denial_help is not None:
            result.update(spec.denial_help(name, arguments, exc, state.rejected_queries == 1) or {})
        if left <= 0:
            result["action"] = "rejected-query limit reached: no more exploration, submit your findings now"
            state.finalizing = True
        else:
            result["action"] = f"reformulate (at most {left} more rejected queries before the forced submission)"
        return result

    def _count_rejection(self, spec: AgentSpec, state: _RunState, exc: ValidationError) -> list[dict[str, Any]]:
        """Structured rejection of a submission; formal-only errors use their own bounded budget."""
        details = describe_validation_errors(exc)
        formal = is_formal_only(exc)                   # every error, not only the listed ones
        if formal and state.format_repairs < spec.max_format_repairs:
            state.format_repairs += 1
        else:
            state.repairs += 1
        self._violate(spec, state, "invalid_output",
                      "; ".join(f"{d['field']}: {d['problem']}" for d in details)[:500])
        state.rejected_items.append({"type": "submission", "llm_call": state.llm_calls,
                                     "formal_only": formal, "errors": details})
        return details

    async def _call_llm(self, spec: AgentSpec, messages: list[ChatMessage], tools: list[ToolSpec],
                        choice: ToolChoice, state: _RunState,
                        response_schema: dict[str, Any] | None = None) -> LLMResponse:
        b = spec.budget
        attempt = 0
        # Outside finalisation one call stays reserved for the forced submission, retries included.
        reserve = 0 if state.finalizing else FINALIZE_RESERVE
        throttle = getattr(self._llm, "throttle_delay", None)
        while True:
            if throttle is not None:
                # Provider-side rate limit (e.g. Groq tokens/minute): wait for capacity instead of
                # spending a call on a certain 429.  Bounded by the run's wall clock.
                delay = throttle(messages, tools, b.max_tokens_per_call)
                if delay > 0 and not state.finalizing and (
                        self._time_left(state) - delay < self._finalize_margin(b)):
                    raise _NeedFinalize()      # waiting would eat the time kept for the submission
                if delay > 0:
                    log.info("llm_throttled", agent=spec.name, wait_s=round(delay, 2))
                    await self._sleep(delay)
            state.llm_calls += 1
            started = time.perf_counter()
            try:
                resp = await asyncio.wait_for(
                    self._llm.chat(messages, tools, tool_choice=choice, max_tokens=b.max_tokens_per_call,
                                   timeout_s=b.llm_call_timeout_s,
                                   # only passed when used: providers without structured outputs keep working
                                   **({"response_schema": response_schema} if response_schema else {})),
                    timeout=b.llm_call_timeout_s + 1)
            except (TimeoutError, LLMError) as exc:
                retryable = isinstance(exc, asyncio.TimeoutError) or exc.retryable
                err = exc if isinstance(exc, LLMError) else LLMError("LLM call timed out", retryable=True)
                LLM_CALLS.labels(self._llm.name, self._llm.model, "error").inc()
                log.warning("llm_call_failed", agent=spec.name, error=str(err), retryable=retryable,
                            attempt=attempt + 1)
                if err.hint:
                    # The provider rejected the model's tool call before we could see it (Groq validates the
                    # arguments against the schema): tell the model why, so the retry is not a blind repeat.
                    messages.append(ChatMessage("user", "Your last tool call was rejected by the API: "
                                                f"{err.hint[:300]}. Call the tool again with arguments that "
                                                "match its schema exactly."))
                if retryable and attempt < b.max_llm_retries:
                    if state.llm_calls >= b.max_llm_calls - reserve:
                        if reserve:
                            raise _NeedFinalize() from None
                        raise err from None
                    attempt += 1
                    state.llm_retries += 1
                    delay = err.retry_after_s if err.retry_after_s is not None else (2 ** attempt) * 0.5
                    await self._sleep(delay + random.uniform(0, 0.25))
                    continue
                raise err from None
            elapsed = time.perf_counter() - started
            state.input_tokens += resp.usage.input_tokens
            state.output_tokens += resp.usage.output_tokens
            LLM_CALLS.labels(self._llm.name, self._llm.model, "ok").inc()
            LLM_LATENCY.labels(self._llm.name, self._llm.model).observe(elapsed)
            LLM_TOKENS.labels(self._llm.name, self._llm.model, "input").inc(resp.usage.input_tokens)
            LLM_TOKENS.labels(self._llm.name, self._llm.model, "output").inc(resp.usage.output_tokens)
            log.info("llm_call", agent=spec.name, model=resp.model or self._llm.model,
                     input_tokens=resp.usage.input_tokens, output_tokens=resp.usage.output_tokens,
                     tool_calls=[c.name for c in resp.tool_calls], finish_reason=resp.finish_reason,
                     duration_ms=int(elapsed * 1000), finalizing=state.finalizing)
            return resp

    # --- dynamic agents: journal --------------------------------------------------------------------------
    def _journal_step(self, spec: AgentSpec, arguments: str, state: _RunState) -> dict[str, Any]:
        """Validate and record one investigation step.  Never queries data; costs no tool budget."""
        if len([e for e in state.journal if e["type"] == "step"]) >= 2 * spec.budget.max_llm_calls:
            self._violate(spec, state, "invalid_journal", "too many journal steps")
            return {"status": "error", "error": "journal step limit reached: investigate or submit"}
        try:
            step = InvestigationStep.model_validate_json(arguments or "{}")
        except ValidationError as exc:
            msg = "; ".join(f"{'.'.join(str(p) for p in e['loc']) or 'step'}: {e['msg']}" for e in exc.errors()[:6])
            self._violate(spec, state, "invalid_journal", msg[:500])
            return {"status": "error", "error": f"invalid journal step: {msg}"}
        known = state.evidence_first
        warnings: list[str] = []
        rejected: list[dict[str, str]] = []
        hyps = []
        for h in step.hypotheses:
            unknown = [e for e in h.evidence_ids if e not in known]
            if unknown:
                warnings.append(f"{h.id}: evidence {unknown} was never returned in this run and is ignored")
            hyps.append({**h.model_dump(), "evidence_ids": [e for e in h.evidence_ids if e in known]})
        mark = len(known)                       # evidence returned from now on is "after" this step's plans
        for c in step.planned_checks:
            prev = state.checks.get(c.id)
            if prev is not None and prev["status"] != "open":
                rejected.append({"id": c.id, "reason": f"check id {c.id} is already {prev['status']}: use a new id"})
                continue
            if prev is None:
                state.checks[c.id] = {"id": c.id, "hypothesis_ids": c.hypothesis_ids, "kind": c.kind, "goal": c.goal,
                                      "status": "open", "planned_at_step": len(state.journal) + 1,
                                      "planned_at_evidence": mark, "planned_at_llm_call": state.llm_calls}
        for r in step.resolved_checks:
            c = state.checks.get(r.id)
            if c is None or c["status"] != "open":
                rejected.append({"id": r.id, "reason": "no open check with this id (plan it first)"
                                 if c is None else f"check {r.id} is already {c['status']}"})
                continue
            if r.outcome == "done":
                unknown = [e for e in r.evidence_ids if e not in known]
                fresh = [e for e in r.evidence_ids if known.get(e, -1) >= c["planned_at_evidence"]]
                if unknown or not fresh:
                    why = (f"evidence {unknown} was never returned in this run" if unknown else
                           "none of the cited evidence was obtained after the check was planned: run the check")
                    rejected.append({"id": r.id, "reason": why})
                    continue
            c.update(status=r.outcome, resolved_at_step=len(state.journal) + 1, evidence_ids=r.evidence_ids,
                     result=r.result, effect=r.effect, resolved_at_llm_call=state.llm_calls)
        entry = {"type": "step", "seq": len(state.journal) + 1, "llm_call": state.llm_calls,
                 "tool_calls_so_far": state.tool_calls, "evidence_so_far": len(known),
                 **step.model_dump(), "hypotheses": hyps, "rejected": rejected, "warnings": warnings}
        state.journal.append(entry)
        log.info("journal_step", agent=spec.name, seq=entry["seq"], decision=step.decision,
                 hypotheses=len(hyps), planned=len(step.planned_checks), resolved=len(step.resolved_checks),
                 rejected=len(rejected))
        out: dict[str, Any] = {"status": "recorded", "step": entry["seq"],
                               "open_checks": sorted(i for i, c in state.checks.items() if c["status"] == "open")}
        if rejected:
            out["rejected"] = rejected
        if warnings:
            out["warnings"] = warnings
        return out

    @staticmethod
    def _commitment_problems(state: _RunState) -> list[str]:
        problems = []
        if not any(e["type"] == "step" for e in state.journal):
            problems.append("no investigation step was recorded (record your hypotheses and checks)")
        open_ids = sorted(i for i, c in state.checks.items() if c["status"] == "open")
        if open_ids:
            problems.append(f"committed checks still open: {open_ids}")
        return problems

    @staticmethod
    def _close_open_checks(state: _RunState, reason: str) -> None:
        for c in state.checks.values():
            if c["status"] == "open":
                c.update(status="unresolved", result=reason)

    @staticmethod
    def _journal_record(state: _RunState) -> list[dict[str, Any]]:
        ledger: dict[str, Any] = {"type": "check_ledger", "checks": list(state.checks.values()),
                                  "commitment_rejections": state.commitment_rejections}
        if state.hypotheses:                                         # v3.1: the merged hypothesis state
            ledger["hypotheses"] = list(state.hypotheses.values())
            ledger["journal_only_turns"] = state.journal_only_turns
        if state.rejected_items or state.reused_calls or state.rejected_queries or state.format_repairs:
            # v3.2: what the harness refused or answered from memory, explicitly (never silently dropped)
            ledger.update(rejected_items=state.rejected_items, reused_calls=state.reused_calls,
                          rejected_queries=state.rejected_queries, format_repairs=state.format_repairs)
        if state.normalized_items:                                   # Phase 0 / P6: what the harness normalised
            ledger["normalized_items"] = state.normalized_items
        return [*state.journal, ledger]

    # --- v3.1: journal deltas, relevance, working memory, budget visibility -----------------------------------
    @staticmethod
    def _journal_state(state: _RunState) -> dict[str, Any]:
        return {"hypotheses": copy.deepcopy(state.hypotheses), "checks": copy.deepcopy(state.checks),
                "steps": sum(1 for e in state.journal if e["type"] == "step")}

    def _journal_step_v31(self, spec: AgentSpec, arguments: str, state: _RunState,
                          ctx: ToolContext) -> dict[str, Any]:
        """Merge one delta step.  Called before the data tools of its turn: its plans precede their evidence."""
        if len([e for e in state.journal if e["type"] == "step"]) >= 2 * spec.budget.max_llm_calls:
            self._violate(spec, state, "invalid_journal", "too many journal steps")
            return {"status": "error", "error": "journal step limit reached: investigate or submit"}
        item_rejects: list[dict[str, Any]] = []
        arguments, notes = self._normalize(spec, state, "journal_step", arguments or "{}", InvestigationStepV31, ctx)
        try:
            step = InvestigationStepV31.model_validate_json(arguments or "{}")
        except ValidationError as exc:
            msg = "; ".join(f"{'.'.join(str(p) for p in e['loc']) or 'step'}: {e['msg']}" for e in exc.errors()[:6])
            salvaged = salvage_step(arguments) if spec.partial_journal else None
            if salvaged is None:
                self._violate(spec, state, "invalid_journal", msg[:500])
                return {"status": "error", "error": f"invalid journal step: {msg}"}
            step, item_rejects = salvaged
            self._violate(spec, state, "invalid_journal", f"partial: {len(item_rejects)} item(s) rejected: {msg}"[:500])
            state.rejected_items.append({"type": "journal_items", "llm_call": state.llm_calls,
                                         "items": item_rejects})
        known = state.evidence_first
        warnings: list[str] = []
        rejected: list[dict[str, Any]] = list(item_rejects)
        for h in step.hypotheses:
            unknown = [e for e in h.evidence_ids if e not in known]
            if unknown:
                warnings.append(f"{h.id}: evidence {unknown} was never returned in this run and is ignored")
            cur = state.hypotheses.get(h.id)
            if cur is None and not h.statement:
                rejected.append({"id": h.id, "reason": "a new hypothesis needs a statement"})
                continue
            if cur is None:
                cur = state.hypotheses[h.id] = {"id": h.id, "statement": h.statement, "status": h.status,
                                                "evidence_ids": [], "history": []}
            cur["history"].append({"step": len(state.journal) + 1, "status": h.status})
            cur["status"] = h.status
            if h.statement:
                cur["statement"] = h.statement
            cur["evidence_ids"] = list(dict.fromkeys([*cur["evidence_ids"], *(e for e in h.evidence_ids
                                                                              if e in known)]))[-8:]
        mark = len(known)          # evidence returned from now on - this turn's tools included - is after the plan
        open_now = sum(1 for c in state.checks.values() if c["status"] == "open")
        for c in step.planned_checks:
            prev = state.checks.get(c.id)
            if prev is not None and prev["status"] == "open":
                continue           # restating an open commitment is idempotent: its plan point does not move
            if prev is not None:
                rejected.append({"id": c.id, "reason": f"check id {c.id} is already {prev['status']}: use a new id"})
                continue
            unknown_h = [i for i in c.hypothesis_ids if i not in state.hypotheses]
            bad_t = [t for t in c.targets if spec.check_families and t not in spec.check_families]
            if unknown_h or bad_t:
                rejected.append({"id": c.id, "reason": (f"unknown hypotheses {unknown_h}" if unknown_h else
                                                        f"unknown signal families {bad_t} (see list_metrics)")})
                continue
            if open_now >= spec.max_open_checks:
                rejected.append({"id": c.id, "reason": f"{open_now} checks already open: run or resolve them first"})
                continue
            open_now += 1
            state.checks[c.id] = {"id": c.id, "hypothesis_ids": c.hypothesis_ids, "kind": c.kind, "goal": c.goal,
                                  "targets": c.targets, "service": c.service, "priority": c.priority,
                                  "status": "open", "planned_at_step": len(state.journal) + 1,
                                  "planned_at_evidence": mark, "planned_at_llm_call": state.llm_calls}
        for r in step.resolved_checks:
            c = state.checks.get(r.id)
            if c is not None and c["status"] == r.outcome:
                continue           # restating a resolution is idempotent (the first one, with its evidence, stands)
            if c is None or c["status"] != "open":
                rejected.append({"id": r.id, "reason": "no open check with this id (plan it first)"
                                 if c is None else f"check {r.id} is already {c['status']}"})
                continue
            if r.outcome == "done":
                unknown = [e for e in r.evidence_ids if e not in known]
                fresh = [e for e in r.evidence_ids if known.get(e, -1) >= c["planned_at_evidence"]]
                if unknown:
                    rejected.append({"id": r.id, "reason": f"evidence {unknown} was never returned in this run"})
                    continue
                if not fresh:
                    rejected.append({"id": r.id, "reason": "none of the cited evidence was obtained after the check "
                                                           "was planned: run the check"})
                    continue
                if not spec.check_relevance(fresh, c, ctx.ledger):
                    rejected.append({"id": r.id, "reason": f"none of the cited new evidence measures the check's "
                                                           f"targets {c['targets']}"
                                                           + (f" on {c['service']}" if c.get("service") else "")})
                    continue
            c.update(status=r.outcome, resolved_at_step=len(state.journal) + 1, evidence_ids=r.evidence_ids,
                     result=r.result, effect=r.effect, resolved_at_llm_call=state.llm_calls)
        entry = {"type": "step", "seq": len(state.journal) + 1, "llm_call": state.llm_calls,
                 "tool_calls_so_far": state.tool_calls, "evidence_so_far": len(known), **step.model_dump(),
                 "rejected": rejected, "warnings": warnings}
        state.journal.append(entry)
        log.info("journal_step", agent=spec.name, seq=entry["seq"], decision=step.decision,
                 hypotheses=len(step.hypotheses), planned=len(step.planned_checks),
                 resolved=len(step.resolved_checks), rejected=len(rejected))
        out: dict[str, Any] = {"status": "recorded", "step": entry["seq"],
                               "open_checks": sorted(i for i, c in state.checks.items() if c["status"] == "open")}
        if rejected:
            out["rejected"] = rejected
        if warnings:
            out["warnings"] = warnings
        if notes:
            out["normalized"] = notes
        return out

    @staticmethod
    def _spec_of(spec: AgentSpec, tool: Tool) -> ToolSpec:
        s = tool.spec()
        d = spec.tool_descriptions.get(s.name) or s.description
        return ToolSpec(s.name, d, compact_schema(s.parameters) if spec.compact_schemas else s.parameters)

    def _token_budget(self, spec: AgentSpec, state: _RunState) -> dict[str, int]:
        b = spec.budget
        soft = int(TOKEN_SOFT_LIMIT * b.max_input_tokens)
        per = max(math.ceil(state.last_request_tokens * PROJECTION_SAFETY), 1)
        left = max(soft - state.input_tokens, 0)
        calls = max(b.max_llm_calls - FINALIZE_RESERVE - state.llm_calls, 0)
        return {"input_tokens_used": state.input_tokens, "input_tokens_before_forced_submit": left,
                "est_tokens_per_turn": per, "turns_left_estimate": min(calls, left // per)}

    def _request(self, spec: AgentSpec, messages: list[ChatMessage], state: _RunState,
                 offered: list[ToolSpec]) -> list[ChatMessage]:
        """What is sent to the LLM.  ``full``: the conversation.  ``working_memory``: see ``context.working_view``."""
        if spec.context_policy != "working_memory":
            return messages
        from .context import working_view  # local import: only v3.1 uses it
        state.last_request_tokens = estimate_tokens(messages, offered)   # refined below by the view itself
        view = working_view(messages, self._journal_state(state), spec.journal_tool,
                            self._token_budget(spec, state) if spec.show_token_budget else None)
        state.last_request_tokens = estimate_tokens(view, offered)
        return view


    @staticmethod
    def _violate(spec: AgentSpec, state: _RunState, rule: ViolationRule, detail: str) -> None:
        state.violations.append(Violation(rule=rule, detail=detail[:500], at=utcnow()))
        VIOLATIONS.labels(spec.name, rule).inc()
        log.warning("policy_violation", agent=spec.name, rule=rule, detail=detail[:200])
