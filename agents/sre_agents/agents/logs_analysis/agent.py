"""The Logs Analysis agent: its spec (permissions, tools, budget, contract) and one investigation run.

It is granted ``logs:read`` and the six Loki tools only: no Prometheus tool, no other permission.  The
runtime resolves its tools as ``allowed_tools ∩ tools requiring a granted permission``, so neither a Metrics
tool nor a future Tempo tool can reach it, and the Metrics agent (``metrics:read`` only) can never resolve a
Loki tool.  It runs in its own ``ToolContext`` whose only source is Loki.
"""

from __future__ import annotations

from pydantic import Field

from ...contracts.agent import AgentResult, AgentSpec, Budget, Permission
from ...contracts.common import Strict, TimeWindow
from ...contracts.incident import IncidentInput
from ...contracts.investigation import JOURNAL_TOOL
from ...contracts.logs_findings import LogsAnalysisOutput
from ...runtime.runtime import AgentRuntime
from ...tools.base import ToolContext
from ...tools.loki.dynamic import DYNAMIC_LOKI_TOOLS
from ...tools.loki.tools import LOKI_TOOLS, DatabaseLogsTool, RequestLogsTool, TraceLogsTool
from .prompts import (
    PROMPT_VERSION,
    PROMPT_VERSION_V2,
    SYSTEM_PROMPT,
    SYSTEM_PROMPT_V2,
    render_user_message,
    render_user_message_v2,
)
from .validation import DEFAULT_THRESHOLDS, PersistenceThresholds

AGENT_NAME = "logs_analysis"
AGENT_VERSION = "0.1.0"
ALLOWED_TOOLS = frozenset(t.name for t in LOKI_TOOLS)
PERMISSIONS = frozenset({Permission.LOGS_READ})
DEFAULT_BUDGET = Budget(max_llm_calls=10, max_tool_calls=12, max_input_tokens=150_000, max_output_tokens=12_000,
                        max_tokens_per_call=3_000, wall_clock_s=240, llm_call_timeout_s=60, tool_call_timeout_s=30)
# Logs v2 (dynamic): the model builds its own counts / timelines / searches, keeps a journal, runs its checks.
DYNAMIC_VERSION = "0.2.0"
DYNAMIC_ALLOWED_TOOLS = frozenset(t.name for t in (*DYNAMIC_LOKI_TOOLS, DatabaseLogsTool, RequestLogsTool,
                                                    TraceLogsTool))
DYNAMIC_BUDGET = Budget(max_llm_calls=14, max_tool_calls=20, max_input_tokens=200_000, max_output_tokens=16_000,
                        max_tokens_per_call=3_000, wall_clock_s=360, llm_call_timeout_s=60, tool_call_timeout_s=30)


class LogsAgentInput(Strict):
    incident: IncidentInput
    window: TimeWindow
    feedback: list[str] = Field(default_factory=list, max_length=20)
    previous_output: LogsAnalysisOutput | None = None


def build_spec(budget: Budget | None = None, version: str = "v1") -> AgentSpec:
    if version == "v2":
        return AgentSpec(name=AGENT_NAME, version=DYNAMIC_VERSION, prompt_version=PROMPT_VERSION_V2,
                         input_model=LogsAgentInput, output_model=LogsAnalysisOutput, permissions=PERMISSIONS,
                         allowed_tools=DYNAMIC_ALLOWED_TOOLS, budget=budget or DYNAMIC_BUDGET,
                         journal_tool=JOURNAL_TOOL, require_verification=True)
    if version != "v1":
        raise ValueError(f"unknown logs agent version {version!r}")
    return AgentSpec(name=AGENT_NAME, version=AGENT_VERSION, prompt_version=PROMPT_VERSION,
                     input_model=LogsAgentInput, output_model=LogsAnalysisOutput, permissions=PERMISSIONS,
                     allowed_tools=ALLOWED_TOOLS, budget=budget or DEFAULT_BUDGET)


class LogsAnalysisAgent:
    def __init__(self, runtime: AgentRuntime, budget: Budget | None = None,
                 thresholds: PersistenceThresholds = DEFAULT_THRESHOLDS, version: str = "v1") -> None:
        self.runtime = runtime
        self.version = version
        self.spec = build_spec(budget, version)
        self.thresholds = thresholds          # shown to the model AND applied by the validator

    @property
    def dynamic(self) -> bool:
        return self.version == "v2"

    async def investigate(self, agent_input: LogsAgentInput, ctx: ToolContext,
                          budget: Budget | None = None) -> AgentResult:
        """One agent run.  ``ctx`` must have a Loki source (``ToolContext.require_loki``); without it every
        tool call fails as a tool error, which the agent reports as missing data."""
        spec = self.spec if budget is None else self.spec.model_copy(update={"budget": budget})
        w = agent_input.window
        minutes = w.duration_s / 60
        render = render_user_message_v2 if self.dynamic else render_user_message
        extra = {"max_llm_calls": spec.budget.max_llm_calls} if self.dynamic else {}
        message = render(
            agent_input.incident.model_dump(mode="json", exclude_none=True, exclude={"window"}),
            {"start": w.start.isoformat(), "end": w.end.isoformat()},
            {"start": w.baseline().start.isoformat(), "end": w.baseline().end.isoformat()},
            spec.budget.max_tool_calls, agent_input.feedback,
            agent_input.previous_output.model_dump(mode="json") if agent_input.previous_output else None,
            minutes=minutes, persistent_lines=self.thresholds.eligible_lines(minutes),
            required_lines=self.thresholds.required_lines(minutes), **extra)
        return await self.runtime.run(spec, agent_input, system_prompt=SYSTEM_PROMPT_V2 if self.dynamic else SYSTEM_PROMPT,
                                      user_messages=[message], ctx=ctx)
