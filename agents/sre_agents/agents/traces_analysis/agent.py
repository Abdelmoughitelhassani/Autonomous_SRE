"""The Traces Analysis agent: its spec (permissions, tools, budget, contract) and one run.

Granted ``traces:read`` and the five Tempo tools only.  The runtime resolves its tools as ``allowed_tools ∩ tools
requiring a granted permission``: no Prometheus or Loki tool can reach it, and the Metrics / Logs agents (which do
not hold ``traces:read``) can never resolve a Tempo tool.  It runs in a ``ToolContext`` whose only source is
Tempo.  The LLM decides every query (through typed tool arguments); the harness keeps the journal, the commitments,
the budgets and the evidence.
"""

from __future__ import annotations

from pydantic import Field

from ...contracts.agent import AgentResult, AgentSpec, Budget, Permission
from ...contracts.common import Strict, TimeWindow
from ...contracts.incident import IncidentInput
from ...contracts.investigation import JOURNAL_TOOL
from ...contracts.traces_findings import TracesAnalysisOutput
from ...runtime.runtime import AgentRuntime
from ...tools.base import ToolContext
from ...tools.tempo.tools import TEMPO_TOOL_NAMES
from .claims import AGENT_NAME
from .prompts import PROMPT_VERSION, SYSTEM_PROMPT, render_user_message

AGENT_VERSION = "0.1.0"
ALLOWED_TOOLS = TEMPO_TOOL_NAMES
PERMISSIONS = frozenset({Permission.TRACES_READ})
DEFAULT_BUDGET = Budget(max_llm_calls=14, max_tool_calls=18, max_input_tokens=220_000, max_output_tokens=16_000,
                        max_tokens_per_call=3_000, wall_clock_s=360, llm_call_timeout_s=60, tool_call_timeout_s=45)


class TracesAgentInput(Strict):
    incident: IncidentInput
    window: TimeWindow
    leads: list[str] = Field(default_factory=list, max_length=10,
                             description="Unverified leads from other agents (future orchestration); may be empty.")
    feedback: list[str] = Field(default_factory=list, max_length=20)
    previous_output: TracesAnalysisOutput | None = None


def build_spec(budget: Budget | None = None) -> AgentSpec:
    return AgentSpec(name=AGENT_NAME, version=AGENT_VERSION, prompt_version=PROMPT_VERSION,
                     input_model=TracesAgentInput, output_model=TracesAnalysisOutput, permissions=PERMISSIONS,
                     allowed_tools=ALLOWED_TOOLS, budget=budget or DEFAULT_BUDGET, journal_tool=JOURNAL_TOOL,
                     require_verification=True)


class TracesAnalysisAgent:
    def __init__(self, runtime: AgentRuntime, budget: Budget | None = None) -> None:
        self.runtime = runtime
        self.spec = build_spec(budget)

    async def investigate(self, agent_input: TracesAgentInput, ctx: ToolContext,
                          budget: Budget | None = None) -> AgentResult:
        """One agent run.  Without a Tempo source in ``ctx`` every tool call fails as a tool error, which the
        agent must report as missing data."""
        spec = self.spec if budget is None else self.spec.model_copy(update={"budget": budget})
        w = agent_input.window
        message = render_user_message(
            agent_input.incident.model_dump(mode="json", exclude_none=True, exclude={"window"}),
            {"start": w.start.isoformat(), "end": w.end.isoformat()},
            {"start": w.baseline().start.isoformat(), "end": w.baseline().end.isoformat()},
            spec.budget.max_tool_calls, agent_input.feedback,
            agent_input.previous_output.model_dump(mode="json") if agent_input.previous_output else None,
            max_llm_calls=spec.budget.max_llm_calls, leads=agent_input.leads)
        return await self.runtime.run(spec, agent_input, system_prompt=SYSTEM_PROMPT, user_messages=[message],
                                      ctx=ctx)
