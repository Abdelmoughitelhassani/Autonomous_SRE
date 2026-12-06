"""Deterministic provider for tests: replays a script and records every call."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Union

from .base import ChatMessage, LLMResponse, LLMUsage, ToolCall, ToolChoice, ToolSpec

Step = Union[LLMResponse, Exception, Callable[[list[ChatMessage], list[ToolSpec]], LLMResponse]]


@dataclass
class RecordedCall:
    messages: list[ChatMessage]
    tools: list[ToolSpec]
    tool_choice: ToolChoice
    max_tokens: int


def tool_call(name: str, args: dict[str, Any] | str, call_id: str | None = None, *,
              input_tokens: int = 100, output_tokens: int = 20) -> LLMResponse:
    raw = args if isinstance(args, str) else json.dumps(args)
    return LLMResponse(content=None, tool_calls=(ToolCall(id=call_id or f"call_{name}", name=name, arguments=raw),),
                       usage=LLMUsage(input_tokens, output_tokens), model="scripted")


def text(content: str) -> LLMResponse:
    return LLMResponse(content=content, usage=LLMUsage(50, 10), model="scripted")


class ScriptedLLM:
    name = "scripted"
    model = "scripted"

    def __init__(self, steps: list[Step]) -> None:
        self._steps = list(steps)
        self.calls: list[RecordedCall] = []

    async def chat(self, messages: list[ChatMessage], tools: list[ToolSpec], *, tool_choice: ToolChoice,
                   max_tokens: int, timeout_s: float, response_schema: dict[str, Any] | None = None) -> LLMResponse:
        self.calls.append(RecordedCall(list(messages), list(tools), tool_choice, max_tokens))
        if not self._steps:
            raise AssertionError("ScriptedLLM: script exhausted")
        step = self._steps.pop(0)
        if isinstance(step, Exception):
            raise step
        if callable(step):
            return step(messages, tools)
        return step

    async def aclose(self) -> None:
        return None
