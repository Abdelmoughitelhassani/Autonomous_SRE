"""The only interface the runtime knows.  Changing provider = another implementation of ``LLMProvider``."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

Role = Literal["system", "user", "assistant", "tool"]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]   # JSON schema, no $ref

    def as_openai(self) -> dict[str, Any]:
        return {"type": "function",
                "function": {"name": self.name, "description": self.description, "parameters": self.parameters}}


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: str               # raw JSON text, validated by the runtime


@dataclass(frozen=True)
class ChatMessage:
    role: Role
    content: str | None = None
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str | None = None

    def as_openai(self) -> dict[str, Any]:
        msg: dict[str, Any] = {"role": self.role, "content": self.content}
        if self.tool_calls:
            msg["tool_calls"] = [{"id": c.id, "type": "function",
                                  "function": {"name": c.name, "arguments": c.arguments}} for c in self.tool_calls]
        if self.tool_call_id is not None:
            msg["tool_call_id"] = self.tool_call_id
        return msg


@dataclass(frozen=True)
class LLMUsage:
    input_tokens: int = 0
    output_tokens: int = 0
    reported: bool = True     # False: the provider's answer had no usage block (the zeros are unknown, not free)
    cached_input_tokens: int = 0  # subset of input_tokens served from the prompt cache (informational: billed as input)
    reasoning_tokens: int = 0     # reasoning tokens the provider reported (informational, see output_tokens)


@dataclass(frozen=True)
class LLMResponse:
    content: str | None
    tool_calls: tuple[ToolCall, ...] = ()
    usage: LLMUsage = field(default_factory=LLMUsage)
    model: str = ""
    finish_reason: str | None = None
    request_id: str | None = None   # provider request id (e.g. OpenAI ``x-request-id``), for billing reconciliation
    service_tier: str | None = None  # processing tier the provider reports it used (OpenAI ``service_tier``)


ToolChoice = Literal["auto", "required"] | str   # a tool name forces that tool

CHARS_PER_TOKEN = 3.5      # measured 3.77 raw chars/token on this agent with Groq: slightly conservative
PER_MESSAGE_OVERHEAD = 8   # role / framing tokens


def estimate_tokens(messages: list[ChatMessage], tools: list[ToolSpec]) -> int:
    """Provider-independent estimate of a request's prompt size (raw text, not JSON-escaped)."""
    chars = sum(len(m.content or "") + sum(len(c.name) + len(c.arguments) for c in m.tool_calls) for m in messages)
    chars += sum(len(json.dumps(t.as_openai(), separators=(",", ":"))) for t in tools)
    return int(chars / CHARS_PER_TOKEN) + PER_MESSAGE_OVERHEAD * len(messages)


NOT_SENT = "request_not_sent"   # LLMError.code: the request never reached the provider (connection failed)


class LLMError(Exception):
    """Provider failure.  ``retryable`` drives the runtime's retry policy; the message never holds secrets."""

    def __init__(self, message: str, *, retryable: bool, status_code: int | None = None,
                 retry_after_s: float | None = None, code: str | None = None, hint: str | None = None) -> None:
        super().__init__(message)
        self.retryable = retryable
        self.status_code = status_code
        self.code = code
        self.hint = hint      # provider feedback the model can act on (e.g. why its tool call was rejected)
        self.retry_after_s = retry_after_s


class LLMProvider(Protocol):
    name: str
    model: str

    async def chat(self, messages: list[ChatMessage], tools: list[ToolSpec], *, tool_choice: ToolChoice,
                   max_tokens: int, timeout_s: float, response_schema: dict[str, Any] | None = None) -> LLMResponse:
        """``response_schema``: request a strict JSON-schema structured output in ``content`` (no tools)."""
        ...

    async def aclose(self) -> None: ...
