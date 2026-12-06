"""OpenAI-compatible chat-completions client (Groq, or any compatible endpoint).

One attempt per call: retries, budgets and timeouts belong to the runtime.

Reasoning models (OpenAI gpt-5 / gpt-6 families, e.g. ``gpt-6-luna``): pass ``max_tokens_param=
"max_completion_tokens"`` (``max_tokens`` is deprecated by OpenAI and not compatible with reasoning models;
``max_completion_tokens`` bounds visible AND reasoning tokens, so the budget guard's reservation stays a true worst
case), ``temperature=None`` (not sent: its support is not documented for these models) and the model's
``reasoning_effort``.  gpt-6-luna supports function calling on Chat Completions only with ``reasoning_effort=
"none"``.  The defaults keep the historical Groq / gpt-4.1-mini request unchanged.
The API key is read from a ``SecretStr`` once, set on the client's default
headers and never formatted into a message, log line or exception.

Rate limits: Groq reports its tokens-per-minute window in ``x-ratelimit-*``
headers.  The provider remembers the last values and exposes
``throttle_delay()``, which the runtime calls before each request so that it
waits for capacity instead of spending a call on a certain 429.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Literal

import httpx
from pydantic import SecretStr

from ..logs import redact_text
from .base import (
    NOT_SENT, ChatMessage, LLMError, LLMResponse, LLMUsage, ToolCall, ToolChoice, ToolSpec, estimate_tokens,
)

MAX_RESPONSE_BYTES = 2_000_000
MAX_WAIT_S = 60.0
OUTPUT_RESERVE_TOKENS = 600    # what the provider counts for the completion when checking the window
RESAMPLE_TEMPERATURE = 0.4     # used once after Groq rejected the model's tool call (tool_use_failed)
# Groq 400 codes meaning "the model's output could not be parsed / validated": a new sample can succeed.
MODEL_OUTPUT_ERRORS = frozenset({"tool_use_failed", "output_parse_failed"})
_DURATION = re.compile(r"(?:(\d+(?:\.\d+)?)h)?(?:(\d+(?:\.\d+)?)m(?!s))?(?:(\d+(?:\.\d+)?)s)?(?:(\d+(?:\.\d+)?)ms)?$")
_TRY_AGAIN = re.compile(r"try again in ((?:\d+(?:\.\d+)?(?:h|ms|m|s))+)")
_ACCOUNT_ID = re.compile(r"\borg_[A-Za-z0-9]+")
_TOO_LARGE = re.compile(r"request too large|reduce max_tokens|exceed the enforced limit", re.IGNORECASE)


def parse_duration(text: str) -> float | None:
    """'28.035s', '5m45.6s', '120ms', '1h2m' -> seconds."""
    m = _DURATION.match(text.strip())
    if not m or not any(m.groups()):
        return None
    h, mi, s, ms = (float(g) if g else 0.0 for g in m.groups())
    return h * 3600 + mi * 60 + s + ms / 1000


class OpenAICompatProvider:
    name = "openai_compat"

    def __init__(self, base_url: str, api_key: SecretStr, model: str, *, temperature: float | None = 0.0,
                 reasoning_effort: str = "",
                 max_tokens_param: Literal["max_tokens", "max_completion_tokens"] = "max_tokens",
                 service_tier: str | None = None, transport: httpx.AsyncBaseTransport | None = None, clock=time.monotonic) -> None:
        if max_tokens_param not in ("max_tokens", "max_completion_tokens"):
            raise ValueError(f"unsupported max_tokens_param {max_tokens_param!r}")
        self.model = model
        self._temperature = temperature          # None: not sent (the provider's default applies)
        self._max_tokens_param = max_tokens_param
        self._service_tier = service_tier       # e.g. "default" pins OpenAI's standard pricing (None: not sent)
        self._reasoning_effort = reasoning_effort
        self._clock = clock
        self._remaining_tokens: int | None = None
        self._resample = False     # after a rejected tool call, sample again rather than repeat it
        self._tokens_reset_at: float | None = None
        self._client = httpx.AsyncClient(
            base_url=base_url,
            headers={"Authorization": f"Bearer {api_key.get_secret_value()}", "Content-Type": "application/json"},
            follow_redirects=False,
            transport=transport,
        )

    def __repr__(self) -> str:  # never expose the client (and its headers)
        return f"OpenAICompatProvider(model={self.model!r})"

    async def aclose(self) -> None:
        await self._client.aclose()

    # --- rate limits ------------------------------------------------------------------------
    def throttle_delay(self, messages: list[ChatMessage], tools: list[ToolSpec], max_tokens: int) -> float:
        """Seconds to wait before the next request fits in the provider's token window (0 = go)."""
        if self._remaining_tokens is None or self._tokens_reset_at is None:
            return 0.0
        wait = self._tokens_reset_at - self._clock()
        if wait <= 0 or estimate_tokens(messages, tools) + OUTPUT_RESERVE_TOKENS <= self._remaining_tokens:
            return 0.0
        return min(wait + 0.5, MAX_WAIT_S)

    def _track(self, resp: httpx.Response) -> None:
        remaining = resp.headers.get("x-ratelimit-remaining-tokens")
        reset = parse_duration(resp.headers.get("x-ratelimit-reset-tokens", "") or "")
        if remaining is not None and remaining.isdigit():
            self._remaining_tokens = int(remaining)
            self._tokens_reset_at = self._clock() + (reset or 0.0)

    # --- request ----------------------------------------------------------------------------
    async def chat(self, messages: list[ChatMessage], tools: list[ToolSpec], *, tool_choice: ToolChoice,
                   max_tokens: int, timeout_s: float, response_schema: dict[str, Any] | None = None) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [m.as_openai() for m in messages],
            self._max_tokens_param: max_tokens,
        }
        if self._temperature is not None:
            payload["temperature"] = (max(self._temperature, RESAMPLE_TEMPERATURE) if self._resample
                                      else self._temperature)
        if self._reasoning_effort:
            payload["reasoning_effort"] = self._reasoning_effort
        if self._service_tier:
            payload["service_tier"] = self._service_tier
        if response_schema is not None:
            # Strict structured output = constrained decoding: the content is guaranteed to parse.
            payload["response_format"] = {"type": "json_schema", "json_schema": {
                "name": "final_output", "schema": response_schema, "strict": True}}
        if tools:
            payload["tools"] = [t.as_openai() for t in tools]
            payload["tool_choice"] = (tool_choice if tool_choice in ("auto", "required", "none")
                                      else {"type": "function", "function": {"name": tool_choice}})
        try:
            resp = await self._client.post("/chat/completions", json=payload, timeout=timeout_s)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            # No connection was established: the request was never sent (nothing can have been billed).
            raise LLMError("LLM connection failed (request not sent)", retryable=True, code=NOT_SENT) from None
        except httpx.TimeoutException:
            raise LLMError("LLM request timed out", retryable=True) from None
        except httpx.HTTPError as exc:
            raise LLMError(f"LLM transport error: {type(exc).__name__}", retryable=True) from None
        self._track(resp)

        if resp.status_code != 200:
            detail, code = _error_detail(resp)
            if resp.status_code == 429 and _TOO_LARGE.search(detail):
                # Groq answers 429 for a request that can NEVER fit the per-minute window (e.g. max_tokens
                # above the model's output-tokens-per-minute limit): waiting cannot help.
                raise LLMError(f"LLM HTTP 429: request exceeds the provider's per-minute limits: {detail}",
                               retryable=False, status_code=429)
            if resp.status_code == 429:
                self._remaining_tokens = 0
                wait = _retry_after(resp, detail)
                if wait is not None and wait > MAX_WAIT_S:
                    # e.g. Groq's tokens-per-DAY quota: "try again in 15m2s". Retrying within a run is pointless.
                    raise LLMError(f"LLM HTTP 429: provider quota exhausted for {wait:.0f}s: {detail}",
                                   retryable=False, status_code=429, retry_after_s=wait)
                if wait is not None:
                    self._tokens_reset_at = self._clock() + wait
                raise LLMError(f"LLM HTTP 429 (rate limited): {detail}", retryable=True, status_code=429,
                               retry_after_s=wait)
            if resp.status_code == 413:
                raise LLMError(f"LLM HTTP 413: request larger than the provider's token window: {detail}",
                               retryable=False, status_code=413)
            # Groq answers 400 tool_use_failed when the model emitted a malformed tool call: a new
            # sample usually succeeds (bounded by the runtime's retry budget).
            model_output_error = code in MODEL_OUTPUT_ERRORS
            retryable = resp.status_code >= 500 or model_output_error
            self._resample = model_output_error
            raise LLMError(f"LLM HTTP {resp.status_code}{f' ({code})' if code else ''}: {detail}",
                           retryable=retryable, status_code=resp.status_code, code=code,
                           hint=detail if model_output_error else None)
        if len(resp.content) > MAX_RESPONSE_BYTES:
            raise LLMError("LLM response too large", retryable=False)
        self._resample = False
        return _parse(resp.json(), self.model, request_id=resp.headers.get("x-request-id"))


def _retry_after(resp: httpx.Response, detail: str) -> float | None:
    """The provider's requested wait in seconds (not capped: callers decide what is worth waiting for)."""
    header = resp.headers.get("retry-after", "")
    try:
        return float(header)
    except ValueError:
        pass
    m = _TRY_AGAIN.search(detail)
    return parse_duration(m.group(1)) if m else None


def _error_detail(resp: httpx.Response) -> tuple[str, str | None]:
    code = None
    try:
        body = resp.json()
        err = body.get("error")
        if isinstance(err, dict):
            code = err.get("code")
            detail = err.get("message")
        else:
            detail = err
        text = str(detail or body)[:300]
    except (ValueError, AttributeError):
        text = resp.text[:300]
    return _ACCOUNT_ID.sub("org_[REDACTED]", redact_text(text)), (str(code) if code else None)


def _detail(usage: dict[str, Any], key: str, field: str) -> int:
    d = usage.get(key)
    v = d.get(field) if isinstance(d, dict) else None
    return int(v) if isinstance(v, int | float) and v > 0 else 0


def _usage(usage: Any) -> LLMUsage:
    """Usage of a chat completion.  ``completion_tokens`` already includes the reasoning tokens (OpenAI: reasoning
    tokens are billed as output; ``completion_tokens_details`` is a breakdown of it).  If a provider ever reports
    more reasoning tokens than completion tokens, that breakdown is not trustworthy: both are charged (never less).
    Cached input tokens stay charged at the full input price (conservative)."""
    reported = isinstance(usage, dict) and "prompt_tokens" in usage and "completion_tokens" in usage
    usage = usage if isinstance(usage, dict) else {}
    inp, out = int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)
    reasoning = _detail(usage, "completion_tokens_details", "reasoning_tokens")
    if reasoning > out:
        out += reasoning
    return LLMUsage(input_tokens=inp, output_tokens=out, reported=reported,
                    cached_input_tokens=_detail(usage, "prompt_tokens_details", "cached_tokens"),
                    reasoning_tokens=reasoning)


def _parse(body: dict[str, Any], model: str, request_id: str | None = None) -> LLMResponse:
    try:
        choice = body["choices"][0]
        msg = choice["message"]
    except (KeyError, IndexError, TypeError):
        raise LLMError("malformed LLM response (no choices)", retryable=True) from None
    calls = []
    for i, c in enumerate(msg.get("tool_calls") or []):
        fn = c.get("function") or {}
        args = fn.get("arguments")
        if not isinstance(args, str):
            args = json.dumps(args or {})
        calls.append(ToolCall(id=str(c.get("id") or f"call_{i}"), name=str(fn.get("name", "")), arguments=args))
    return LLMResponse(
        content=msg.get("content"),
        tool_calls=tuple(calls),
        usage=_usage(body.get("usage")),
        model=str(body.get("model") or model),
        finish_reason=choice.get("finish_reason"),
        request_id=str(request_id)[:128] if request_id else None,
        service_tier=str(body["service_tier"])[:32] if body.get("service_tier") else None,
    )
