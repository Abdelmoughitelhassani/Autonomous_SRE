"""Service configuration (environment variables, see ``agents/.env.example``).

Secrets are ``SecretStr``: they never appear in ``repr()``, logs or error
messages.  There is intentionally no setting for the incident simulator, the
services' admin token, Docker or Grafana: the orchestrator cannot be pointed
at them.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .contracts.agent import Budget

if TYPE_CHECKING:
    from .agents.logs_analysis.validation import PersistenceThresholds


class ConfigError(ValueError):
    """Invalid configuration (message never contains secret values)."""


# Hosts the orchestrator must never talk to, whatever the configuration says.  ``loki`` stays in it: no
# Prometheus or LLM URL may point at Loki.  Loki itself is reachable only through ``LOKI_URL``, whose own,
# narrower validation (``LOKI_ALLOWED_HOSTS`` / ``LOKI_PORT``) is the only exception.
FORBIDDEN_HOSTS = frozenset({
    "incident-simulator", "traffic-generator", "grafana", "loki", "tempo", "otel-collector",
    "api-gateway", "order-service", "payment-service", "inventory-service", "postgres", "redis",
})
LOKI_ALLOWED_HOSTS = frozenset({"loki"})     # the compose service on sre-net; nothing else
LOKI_PORT = 3100


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore", case_sensitive=False)

    service_name: str = "agent-orchestrator"
    environment: str = "local"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    http_port: int = 8000
    data_dir: str = "/data"

    # API authentication (POST/GET /investigations).  Empty = every protected request is refused.
    orchestrator_api_token: SecretStr = SecretStr("")
    max_concurrent_investigations: int = Field(default=2, ge=1, le=10)
    max_queued_investigations: int = Field(default=10, ge=1, le=100)

    # Prometheus (read-only).
    prometheus_url: str = "http://prometheus:9090"
    prom_query_timeout_s: float = Field(default=10.0, gt=0, le=60)
    prom_max_series: int = Field(default=50, ge=1, le=500)
    prom_max_points: int = Field(default=240, ge=10, le=2000)
    prom_min_step_s: int = Field(default=15, ge=5, le=300)

    # Loki (read-only, Logs Analysis agent only).  Empty = no Loki access at all.
    loki_url: str = ""
    loki_query_timeout_s: float = Field(default=15.0, gt=0, le=60)
    loki_max_entries: int = Field(default=200, ge=10, le=500)
    loki_max_samples: int = Field(default=10, ge=1, le=50)

    # LLM.  "offline" = deterministic rule-based provider, no network and no key (tests, demos).
    llm_provider: Literal["openai_compat", "offline"] = "offline"
    llm_base_url: str = "https://api.groq.com/openai/v1"
    llm_model: str = ""
    llm_api_key: SecretStr = SecretStr("")
    llm_temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    # Optional "reasoning_effort" request field (Groq: low|medium|high for openai/gpt-oss-*, none|default
    # for qwen3).  Empty = not sent.
    llm_reasoning_effort: Literal["", "low", "medium", "high", "none", "default"] = ""
    # How the forced final submission is requested: a forced tool call, or a strict JSON-schema structured
    # output (constrained decoding; validated with openai/gpt-oss-20b on Groq).
    llm_final_output_mode: Literal["tool", "json_schema"] = "tool"

    # Metrics agent profile: v1 = increment-1 behaviour, v2 = saturation+alerts triage and stricter validation.
    metrics_profile: Literal["v1", "v2"] = "v2"
    llm_price_input_per_mtok: float = Field(default=0.0, ge=0.0)
    llm_price_output_per_mtok: float = Field(default=0.0, ge=0.0)

    # Execution budgets (enforced by the runtime, not by the prompt).
    agent_max_llm_calls: int = 8
    agent_max_tool_calls: int = 16
    agent_max_input_tokens: int = 60_000
    agent_max_output_tokens: int = 8_000
    agent_max_tokens_per_call: int = 2_000
    agent_timeout_s: float = 120.0
    agent_llm_call_timeout_s: float = 30.0
    agent_tool_timeout_s: float = 10.0
    agent_max_llm_retries: int = 2
    agent_max_context_tokens: int = 0

    # Logs Analysis agent: off by default; runs after the Metrics workflow, in its own context, when enabled.
    logs_agent_enabled: bool = False
    logs_max_llm_calls: int = 10
    logs_max_tool_calls: int = 12
    logs_max_input_tokens: int = 150_000
    logs_max_output_tokens: int = 12_000
    logs_max_tokens_per_call: int = 3_000
    logs_timeout_s: float = 240.0
    logs_llm_call_timeout_s: float = 60.0
    logs_tool_timeout_s: float = 30.0
    logs_max_llm_retries: int = 2
    # Persistent issues (problems in BOTH windows) - HEURISTIC thresholds, per window (see docs/logs-agent.md):
    # reported from min_lines AND min_per_min; ERROR signatures at >= required_per_min MUST be reported.
    logs_persistent_min_lines: int = Field(default=10, ge=1)
    logs_persistent_min_per_min: float = Field(default=1.0, ge=0.0)
    logs_persistent_required_per_min: float = Field(default=10.0, ge=0.0)

    @field_validator("prometheus_url")
    @classmethod
    def _prometheus_url(cls, v: str) -> str:
        u = urlparse(v)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("PROMETHEUS_URL must be an http(s) URL")
        if u.hostname in FORBIDDEN_HOSTS:
            raise ValueError(f"PROMETHEUS_URL must not point at '{u.hostname}'")
        if u.username or u.password or u.query or (u.path not in ("", "/")):
            raise ValueError("PROMETHEUS_URL must be a bare base URL")
        return v.rstrip("/")

    @field_validator("loki_url")
    @classmethod
    def _loki_url(cls, v: str) -> str:
        """Empty, or exactly ``http://loki:3100``: the one exception to ``FORBIDDEN_HOSTS``."""
        if v == "":
            return v
        u = urlparse(v)
        try:
            port = u.port
        except ValueError:
            port = None
        if u.scheme != "http" or u.hostname not in LOKI_ALLOWED_HOSTS or port != LOKI_PORT:
            raise ValueError(f"LOKI_URL must be http://loki:{LOKI_PORT}")
        if u.username or u.password or u.query or u.fragment or u.params or u.path not in ("", "/"):
            raise ValueError("LOKI_URL must be a bare base URL")
        return f"http://{u.hostname}:{LOKI_PORT}"

    @field_validator("llm_base_url")
    @classmethod
    def _llm_url(cls, v: str) -> str:
        u = urlparse(v)
        local = u.hostname in ("localhost", "127.0.0.1")
        if u.scheme != "https" and not (u.scheme == "http" and local):
            raise ValueError("LLM_BASE_URL must use https (http is only accepted for localhost)")
        if u.hostname in FORBIDDEN_HOSTS or u.username or u.password:
            raise ValueError("invalid LLM_BASE_URL")
        return v.rstrip("/")

    def check_llm(self) -> None:
        """Raise ``ConfigError`` if the LLM configuration is incomplete.

        Deliberately not a pydantic ``model_validator``: a validation error there would echo the raw
        inputs (including the API key) in its message.
        """
        if self.llm_provider == "openai_compat":
            if not self.llm_model:
                raise ConfigError("LLM_MODEL is required when LLM_PROVIDER=openai_compat")
            if not self.llm_api_key.get_secret_value():
                raise ConfigError("LLM_API_KEY is required when LLM_PROVIDER=openai_compat")

    def check_logs(self) -> None:
        if self.logs_agent_enabled and not self.loki_url:
            raise ConfigError("LOKI_URL is required when LOGS_AGENT_ENABLED=true")

    def logs_thresholds(self) -> PersistenceThresholds:
        from .agents.logs_analysis.validation import PersistenceThresholds   # local: avoids an import cycle
        return PersistenceThresholds(min_lines=self.logs_persistent_min_lines,
                                     min_per_min=self.logs_persistent_min_per_min,
                                     required_per_min=max(self.logs_persistent_required_per_min,
                                                          self.logs_persistent_min_per_min))

    def logs_budget(self) -> Budget:
        return Budget(
            max_llm_calls=self.logs_max_llm_calls, max_tool_calls=self.logs_max_tool_calls,
            max_input_tokens=self.logs_max_input_tokens, max_output_tokens=self.logs_max_output_tokens,
            max_tokens_per_call=self.logs_max_tokens_per_call, wall_clock_s=self.logs_timeout_s,
            llm_call_timeout_s=self.logs_llm_call_timeout_s, tool_call_timeout_s=self.logs_tool_timeout_s,
            max_llm_retries=self.logs_max_llm_retries,
        )

    def budget(self) -> Budget:
        return Budget(
            max_llm_calls=self.agent_max_llm_calls, max_tool_calls=self.agent_max_tool_calls,
            max_input_tokens=self.agent_max_input_tokens, max_output_tokens=self.agent_max_output_tokens,
            max_tokens_per_call=self.agent_max_tokens_per_call, wall_clock_s=self.agent_timeout_s,
            llm_call_timeout_s=self.agent_llm_call_timeout_s, tool_call_timeout_s=self.agent_tool_timeout_s,
            max_llm_retries=self.agent_max_llm_retries, max_context_tokens=self.agent_max_context_tokens,
        )
