"""Prometheus metrics of the orchestrator itself (low-cardinality labels only, never an investigation id).

These names start with ``sre_agent_`` / ``sre_investigation``: the Prometheus
guard denies them, so an agent can never read its own (or another run's)
telemetry if this endpoint is scraped one day.
"""

from __future__ import annotations

from prometheus_client import Counter, Histogram

RUNS = Counter("sre_agent_runs_total", "Agent runs by final status.", ["agent", "status"])
RUN_DURATION = Histogram("sre_agent_run_duration_seconds", "Agent run wall time.", ["agent"],
                         buckets=(1, 2, 5, 10, 20, 30, 60, 90, 120, 180, 300))
LLM_CALLS = Counter("sre_agent_llm_calls_total", "LLM calls by outcome.", ["provider", "model", "outcome"])
LLM_TOKENS = Counter("sre_agent_llm_tokens_total", "LLM tokens.", ["provider", "model", "direction"])
LLM_LATENCY = Histogram("sre_agent_llm_latency_seconds", "LLM call latency.", ["provider", "model"],
                        buckets=(0.25, 0.5, 1, 2, 4, 8, 15, 30, 60))
TOOL_CALLS = Counter("sre_agent_tool_calls_total", "Tool calls by outcome.", ["tool", "outcome"])
TOOL_LATENCY = Histogram("sre_agent_tool_latency_seconds", "Tool call latency.", ["tool"],
                         buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10))
VIOLATIONS = Counter("sre_agent_policy_violations_total", "Rule violations detected by the harness.",
                     ["agent", "rule"])
INVESTIGATIONS = Counter("sre_investigations_total", "Finished investigations by status and outcome.",
                         ["status", "outcome"])
VALIDATIONS = Counter("sre_investigation_validation_total", "Report validation verdicts.", ["verdict"])
