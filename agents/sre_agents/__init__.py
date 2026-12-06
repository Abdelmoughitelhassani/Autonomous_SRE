"""Autonomous SRE - agent orchestrator (Phase 3, increment 1).

A read-only investigation service: it receives an incident, runs the Metrics
Analysis Agent under the execution harness (``runtime``), orchestrated by a
LangGraph workflow (``workflow``), and returns a structured, evidence-backed
report.  It has no access to the incident simulator, Docker, a shell or any
remediation capability.
"""

import os

# LangGraph depends on langchain-core / langsmith: make sure no trace is ever sent to LangSmith,
# whatever the environment says.  Set before any langgraph import.
os.environ["LANGSMITH_TRACING"] = "false"
os.environ["LANGCHAIN_TRACING_V2"] = "false"

__version__ = "0.1.0"
