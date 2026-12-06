"""The single tool registry: every read-only tool of every source.

An agent only ever gets ``registry.resolve(spec.allowed_tools, spec.permissions)``: the Metrics agent
(``metrics:read``, Prometheus tool names) cannot reach a Loki tool (``logs:read``) and vice versa.
"""

from __future__ import annotations

from .base import ToolRegistry
from .loki.dynamic import DYNAMIC_LOKI_TOOLS
from .loki.tools import LOKI_TOOLS
from .prometheus.explore import EXPLORE_TOOLS
from .prometheus.p0 import P0_TOOLS
from .prometheus.tools import LLM_TOOLS, TriageTool, TriageV2Tool


def build_registry(*, phase0: bool = False) -> ToolRegistry:
    """``phase0=True`` (Metrics ``v3.2-p0`` only) also registers the Phase 0 / P4 tools; the default registry -
    every production / historical profile - is unchanged."""
    # local import: the Metrics v3.1 scan tool lives with the agent's deterministic rules (anomalies), which import
    # the Prometheus tools; it is allow-listed for Metrics v3.1 only.
    from ..agents.metrics_analysis.v31 import ScanAnomaliesTool

    reg = ToolRegistry()
    for cls in (*LLM_TOOLS, TriageTool, TriageV2Tool, *LOKI_TOOLS, *EXPLORE_TOOLS, *DYNAMIC_LOKI_TOOLS,
                ScanAnomaliesTool):
        reg.register(cls())
    if phase0:
        for cls in P0_TOOLS:
            reg.register(cls())
    return reg
