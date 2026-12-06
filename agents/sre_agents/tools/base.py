"""Tool interface and registry.

A tool declares the permission it needs and its side effects.  The registry
refuses any tool whose side effects are not ``"none"``: this increment cannot
host a remediation tool even by mistake.
"""

from __future__ import annotations

import copy
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, Literal

from pydantic import BaseModel

from ..contracts.agent import Permission
from ..contracts.common import TimeWindow
from ..llm.base import ToolSpec

if TYPE_CHECKING:
    from .ledger import EvidenceLedger
    from .loki.client import LokiReadClient
    from .loki.evidence import LokiEvidenceCollector
    from .loki.persistence import PersistenceThresholds
    from .prometheus.client import PrometheusReadClient
    from .prometheus.evidence import PrometheusEvidenceCollector
    from .tempo.evidence import TempoEvidenceCollector


@dataclass(frozen=True)
class PrometheusSource:
    """Everything a Prometheus tool may use: the guarded read client and the evidence collector."""

    client: PrometheusReadClient
    collector: PrometheusEvidenceCollector


@dataclass(frozen=True)
class LokiSource:
    """Everything a Loki tool may use: the guarded read client and the evidence collector.

    One per investigation.  ``persistence``: the thresholds of the persistent candidates (default ones when None).
    ``delivered``: evidence ids already returned to the model in the CURRENT agent attempt (the runner clears it
    when an attempt starts, since a new attempt starts a new conversation); a repeated record is answered with a
    short reference instead of its content.  Records themselves are reused from the ledger (same investigation
    only), never re-queried."""

    client: LokiReadClient
    collector: LokiEvidenceCollector
    persistence: PersistenceThresholds | None = None
    delivered: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class TempoSource:
    """Everything a Tempo tool may use: the evidence collector (it owns the guarded read client).

    ``delivered``: evidence ids already returned to the model in the CURRENT agent attempt (cleared by the runner
    when an attempt starts); a repeated record is answered with a short reference instead of its content."""

    collector: TempoEvidenceCollector
    delivered: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class ObservabilitySources:
    """The read-only backends of one investigation, one typed slot per source.

    A slot is ``None`` when the investigation has no access to that source; the tools of a source ask for it
    through ``ToolContext.require_*`` and fail as a tool error (reported to the agent) when it is missing.
    """

    prometheus: PrometheusSource | None = None
    loki: LokiSource | None = None
    tempo: TempoSource | None = None


@dataclass
class ToolContext:
    window: TimeWindow
    ledger: EvidenceLedger
    sources: ObservabilitySources = field(default_factory=ObservabilitySources)

    @classmethod
    def for_prometheus(cls, window: TimeWindow, ledger: EvidenceLedger, client: PrometheusReadClient,
                       collector: PrometheusEvidenceCollector) -> ToolContext:
        return cls(window=window, ledger=ledger,
                   sources=ObservabilitySources(prometheus=PrometheusSource(client=client, collector=collector)))

    def require_prometheus(self) -> PrometheusSource:
        if self.sources.prometheus is None:
            raise ToolError("Prometheus is not available in this investigation")
        return self.sources.prometheus

    def require_loki(self) -> LokiSource:
        if self.sources.loki is None:
            raise ToolError("Loki is not available in this investigation")
        return self.sources.loki

    def require_tempo(self) -> TempoSource:
        if self.sources.tempo is None:
            raise ToolError("Tempo is not available in this investigation")
        return self.sources.tempo


@dataclass
class ToolOutput:
    content: dict[str, Any]
    evidence_ids: list[str] = field(default_factory=list)


class ToolError(Exception):
    """Expected failure of a tool (reported to the LLM as data, not raised further)."""


class Tool(ABC):
    name: ClassVar[str]
    description: ClassVar[str]
    args_model: ClassVar[type[BaseModel]]
    required_permission: ClassVar[Permission]
    side_effects: ClassVar[Literal["none"]] = "none"

    @abstractmethod
    async def run(self, args: BaseModel, ctx: ToolContext) -> ToolOutput: ...

    def spec(self) -> ToolSpec:
        return ToolSpec(self.name, self.description, inline_schema(self.args_model))


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        if getattr(tool, "side_effects", None) != "none":
            raise ValueError(f"tool '{tool.name}' has side effects; only read-only tools can be registered")
        if not isinstance(tool.required_permission, Permission):
            raise ValueError(f"tool '{tool.name}' must declare a Permission")
        if tool.name in self._tools:
            raise ValueError(f"duplicate tool '{tool.name}'")
        self._tools[tool.name] = tool

    def resolve(self, allowed: frozenset[str], permissions: frozenset[Permission]) -> dict[str, Tool]:
        """The tools an agent actually gets: allowlisted by name AND covered by its permissions."""
        return {n: t for n, t in self._tools.items() if n in allowed and t.required_permission in permissions}

    def names(self) -> list[str]:
        return sorted(self._tools)


def strict_schema(model: type[BaseModel]) -> dict[str, Any]:
    """JSON schema for strict structured outputs (OpenAI / Groq ``strict: true``).

    Strict mode requires every property to be listed in ``required`` and ``additionalProperties: false``;
    optional properties therefore become nullable and the runtime drops the nulls before validating
    against the real Pydantic model (which stays the authority).
    """
    def walk(node: Any) -> Any:
        if isinstance(node, list):
            return [walk(v) for v in node]
        if not isinstance(node, dict):
            return node
        node = {k: walk(v) for k, v in node.items() if k != "default"}
        if node.get("type") == "object" and "properties" in node:
            required = set(node.get("required", []))
            node["properties"] = {k: (v if k in required or "anyOf" in v else {"anyOf": [v, {"type": "null"}]})
                                  for k, v in node["properties"].items()}
            node["required"] = list(node["properties"])
            node["additionalProperties"] = False
        return node
    return walk(inline_schema(model))


def drop_nulls(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: drop_nulls(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [drop_nulls(v) for v in value]
    return value


def inline_schema(model: type[BaseModel]) -> dict[str, Any]:
    """JSON schema with every ``$ref`` inlined (several OpenAI-compatible providers reject ``$defs``)."""
    schema = model.model_json_schema()
    defs = schema.pop("$defs", {})

    def resolve(node: Any, names: bool = False) -> Any:
        """``names``: ``node`` maps property NAMES to schemas - a property called "title" is kept; only the
        ``title`` annotation of a schema is dropped."""
        if isinstance(node, dict):
            if names:
                return {k: resolve(v) for k, v in node.items()}
            if "$ref" in node:
                target = copy.deepcopy(defs[node["$ref"].split("/")[-1]])
                return resolve({**target, **{k: v for k, v in node.items() if k != "$ref"}})
            return {k: resolve(v, names=k == "properties") for k, v in node.items() if k != "title"}
        if isinstance(node, list):
            return [resolve(v) for v in node]
        return node

    return resolve(schema)
