"""Investigation service: bounded queue, background execution, report assembly.

The Metrics workflow (LangGraph) runs first, unchanged.  When ``LOGS_AGENT_ENABLED`` and a Loki client are
given, the Logs Analysis agent then runs on the same window in its OWN context (its only source is Loki, its
runtime resolves only the Loki tools) and shares the evidence ledger, so its ``lg-`` records are stored with
the report.  A failure of the Logs agent (Loki down, LLM error, crash) is recorded on its entry and never
fails the investigation or alters the Metrics result.

Each agent entry also carries its ``claims`` (``contracts/claims.py``), built deterministically from that agent's
final output, its validator verdict and the ledger; the stored evidence carries its provenance (which agent
attempt obtained each record).  Both are additive: the rest of the report is unchanged.
"""

from __future__ import annotations

import asyncio
import uuid

from .agents.logs_analysis import LogsAnalysisAgent, run_logs_investigation
from .agents.logs_analysis.claims import claims_from_logs
from .agents.logs_analysis.runner import source_errors
from .agents.metrics_analysis import MetricsAnalysisAgent
from .agents.metrics_analysis.claims import claims_from_metrics
from .contracts.agent import Usage
from .contracts.claims import ClaimSet
from .contracts.common import utcnow
from .contracts.incident import IncidentInput
from .contracts.report import AgentFindings, InvestigationReport, InvestigationSummary
from .llm.base import LLMProvider
from .logs import get_logger
from .runtime.runtime import AgentRuntime
from .settings import Settings
from .store import ReportStore
from .telemetry import INVESTIGATIONS
from .tools.base import LokiSource, ObservabilitySources, ToolContext
from .tools.loki.client import LokiReadClient
from .tools.loki.evidence import LokiEvidenceCollector
from .tools.prometheus.client import PrometheusReadClient
from .tools.prometheus.evidence import EvidenceLedger, PrometheusEvidenceCollector
from .tools.prometheus.tools import build_registry
from .workflow.graph import run_investigation

log = get_logger(__name__)


class QueueFull(Exception):
    pass


def _claims(build, *args, **kwargs) -> ClaimSet | None:
    """Claims are additive: a failure to build them is logged and leaves the entry without claims, it never
    fails the investigation nor alters an agent's findings."""
    try:
        return build(*args, **kwargs)
    except Exception:
        log.exception("claims_build_failed", builder=build.__name__)
        return None


def _sum_usage(items: list[Usage]) -> Usage:
    return Usage(**{f: sum(getattr(u, f) for u in items) for f in Usage.model_fields})


class InvestigationService:
    def __init__(self, settings: Settings, llm: LLMProvider, prometheus: PrometheusReadClient,
                 store: ReportStore, *, loki: LokiReadClient | None = None,
                 logs_llm: LLMProvider | None = None) -> None:
        self.settings = settings
        self.llm = llm
        self.prometheus = prometheus
        self.store = store
        self.collector = PrometheusEvidenceCollector(prometheus, max_series=settings.prom_max_series,
                                                     max_points=settings.prom_max_points,
                                                     min_step_s=settings.prom_min_step_s)
        runtime = AgentRuntime(llm, build_registry(), price_input_per_mtok=settings.llm_price_input_per_mtok,
                               price_output_per_mtok=settings.llm_price_output_per_mtok,
                               final_output_mode=settings.llm_final_output_mode)
        self.agent = MetricsAnalysisAgent(runtime, settings.budget(), profile=settings.metrics_profile)
        self.loki = loki
        self.loki_collector: LokiEvidenceCollector | None = None
        self.logs_agent: LogsAnalysisAgent | None = None
        if settings.logs_agent_enabled and loki is not None:
            self.loki_collector = LokiEvidenceCollector(loki, max_entries=settings.loki_max_entries,
                                                        max_samples=settings.loki_max_samples)
            logs_runtime = AgentRuntime(logs_llm or llm, build_registry(),
                                        price_input_per_mtok=settings.llm_price_input_per_mtok,
                                        price_output_per_mtok=settings.llm_price_output_per_mtok,
                                        final_output_mode=settings.llm_final_output_mode)
            self.logs_agent = LogsAnalysisAgent(logs_runtime, settings.logs_budget(), settings.logs_thresholds())
        self._reports: dict[str, InvestigationReport] = {}
        self._tasks: dict[str, asyncio.Task] = {}
        self._sem = asyncio.Semaphore(settings.max_concurrent_investigations)

    # --- API --------------------------------------------------------------------------------
    def submit(self, incident: IncidentInput) -> InvestigationReport:
        pending = sum(1 for t in self._tasks.values() if not t.done())
        if pending >= self.settings.max_queued_investigations:
            raise QueueFull()
        window = incident.effective_window()
        report = InvestigationReport(investigation_id=uuid.uuid4().hex, status="queued", incident=incident,
                                     window=window, baseline_window=window.baseline(), created_at=utcnow())
        self._put(report)
        self._tasks[report.investigation_id] = asyncio.create_task(self._run(report))
        log.info("investigation_queued", investigation_id=report.investigation_id, title=incident.title)
        return report

    def get(self, investigation_id: str) -> InvestigationReport | None:
        return self._reports.get(investigation_id) or self.store.load(investigation_id)

    def list(self, limit: int = 50) -> list[InvestigationSummary]:
        out = []
        for iid in self.store.ids()[: limit * 2]:
            r = self.get(iid)
            if r is not None:
                out.append(InvestigationSummary(investigation_id=r.investigation_id, status=r.status,
                                                outcome=r.outcome, title=r.incident.title,
                                                created_at=r.created_at, finished_at=r.finished_at))
        out.sort(key=lambda s: s.created_at, reverse=True)
        return out[:limit]

    async def aclose(self) -> None:
        for t in self._tasks.values():
            t.cancel()
        await asyncio.gather(*self._tasks.values(), return_exceptions=True)

    async def wait(self, investigation_id: str) -> None:
        task = self._tasks.get(investigation_id)
        if task is not None:
            await asyncio.shield(task)

    # --- execution --------------------------------------------------------------------------
    def _put(self, report: InvestigationReport) -> None:
        self._reports[report.investigation_id] = report
        self.store.save(report)

    async def _run(self, report: InvestigationReport) -> None:
        iid = report.investigation_id
        async with self._sem:
            report = report.model_copy(update={"status": "running", "started_at": utcnow()})
            self._put(report)
            ledger = EvidenceLedger()
            ctx = ToolContext.for_prometheus(report.window, ledger, self.prometheus, self.collector)
            try:
                state = await run_investigation(self.agent, ctx, iid, report.incident, report.window)
                runs = state.get("agent_runs", [])
                claims = _claims(claims_from_metrics, state.get("findings"), ledger, state.get("validation"),
                                 agent=runs[-1].agent, attempt=state.get("attempt")) if runs else None
                per_agent = [AgentFindings(agent=runs[-1].agent, findings=state.get("findings"),
                                           validation=state.get("validation"), claims=claims)] if runs else []
                final = report.model_copy(update={
                    "status": "completed", "outcome": state.get("outcome"), "finished_at": utcnow(),
                    "findings": state.get("findings"), "validation": state.get("validation"),
                    "agent_findings": per_agent,
                    "agent_runs": runs, "usage": _sum_usage([r.usage for r in runs]),
                    "violations": [v for r in runs for v in r.violations]})
            except asyncio.CancelledError:
                self._put(report.model_copy(update={"status": "failed", "error": "cancelled", "finished_at": utcnow()}))
                raise
            except Exception as exc:
                log.exception("investigation_failed", investigation_id=iid)
                final = report.model_copy(update={"status": "failed", "outcome": "agent_failed",
                                                  "error": f"{type(exc).__name__}: {str(exc)[:300]}",
                                                  "finished_at": utcnow()})
            if self.logs_agent is not None:
                final = await self._run_logs(final, ledger)
            final = final.model_copy(update={"evidence": ledger.with_provenance()})
            for eid, raw in ledger.raw.items():
                self.store.save_raw(iid, eid, raw)
            self._put(final)
            INVESTIGATIONS.labels(final.status, final.outcome or "none").inc()
            log.info("investigation_finished", investigation_id=iid, status=final.status, outcome=final.outcome,
                     evidence=len(final.evidence), llm_calls=final.usage.llm_calls,
                     tool_calls=final.usage.tool_calls, violations=len(final.violations))

    async def _run_logs(self, report: InvestigationReport, ledger: EvidenceLedger) -> InvestigationReport:
        """The Logs agent's entry is appended to the report; its failure stays on that entry."""
        assert self.logs_agent is not None and self.loki is not None and self.loki_collector is not None
        iid = report.investigation_id
        ctx = ToolContext(window=report.window, ledger=ledger,
                          sources=ObservabilitySources(loki=LokiSource(self.loki, self.loki_collector,
                                                                       self.logs_agent.thresholds)))
        try:
            result, runs = await run_logs_investigation(self.logs_agent, ctx, iid, report.incident, report.window)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.exception("logs_investigation_failed", investigation_id=iid)
            failed = source_errors(ctx, [e.evidence_id for e in ledger.of_source("loki")])
            entry = AgentFindings(agent=self.logs_agent.spec.name, findings=None, validation=None,
                                  source_errors=failed)
            return report.model_copy(update={"agent_findings": [*report.agent_findings, entry],
                                             "error": report.error or f"logs agent: {type(exc).__name__}"})
        claims = _claims(claims_from_logs, result.output, ledger, result.validation, agent=result.metadata.agent_name,
                         attempt=result.metadata.attempts if result.output is not None else None)
        entry = AgentFindings(agent=result.metadata.agent_name, findings=result.output, validation=result.validation,
                              source_errors=result.metadata.source_errors, claims=claims)
        all_runs = [*report.agent_runs, *runs]
        log.info("logs_investigation_finished", investigation_id=iid, status=result.metadata.status,
                 outcome=result.metadata.outcome, tool_calls=result.metadata.tool_calls,
                 failed_queries=len(result.metadata.failed_evidence_ids))
        return report.model_copy(update={"agent_findings": [*report.agent_findings, entry], "agent_runs": all_runs,
                                         "usage": _sum_usage([r.usage for r in all_runs]),
                                         "violations": [v for r in all_runs for v in r.violations]})
