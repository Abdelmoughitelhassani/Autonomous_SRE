"""Step 0: multi-source evidence, generic agent results, multi-agent report - and that Metrics is unchanged."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import BaseModel, TypeAdapter, ValidationError

from sre_agents.contracts.agent import (
    OUTPUT_MODELS, AgentResult, AgentSpec, Permission, Usage,
)
from sre_agents.contracts.evidence import (
    AnyEvidence, Evidence, LogEvidence, PrometheusEvidence, TraceEvidence, make_evidence_id,
)
from sre_agents.contracts.findings import MetricsAnalysisOutput
from sre_agents.contracts.incident import IncidentInput
from sre_agents.contracts.report import AgentFindings, InvestigationReport
from sre_agents.store import ReportStore
from sre_agents.tools.base import ToolContext, ToolError
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.prometheus.evidence import EvidenceLedger as HistoricalLedgerImport
from sre_agents.tools.prometheus.evidence import evidence_id
from sre_agents.tools.prometheus.tools import FiringAlertsTool, GoldenSignalsTool, NoArgs, ServiceArgs, build_registry
from sre_agents.workflow.validation import validate_findings
from tests.fakes import window
from tests.unit.test_validation import findings, ledger_with_pool_evidence

ANY = TypeAdapter(AnyEvidence)
NOW = datetime(2026, 10, 17, 10, 0, tzinfo=UTC)
LEGACY_REPORTS = sorted(Path(__file__).resolve().parents[2].glob("eval-data/datasets/*/windows/*/legacy/r_*.json"))


def _common(eid: str) -> dict:
    w = window()
    return {"evidence_id": eid, "tool": "t", "query_id": "q", "description": "d",
            "window": w.model_dump(mode="json"), "executed_at": NOW.isoformat(), "status": "ok"}


def log_ev(eid: str = "lg-0123456789") -> dict:
    return {**_common(eid), "source": "loki", "logql": '{service="order-service"} | event="db_query_failed"',
            "entries": 12, "counts": [{"labels": {"event": "db_query_failed"}, "incident_count": 12,
                                       "baseline_count": 0}],
            "samples": [{"timestamp": NOW.isoformat(), "labels": {"service": "order-service"},
                         "fields": {"event": "db_query_failed", "level": "error"}}]}


def trace_ev(eid: str = "tr-0123456789") -> dict:
    return {**_common(eid), "source": "tempo", "traceql": '{ resource.service.name = "order-service" }',
            "trace_ids": ["0af7651916cd43dd8448eb211c80319c"],
            "groups": [{"labels": {"span": "POST /orders"}, "spans": 40, "error_spans": 3, "duration_p95_ms": 812.0}]}


def prom_ev_legacy(eid: str = "ev-0123456789") -> dict:
    """A Prometheus record exactly as reports stored it before ``source`` existed."""
    return {**_common(eid), "unit": "ratio", "promql": "up", "baseline_window": None, "step_s": 15,
            "series": [{"labels": {"service": "order-service"}, "points": 3, "incident_mean": 1.0,
                        "incident_min": 1.0, "incident_max": 1.0, "incident_last": 1.0}]}


# --- evidence ------------------------------------------------------------------------------------------------
def test_prometheus_evidence_ids_are_byte_identical_to_the_previous_increment():
    w = window()
    key = f"golden.rate|sum(rate(x[1m]))|{w.start.isoformat()}|{w.end.isoformat()}"
    old = "ev-" + hashlib.sha256(key.encode()).hexdigest()[:10]       # the increment-1 formula, verbatim
    assert evidence_id("golden.rate", "sum(rate(x[1m]))", w) == old
    assert make_evidence_id("prometheus", "golden.rate", "sum(rate(x[1m]))", w) == old


def test_evidence_ids_are_stable_and_distinct_per_source():
    w = window()
    ids = {s: make_evidence_id(s, "q", "query", w) for s in ("prometheus", "loki", "tempo")}
    assert [i[:3] for i in ids.values()] == ["ev-", "lg-", "tr-"]
    assert len({i[3:] for i in ids.values()}) == 1      # same key, prefix makes them distinct
    assert ids == {s: make_evidence_id(s, "q", "query", w) for s in ids}


@pytest.mark.parametrize("data,cls", [(prom_ev_legacy(), PrometheusEvidence),
                                      ({**prom_ev_legacy(), "source": "prometheus"}, PrometheusEvidence),
                                      (log_ev(), LogEvidence), (trace_ev(), TraceEvidence)])
def test_the_discriminator_picks_the_source_and_legacy_records_are_prometheus(data, cls):
    ev = ANY.validate_python(data)
    assert type(ev) is cls and ev.source == {PrometheusEvidence: "prometheus", LogEvidence: "loki",
                                             TraceEvidence: "tempo"}[cls]
    assert type(ANY.validate_json(ANY.dump_json(ev))) is cls        # JSON round trip keeps the type
    assert ANY.validate_json(ANY.dump_json(ev)) == ev
    assert Evidence is PrometheusEvidence


@pytest.mark.parametrize("bad", [
    {**log_ev(), "source": "elasticsearch"},                  # unknown source
    {**log_ev(), "promql": "up"},                              # field of another source (extra forbidden)
    {**log_ev(), "ground_truth": "db_pool_exhaustion"},        # no room for ground truth
    {**trace_ev(), "scenario_id": "x"},
    {**prom_ev_legacy(), "root_cause": "x"},
    log_ev("ev-0123456789"),                                   # id prefix of another source
    trace_ev("lg-0123456789"),
    prom_ev_legacy("tr-0123456789"),
    prom_ev_legacy("ev-XYZ"),
    {**trace_ev(), "trace_ids": ["not-a-trace-id"]},
    {**log_ev(), "counts": [{"labels": {}, "incident_count": -1}]},
])
def test_evidence_validation_stays_strict(bad):
    with pytest.raises(ValidationError):
        ANY.validate_python(bad)


def test_evidence_records_are_immutable():
    ev = ANY.validate_python(log_ev())
    with pytest.raises(ValidationError):
        ev.entries = 0


def test_one_ledger_holds_every_source_and_filters_by_source():
    led = EvidenceLedger()
    for d in (prom_ev_legacy(), log_ev(), trace_ev()):
        led.add(ANY.validate_python(d))
    assert HistoricalLedgerImport is EvidenceLedger
    assert len(led) == 3 and "lg-0123456789" in led
    assert led.get("lg-0123456789").source == "loki"
    assert led.get("lg-0123456789", source="prometheus") is None
    assert [e.evidence_id for e in led.of_source("prometheus")] == ["ev-0123456789"]
    assert [e.evidence_id for e in led.of_source("tempo")] == ["tr-0123456789"]


# --- Metrics validators with evidence of other sources ------------------------------------------------------
@pytest.mark.parametrize("profile", ["v1", "v2"])
async def test_metrics_validators_ignore_other_sources_unless_cited(profile):
    ledger, ids = await ledger_with_pool_evidence()
    before = validate_findings(findings(ids), ledger, profile=profile)
    ledger.add(ANY.validate_python(log_ev()))
    ledger.add(ANY.validate_python(trace_ev()))
    assert validate_findings(findings(ids), ledger, profile=profile) == before      # uncited: no effect


@pytest.mark.parametrize("profile", ["v1", "v2"])
async def test_metrics_findings_citing_log_evidence_are_rejected_not_crashed(profile):
    ledger, ids = await ledger_with_pool_evidence()
    ledger.add(ANY.validate_python(log_ev()))
    f = findings({**ids, "db.acquire_timeouts": "lg-0123456789"})
    v = validate_findings(f, ledger, profile=profile)
    assert v.verdict == "invalid"
    assert "unsupported_evidence_source" in {i.code for i in v.issues}
    assert "unknown_evidence" not in {i.code for i in v.issues}


# --- agent contracts -----------------------------------------------------------------------------------------
def _result(**over) -> dict:
    data = {"agent": "metrics_analysis", "agent_version": "1", "prompt_version": "1", "status": "completed",
            "stop_reason": "submitted", "usage": Usage().model_dump(), "provider": "offline", "model": "heuristic",
            "output": {"status": "no_anomaly", "summary": "all signals at baseline"}}
    data.update(over)
    return data


def test_new_permissions_exist_and_metrics_permission_is_unchanged():
    assert Permission.METRICS_READ.value == "metrics:read"
    assert Permission.LOGS_READ.value == "logs:read" and Permission.TRACES_READ.value == "traces:read"


def test_prometheus_tools_are_not_granted_by_logs_or_traces_permissions():
    reg = build_registry()
    names = frozenset(reg.names())
    prom = {n for n, t in reg.resolve(names, frozenset(Permission)).items()
            if t.required_permission is Permission.METRICS_READ}
    granted = reg.resolve(names, frozenset({Permission.LOGS_READ, Permission.TRACES_READ}))
    assert granted and not set(granted) & prom                    # step 1: Loki tools exist, none is Prometheus
    assert set(reg.resolve(names, frozenset({Permission.METRICS_READ}))) == prom


def test_agent_result_legacy_output_is_typed_as_metrics_findings():
    r = AgentResult.model_validate(_result())                          # no output_model: a recorded v1/v2 run
    assert type(r.output) is MetricsAnalysisOutput and r.output_model == "MetricsAnalysisOutput"
    again = AgentResult.model_validate_json(r.model_dump_json())
    assert again == r and type(again.output) is MetricsAnalysisOutput
    assert json.loads(r.model_dump_json())["output"] == {**r.output.model_dump(mode="json")}


def test_agent_result_from_the_runtime_names_its_output_model():
    out = MetricsAnalysisOutput(status="no_anomaly", summary="all signals at baseline")
    r = AgentResult(**{**_result(), "output": out})
    assert r.output is out and r.output_model == "MetricsAnalysisOutput"
    assert AgentResult.model_validate(_result(output=None)).output_model is None


class NotRegistered(BaseModel):
    x: int = 1


@pytest.mark.parametrize("over,msg", [
    ({"output_model": "RCAOutput"}, "unknown output model"),   # not registered (RCA: contract only, no agent)
    ({"output": NotRegistered()}, "not registered"),
    ({"output": {"status": "no_anomaly", "summary": "fine", "extra": 1}}, "Extra inputs"),
    ({"output": MetricsAnalysisOutput(status="no_anomaly", summary="all fine"), "output_model": "Other"},
     "but the output is"),
])
def test_agent_result_output_is_always_a_registered_strict_contract(over, msg):
    with pytest.raises(ValidationError, match=msg):
        AgentResult.model_validate(_result(**over))


def test_agent_spec_requires_a_registered_output_model():
    common = {"name": "x", "version": "1", "prompt_version": "1", "input_model": IncidentInput,
              "permissions": frozenset({Permission.LOGS_READ}), "allowed_tools": frozenset()}
    AgentSpec(**common, output_model=MetricsAnalysisOutput)
    with pytest.raises(ValidationError, match="not registered"):
        AgentSpec(**common, output_model=NotRegistered)
    assert set(OUTPUT_MODELS) == {"MetricsAnalysisOutput", "LogsAnalysisOutput",   # step 2: Logs agent
                                  "MetricsAnalysisOutputV31",                       # Metrics v3.1
                                  "TracesAnalysisOutput"}                           # Phase 1: Traces agent


# --- tool context --------------------------------------------------------------------------------------------
async def test_prometheus_tools_fail_cleanly_without_a_prometheus_source():
    ctx = ToolContext(window=window(), ledger=EvidenceLedger())
    for tool, args in ((GoldenSignalsTool(), ServiceArgs(service="order-service")), (FiringAlertsTool(), NoArgs())):
        with pytest.raises(ToolError, match="Prometheus is not available"):
            await tool.run(args, ctx)
    assert len(ctx.ledger) == 0


# --- report --------------------------------------------------------------------------------------------------
def _report(**over) -> InvestigationReport:
    w = window()
    data = {"investigation_id": "0" * 32, "status": "completed", "outcome": "validated",
            "incident": {"title": "checkout errors", "detected_at": NOW.isoformat()},
            "window": w.model_dump(mode="json"), "baseline_window": w.baseline().model_dump(mode="json"),
            "created_at": NOW.isoformat(), "evidence": [prom_ev_legacy(), log_ev(), trace_ev()],
            "agent_runs": [_result()],
            "findings": {"status": "no_anomaly", "summary": "all signals at baseline"},
            "validation": {"verdict": "valid"},
            "agent_findings": [{"agent": "metrics_analysis",
                                "findings": {"status": "no_anomaly", "summary": "all signals at baseline"},
                                "validation": {"verdict": "valid"}}]}
    data.update(over)
    return InvestigationReport.model_validate(data)


def test_report_round_trips_with_several_sources_and_agents():
    rep = _report()
    again = InvestigationReport.model_validate_json(rep.model_dump_json())
    assert again == rep
    assert [type(e) for e in again.evidence] == [PrometheusEvidence, LogEvidence, TraceEvidence]
    assert type(again.agent_findings[0].findings) is MetricsAnalysisOutput
    assert again.agent_findings[0].output_model == "MetricsAnalysisOutput"
    dumped = json.loads(rep.model_dump_json())
    assert [e["source"] for e in dumped["evidence"]] == ["prometheus", "loki", "tempo"]


@pytest.mark.parametrize("field", ["ground_truth", "scenario_id", "root_cause", "expected_symptoms"])
def test_report_and_agent_findings_have_no_room_for_ground_truth(field):
    with pytest.raises(ValidationError, match="Extra inputs"):
        _report(**{field: "db_pool_exhaustion"})
    with pytest.raises(ValidationError, match="Extra inputs"):
        AgentFindings.model_validate({"agent": "metrics_analysis", field: "x"})


def test_report_without_agent_findings_is_still_valid():
    rep = _report(agent_findings=[])
    assert rep.agent_findings == [] and type(rep.findings) is MetricsAnalysisOutput


def test_every_recorded_increment_1_report_still_loads_and_round_trips():
    if not (Path(__file__).resolve().parents[2] / "eval-data").is_dir():
        pytest.skip("eval-data not available (private, not in the repository nor in the image)")
    assert LEGACY_REPORTS, "the recorded Groq reports are present with eval-data"
    for p in LEGACY_REPORTS:
        raw = json.loads(p.read_text(encoding="utf-8"))
        assert all("source" not in e for e in raw.get("evidence", []))     # genuinely pre-step-0 data
        rep = InvestigationReport.model_validate(raw)
        assert all(type(e) is PrometheusEvidence for e in rep.evidence)
        assert [e.evidence_id for e in rep.evidence] == [e["evidence_id"] for e in raw.get("evidence", [])]
        for run, raw_run in zip(rep.agent_runs, raw.get("agent_runs", []), strict=True):
            assert (run.output is None) == (raw_run.get("output") is None)
            if run.output is not None:
                assert type(run.output) is MetricsAnalysisOutput
                assert run.output.model_dump(mode="json", exclude_unset=True) == raw_run["output"]
        assert InvestigationReport.model_validate_json(rep.model_dump_json()) == rep


def test_store_accepts_every_source_prefix_and_still_rejects_bad_ids(tmp_path):
    store = ReportStore(str(tmp_path))
    iid = "0" * 32
    for eid in ("ev-0123456789", "lg-0123456789", "tr-0123456789"):
        store.save_raw(iid, eid, b"{}")
        assert store.load_raw(iid, eid) == b"{}"
    for bad in ("xx-0123456789", "ev-../../etc", "lg-012345678", "../ev-0123456789"):
        with pytest.raises(ValueError):
            store.save_raw(iid, bad, b"{}")
        assert store.load_raw(iid, bad) is None


# --- Phase 1: evidence provenance and claims, backward compatible ---------------------------------------------------
def test_a_record_without_provenance_loads_and_serialises_exactly_as_before():
    raw = prom_ev_legacy()
    ev = ANY.validate_python(raw)
    assert ev.provenance == [] and "provenance" not in json.loads(ev.model_dump_json())
    assert ev.evidence_id == raw["evidence_id"]


def test_provenance_round_trips_and_stays_strict():
    ev = ANY.validate_python({**log_ev(), "provenance": [{"agent": "logs_analysis", "attempt": 2}]})
    again = ANY.validate_json(ev.model_dump_json())
    assert again == ev and again.provenance[0].attempt == 2
    for bad in ({"agent": "logs_analysis", "attempt": 0}, {"agent": "Logs Agent", "attempt": 1},
                {"agent": "logs_analysis", "attempt": 1, "model": "x"}):
        with pytest.raises(ValidationError):
            ANY.validate_python({**log_ev(), "provenance": [bad]})


def _ev(eid: str):
    return ANY.validate_python(prom_ev_legacy(eid))


def test_the_ledger_attributes_records_to_the_producing_attempt():
    ledger = EvidenceLedger()
    ledger.add(_ev("ev-000000000a"))                                      # outside any attempt: not attributed
    with ledger.producing("metrics_analysis", 1):
        ledger.add(_ev("ev-000000000b"))
        ledger.add(_ev("ev-000000000a"))                                  # an existing ok record, obtained again
    with ledger.producing("metrics_analysis", 2):
        ledger.mark(["ev-000000000b", "ev-ffffffffff"])                   # served from the ledger; unknown ignored
    assert ledger.ids_for("metrics_analysis", 1) == ["ev-000000000a", "ev-000000000b"]
    assert ledger.ids_for("metrics_analysis", 2) == ["ev-000000000b"]
    assert ledger.ids_for("logs_analysis") == [] and "ev-ffffffffff" not in ledger
    with pytest.raises(ValueError):
        with ledger.producing("metrics_analysis", 0):
            pass


def test_provenance_never_changes_the_stored_records():
    ledger = EvidenceLedger()
    with ledger.producing("metrics_analysis", 1):
        ledger.add(_ev("ev-000000000b"), raw=b'{"x":1}')
    stored = ledger.get("ev-000000000b")
    tagged = ledger.with_provenance()[0]
    assert stored.provenance == [] and [p.model_dump() for p in tagged.provenance] == [
        {"agent": "metrics_analysis", "attempt": 1}]
    assert tagged.model_copy(update={"provenance": []}) == stored         # same record, ids and hashes otherwise
    sub = ledger.subset(["ev-000000000b", "ev-ffffffffff"])
    assert len(sub) == 1 and sub.raw == {"ev-000000000b": b'{"x":1}'}
    assert sub.ids_for("metrics_analysis", 1) == ["ev-000000000b"]


async def test_concurrent_agents_on_one_ledger_are_attributed_separately():
    import asyncio
    ledger = EvidenceLedger()

    async def agent(name: str, ids: list[str]):
        with ledger.producing(name, 1):
            for eid in ids:
                await asyncio.sleep(0)
                ledger.add(_ev(eid))

    await asyncio.gather(agent("metrics_analysis", ["ev-000000000a", "ev-000000000c"]),
                         agent("traces_analysis", ["ev-000000000b", "ev-000000000d"]))
    assert ledger.ids_for("metrics_analysis") == ["ev-000000000a", "ev-000000000c"]
    assert ledger.ids_for("traces_analysis") == ["ev-000000000b", "ev-000000000d"]


def test_a_report_with_claims_and_provenance_round_trips_and_an_old_one_is_unchanged():
    old = _report()
    dumped = json.loads(old.model_dump_json())
    assert "claims" not in dumped["agent_findings"][0]
    assert all("provenance" not in e for e in dumped["evidence"])
    w = window()
    claims = {"source_agent": "metrics_analysis", "attempt": 1, "report_verdict": "valid", "claims": [{
        "claim_id": "cl-0123456789ab", "source_agent": "metrics_analysis",
        "origin": {"kind": "observation", "id": "o1"},
        "component": "order-service", "signal": "availability", "direction": "flat",
        "period": w.model_dump(mode="json"), "evidence_ids": ["ev-0123456789"], "validation_status": "passed"}]}
    entry = {**dumped["agent_findings"][0], "claims": claims}
    evidence = [{**prom_ev_legacy(), "provenance": [{"agent": "metrics_analysis", "attempt": 1}]}, log_ev()]
    new = _report(agent_findings=[entry], evidence=evidence)
    assert InvestigationReport.model_validate_json(new.model_dump_json()) == new
    assert new.agent_findings[0].claims.claims[0].evidence_ids == ["ev-0123456789"]


def test_a_replaced_record_is_credited_only_to_the_attempt_that_obtained_it():
    """Review finding: a failed record retried by a later attempt must not stay credited to the first one."""
    failed = ANY.validate_python({**prom_ev_legacy("ev-000000000e"), "status": "error", "series": []})
    ledger = EvidenceLedger()
    with ledger.producing("metrics_analysis", 1):
        ledger.add(failed)
    with ledger.producing("metrics_analysis", 2):
        ledger.add(_ev("ev-000000000e"))
    assert ledger.get("ev-000000000e").status == "ok"
    assert ledger.ids_for("metrics_analysis", 1) == []
    assert ledger.ids_for("metrics_analysis", 2) == ["ev-000000000e"]
    with ledger.producing("metrics_analysis", 3):                   # an ok record is kept, and credited again
        ledger.add(failed)
    assert ledger.get("ev-000000000e").status == "ok"
    assert ledger.ids_for("metrics_analysis") == ["ev-000000000e"]
    assert [p.attempt for p in ledger.provenance_of("ev-000000000e")] == [2, 3]
