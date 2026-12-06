"""Metrics + Logs in ONE investigation (InvestigationService): context, shared ledger, isolation, failures.

Complements test_logs_wiring.py (added 2026-11-25, validation campaign phase 5).  Deterministic LLMs only.
"""

from __future__ import annotations

import asyncio
import collections
import json
import re
from datetime import timedelta

import pytest
from pydantic import ValidationError

from sre_agents import service as service_module
from sre_agents.contracts.incident import IncidentInput
from sre_agents.contracts.logs_findings import LogsAnalysisOutput
from tests.loki_fakes import END, FakeLoki

from tests.unit.test_logs_wiring import INCIDENT, _run, _service

EVIDENCE_ID_RE = re.compile(r"(?:ev|lg|tr)-[0-9a-f]{10}")


def _cited(model) -> set[str]:
    """Every evidence id written anywhere in an agent output (contract-agnostic)."""
    return set(EVIDENCE_ID_RE.findall(json.dumps(model.model_dump(mode="json")))) if model is not None else set()


def _tools(report, agent: str) -> set[str]:
    """Names of the data tools an agent called (submit tools excluded), from its transcripts."""
    return {c["function"]["name"] for r in report.agent_runs if r.agent == agent for m in r.transcript
            if m.get("role") == "assistant" for c in m.get("tool_calls") or []
            if not c["function"]["name"].startswith("submit")}


def _prom_view(report):
    return sorted((e.evidence_id, e.query_id, e.status) for e in report.evidence if e.source == "prometheus")


async def test_the_logs_agent_does_not_change_the_metrics_evidence_or_conclusion(tmp_path):
    without = await _run(_service(tmp_path / "a", enabled=False)[0])
    fake = FakeLoki()
    svc, _ = _service(tmp_path / "b", enabled=True, loki=fake)
    report = await _run(svc)
    assert _prom_view(report) == _prom_view(without)                 # same Prometheus evidence, same ids
    assert report.agent_findings[0] == without.agent_findings[0]      # Metrics entry byte-identical
    metrics_runs = [r for r in report.agent_runs if r.agent == "metrics_analysis"]
    assert [r.usage.tool_calls for r in metrics_runs] == [r.usage.tool_calls for r in without.agent_runs]


async def test_each_agent_cites_only_its_own_source(tmp_path):
    svc, _ = _service(tmp_path, enabled=True, loki=FakeLoki())
    report = await _run(svc)
    metrics, logs = report.agent_findings
    m_ids, l_ids = _cited(metrics.findings), _cited(logs.findings)
    assert m_ids and all(i.startswith("ev-") for i in m_ids), metrics.findings
    assert l_ids and all(i.startswith("lg-") for i in l_ids)
    by_id = {e.evidence_id: e.source for e in report.evidence}
    assert {by_id[i] for i in m_ids} == {"prometheus"} and {by_id[i] for i in l_ids} == {"loki"}
    metrics_tools, logs_tools = _tools(report, "metrics_analysis"), _tools(report, "logs_analysis")
    assert metrics_tools and logs_tools and not metrics_tools & logs_tools


def test_a_logs_output_cannot_cite_a_prometheus_id():
    base = {"status": "anomaly_found", "summary": "x. baseline: unknown", "baseline_assessment": "unknown",
            "findings": [{"id": "f1", "title": "t", "description": "d", "service": "order-service",
                          "anomaly_type": "new_error", "evidence_ids": ["ev-0123456789"], "confidence": 0.5,
                          "justification": "j", "observations": [{"evidence_id": "ev-0123456789", "labels": {}}]}]}
    with pytest.raises(ValidationError):
        LogsAnalysisOutput.model_validate(base)


async def test_a_metrics_failure_does_not_prevent_the_logs_investigation(tmp_path, monkeypatch):
    async def boom(*a, **k):
        raise RuntimeError("metrics workflow crashed")
    monkeypatch.setattr(service_module, "run_investigation", boom)
    svc, _ = _service(tmp_path, enabled=True, loki=FakeLoki())
    report = await _run(svc)
    assert report.status == "failed" and report.outcome == "agent_failed"
    assert report.error.startswith("RuntimeError")                    # the Metrics error is kept, not masked
    assert [a.agent for a in report.agent_findings] == ["logs_analysis"]
    assert report.agent_findings[0].findings is not None
    assert {e.source for e in report.evidence} == {"loki"}


async def test_concurrent_investigations_never_share_evidence(tmp_path):
    fake = FakeLoki()
    svc, _ = _service(tmp_path, enabled=True, loki=fake)
    other = {**INCIDENT, "detected_at": (END - timedelta(minutes=40)).isoformat(), "title": "other"}
    r1 = svc.submit(IncidentInput.model_validate(INCIDENT))
    r2 = svc.submit(IncidentInput.model_validate(other))
    await asyncio.gather(svc.wait(r1.investigation_id), svc.wait(r2.investigation_id))
    a, b = svc.get(r1.investigation_id), svc.get(r2.investigation_id)
    assert a.investigation_id != b.investigation_id and a.window != b.window
    for rep in (a, b):
        assert all(e.window == rep.window for e in rep.evidence if e.source == "loki"), rep.investigation_id
        cited = set().union(*(_cited(ag.findings) for ag in rep.agent_findings))
        assert cited <= {e.evidence_id for e in rep.evidence}
    assert not ({e.evidence_id for e in a.evidence} & {e.evidence_id for e in b.evidence})


async def test_the_joint_run_does_not_repeat_loki_queries(tmp_path):
    fake = FakeLoki()
    svc, _ = _service(tmp_path, enabled=True, loki=fake)
    await _run(svc)
    seen = collections.Counter((r.url.path, tuple(sorted(r.url.params.multi_items()))) for r in fake.requests)
    assert seen and max(seen.values()) == 1, [k for k, v in seen.items() if v > 1]


# --- Phase 1: shared claims of both agents in one report -------------------------------------------------------------
async def test_both_agents_claims_are_attributed_resolved_and_persisted(tmp_path):
    svc, _ = _service(tmp_path, enabled=True, loki=FakeLoki())
    report = await _run(svc)
    metrics, logs = report.agent_findings
    by_id = {e.evidence_id: e for e in report.evidence}
    for entry, source, prefix in ((metrics, "prometheus", "ev-"), (logs, "loki", "lg-")):
        cs = entry.claims
        assert cs is not None and cs.claims, entry.agent
        assert cs.source_agent == entry.agent and all(c.source_agent == entry.agent for c in cs.claims)
        assert cs.report_verdict == entry.validation.verdict
        assert cs.unresolved(by_id) == []                                  # every cited id is a stored record
        for c in cs.claims:
            assert all(e.startswith(prefix) and by_id[e].source == source for e in c.evidence_ids)
            # the record was obtained by that very agent (provenance), in the attempt the claims come from
            assert all(any(p.agent == entry.agent and p.attempt == cs.attempt for p in by_id[e].provenance)
                       for e in c.evidence_ids), (c.claim_id, c.evidence_ids)
    origins = {(c.source_agent, c.origin.kind, c.origin.id) for e in (metrics, logs) for c in e.claims.claims}
    assert {o[0] for o in origins} == {"metrics_analysis", "logs_analysis"}
    stored = svc.store.load(report.investigation_id)                       # what the API serves after a restart
    assert stored.agent_findings == report.agent_findings and stored.evidence == report.evidence


async def test_claims_reflect_the_agent_output_one_to_one(tmp_path):
    svc, _ = _service(tmp_path, enabled=True, loki=FakeLoki())
    report = await _run(svc)
    metrics, logs = report.agent_findings
    m_origins = [c.origin.id for c in metrics.claims.claims] + [d.origin.id for d in metrics.claims.dropped]
    assert sorted(m_origins) == sorted(o.id for o in metrics.findings.observations)
    l_origins = [c.origin.id for c in logs.claims.claims] + [d.origin.id for d in logs.claims.dropped]
    assert sorted(l_origins) == sorted([f.id for f in logs.findings.findings]
                                       + [p.id for p in logs.findings.persistent_issues])


async def test_a_claims_failure_never_fails_the_investigation(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("adapter bug")
    boom.__name__ = "claims_from_metrics"
    monkeypatch.setattr(service_module, "claims_from_metrics", boom)
    svc, _ = _service(tmp_path, enabled=True, loki=FakeLoki())
    report = await _run(svc)
    assert report.status == "completed" and report.outcome in ("validated", "validated_with_warnings")
    assert report.agent_findings[0].claims is None and report.agent_findings[0].findings is not None
    assert report.agent_findings[1].claims is not None
