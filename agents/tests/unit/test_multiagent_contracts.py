"""Phase 1 multi-agent PREPARATION: the common report envelope, leads, and the (contract-only) RCA / Verifier
interfaces.  These tests check the contracts, not a collaboration (which does not exist yet)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sre_agents.contracts.multiagent import (
    IMPLEMENTED_ROLES,
    PLANNED_ROLES,
    CausalHypothesis,
    RCAOutput,
    VerificationItem,
    check_rca_references,
    from_traces_result,
    leads_from_report,
)
from sre_agents.llm.offline_traces import ReactiveTracesPolicy
from sre_agents.llm.scripted import ScriptedLLM, tool_call
from tests.tempo_fakes import END, START, FakeTempo, build_traces
from tests.unit.test_traces_agent import investigate, multi


async def _traces_report():
    result, _, _ = await investigate(ReactiveTracesPolicy(), FakeTempo(build_traces(START, END, fault="psp_timeout")))
    return from_traces_result(result)


def test_roles_are_honest():
    assert IMPLEMENTED_ROLES == {"metrics", "logs", "traces"} and PLANNED_ROLES == {"rca", "verifier"}


async def test_a_traces_result_becomes_a_specialist_report_with_harness_numbers():
    rep = await _traces_report()
    assert rep.role == "traces" and rep.outcome == "validated" and rep.status == "anomaly_found"
    assert rep.claims and rep.claims.claims and rep.cost.tool_calls == 5 and rep.cost.estimated_cost_usd == 0.0
    assert all(e.startswith("tr-") for e in rep.evidence_ids)


async def test_leads_are_derived_from_validated_claims_and_reach_another_agent_as_unverified():
    rep = await _traces_report()
    leads = leads_from_report(rep)
    assert leads and all(lead.from_claim_ids and lead.evidence_ids for lead in leads)
    seen = {}

    def capture(messages, tools):
        seen["user"] = messages[1].content
        return multi(("record_investigation_step", {"next_action": "submit", "decision": "conclude",
                                                    "rationale": "test"}),
                     ("submit_findings", {"status": "insufficient_data", "summary": "not investigated"}))

    await investigate(ScriptedLLM([capture]), FakeTempo(build_traces(START, END)), max_attempts=1,
                      leads=[lead.as_text() for lead in leads])
    assert "unverified" in seen["user"] and leads[0].as_text() in seen["user"]


async def test_rca_references_are_checked_against_the_reports():
    rep = await _traces_report()
    cid = rep.claims.claims[0].claim_id
    ok = RCAOutput(status="hypotheses_ranked", summary="one hypothesis", hypotheses=[CausalHypothesis(
        id="r1", statement="the payment provider times out", component="payment-provider", mechanism="timeouts",
        supporting_claim_ids=[cid], sources=["traces"], confidence=0.5)])
    assert check_rca_references(ok, [rep]) == []
    bad = ok.model_copy(update={"hypotheses": [ok.hypotheses[0].model_copy(update={
        "supporting_claim_ids": [cid, "cl-000000000000"], "contradicting_claim_ids": [cid],
        "sources": ["traces", "metrics"]})]})
    problems = " ".join(check_rca_references(bad, [rep]))
    assert "unknown claim ids" in problems and "supporting and contradicting" in problems and "metrics" in problems
    with pytest.raises(ValidationError):
        RCAOutput(status="hypotheses_ranked", summary="nothing ranked")


def test_the_verifier_cannot_confirm_without_its_own_evidence():
    with pytest.raises(ValidationError):
        VerificationItem(ref="cl-0123456789ab", verdict="confirmed", reason="looks right")
    VerificationItem(ref="cl-0123456789ab", verdict="unverifiable", reason="Tempo unavailable")


def test_scripted_import_is_used():
    assert tool_call("trace_stats", {}).tool_calls[0].name == "trace_stats"
