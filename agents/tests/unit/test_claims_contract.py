"""Phase 1: the shared claims contract (``contracts/claims.py``) - strictness, invariants, ids, status mapping."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from sre_agents.contracts.claims import (
    ClaimOrigin, ClaimSet, SignalClaim, make_claim_id, origin_status,
)
from sre_agents.contracts.report import AgentFindings, ValidationIssue
from tests.fakes import window

W = window()
EV = "ev-0123456789"
LG = "lg-0123456789"


def claim(**over) -> dict:
    origin = over.pop("origin", {"kind": "observation", "id": "o1"})
    data = {"claim_id": make_claim_id("metrics_analysis", 1, ClaimOrigin.model_validate(origin), W),
            "source_agent": "metrics_analysis", "origin": origin, "component": "order-service",
            "signal": "saturation", "direction": "increase", "period": W.model_dump(mode="json"),
            "baseline_period": W.baseline().model_dump(mode="json"),
            "measures": [{"evidence_id": EV, "labels": {"service": "order-service"}, "baseline_value": 0.2,
                          "incident_value": 1.0, "unit": "ratio"}],
            "evidence_ids": [EV], "validation_status": "passed"}
    data.update(over)
    return data


def claim_set(*claims: dict, **over) -> dict:
    data = {"source_agent": "metrics_analysis", "attempt": 1, "report_verdict": "valid", "claims": list(claims)}
    data.update(over)
    return data


def test_a_well_formed_claim_set_validates_and_round_trips():
    cs = ClaimSet.model_validate(claim_set(claim()))
    assert cs.schema_version == 1
    assert ClaimSet.model_validate_json(cs.model_dump_json()) == cs
    assert cs.evidence_ids() == [EV]


def test_claims_are_strict_and_immutable():
    with pytest.raises(ValidationError, match="Extra inputs"):
        SignalClaim.model_validate(claim(statement="free text is not a claim field"))
    with pytest.raises(ValidationError, match="Extra inputs"):
        ClaimSet.model_validate(claim_set(root_cause="db_pool_exhaustion"))
    c = SignalClaim.model_validate(claim())
    with pytest.raises(ValidationError):
        c.direction = "decrease"


@pytest.mark.parametrize("component", ["incident-simulator", "traffic-generator", "agent-orchestrator", "db"])
def test_an_unknown_component_is_rejected(component):
    with pytest.raises(ValidationError):
        SignalClaim.model_validate(claim(component=component))


@pytest.mark.parametrize("over,msg", [
    ({"evidence_ids": []}, "at least 1"),
    ({"evidence_ids": ["ev-0123"]}, "not evidence ids"),
    ({"evidence_ids": ["xx-0123456789"]}, "not evidence ids"),
    ({"evidence_ids": [EV, EV]}, "duplicate evidence ids"),
    ({"evidence_ids": [LG]}, "measures must come from the claim's own evidence"),
    ({"signal": "vibes"}, "signal"),
    ({"direction": "up"}, "direction"),
    ({"agent_confidence": 1.5}, "less than or equal"),
    ({"anomaly_type": "new_error"}, "only defined for logs findings"),
    ({"validation_status": "passed", "issue_codes": ["value_mismatch"]}, "cannot carry issue codes"),
    ({"validation_status": "verified"}, "validation_status"),
    ({"claim_id": "claim-1"}, "claim_id"),
    ({"source_agent": "Metrics Agent"}, "source_agent"),
    ({"baseline_period": W.model_dump(mode="json")}, "baseline_period must end before"),
])
def test_claim_invariants(over, msg):
    with pytest.raises(ValidationError, match=msg):
        SignalClaim.model_validate(claim(**over))


def test_origin_ids_follow_the_agent_contracts():
    for kind, oid in (("observation", "o1"), ("finding", "f12"), ("persistent_issue", "p3")):
        ClaimOrigin(kind=kind, id=oid)
    for bad in ({"kind": "hypothesis", "id": "h1"}, {"kind": "finding", "id": "F-1"}):
        with pytest.raises(ValidationError):
            ClaimOrigin.model_validate(bad)


def test_claim_ids_are_deterministic_and_distinct():
    o1, o2 = ClaimOrigin(kind="observation", id="o1"), ClaimOrigin(kind="observation", id="o2")
    a = make_claim_id("metrics_analysis", 1, o1, W)
    assert a == make_claim_id("metrics_analysis", 1, o1, W)
    others = {make_claim_id("metrics_analysis", 1, o2, W), make_claim_id("metrics_analysis", 2, o1, W),
              make_claim_id("logs_analysis", 1, o1, W), make_claim_id("metrics_analysis", 1, o1, W.baseline())}
    assert a not in others and len(others) == 4


def test_claim_set_invariants():
    c = claim()
    with pytest.raises(ValidationError, match="duplicate claim ids"):
        ClaimSet.model_validate(claim_set(c, c))
    with pytest.raises(ValidationError, match="same origin"):
        ClaimSet.model_validate(claim_set(c, claim(claim_id="cl-" + "a" * 12)))
    with pytest.raises(ValidationError, match="claims of other agents"):
        ClaimSet.model_validate(claim_set(claim(source_agent="logs_analysis")))
    with pytest.raises(ValidationError, match="no claim can be marked as validated"):
        ClaimSet.model_validate(claim_set(c, report_verdict=None))
    ok = ClaimSet.model_validate(claim_set(claim(validation_status="not_validated"), report_verdict=None))
    assert ok.claims[0].validation_status == "not_validated"


def test_unresolved_lists_the_ids_absent_from_a_ledger():
    cs = ClaimSet.model_validate(claim_set(claim()))
    assert cs.unresolved({EV}) == [] and cs.unresolved(set()) == [EV]


def _issue(sev: str, code: str, ref: str | None) -> ValidationIssue:
    return ValidationIssue(severity=sev, code=code, message="m", ref=ref)


def test_origin_status_reads_only_the_issues_of_that_origin():
    issues = [_issue("error", "value_mismatch", "f1:lg-0123456789"), _issue("warning", "w", "f10"),
              _issue("error", "inconsistent_status", None), _issue("warning", "no_refutation_check", "h1")]
    assert origin_status(issues, "f1") == ("failed", ["value_mismatch"])
    assert origin_status(issues, "f10") == ("passed_with_warnings", ["w"])
    assert origin_status(issues, "o1") == ("passed", [])          # a report-level error is not the claim's
    assert origin_status(None, "o1") == ("not_validated", [])


def test_agent_findings_claims_are_optional_and_belong_to_the_entry_agent():
    entry = AgentFindings.model_validate({"agent": "metrics_analysis"})
    assert entry.claims is None and "claims" not in json.loads(entry.model_dump_json())
    with_claims = AgentFindings.model_validate({"agent": "metrics_analysis", "claims": claim_set(claim())})
    assert AgentFindings.model_validate_json(with_claims.model_dump_json()) == with_claims
    with pytest.raises(ValidationError, match="in the entry of logs_analysis"):
        AgentFindings.model_validate({"agent": "logs_analysis", "claims": claim_set(claim())})


def test_the_caps_hold_every_legal_agent_item():
    """Review finding: a Logs finding may cite 12 evidence ids + 10 observations (22 distinct ids)."""
    ids = [f"lg-{i:010x}" for i in range(22)]
    origin = {"kind": "finding", "id": "f1"}
    ok = SignalClaim.model_validate(claim(origin=origin, source_agent="logs_analysis", evidence_ids=ids,
                                          measures=[], signal=None, component=None))
    assert len(ok.evidence_ids) == 22
    with pytest.raises(ValidationError, match="at most 32"):
        SignalClaim.model_validate(claim(origin=origin, evidence_ids=[f"lg-{i:010x}" for i in range(33)],
                                         measures=[]))
