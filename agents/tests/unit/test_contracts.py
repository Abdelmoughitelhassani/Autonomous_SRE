from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from sre_agents.contracts.common import TimeWindow
from sre_agents.contracts.findings import MetricsAnalysisOutput
from sre_agents.contracts.incident import IncidentInput

NOW = datetime(2026, 10, 17, 10, 0, tzinfo=UTC)


@pytest.mark.parametrize("field", ["scenario_id", "ground_truth", "root_cause", "target", "fault",
                                   "expected_symptoms", "injection_mechanism"])
def test_incident_input_has_no_room_for_ground_truth(field):
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        IncidentInput.model_validate({"title": "checkout errors", field: "db_pool_exhaustion"})


def test_incident_defaults_to_a_15_minute_window():
    inc = IncidentInput(title="checkout errors", detected_at=NOW)
    w = inc.effective_window()
    assert w.end == NOW and w.duration_s == 900
    assert w.baseline().end == w.start and w.baseline().duration_s == 900


@pytest.mark.parametrize("start,end,msg", [
    (NOW - timedelta(hours=2), NOW, "must not exceed"),
    (NOW - timedelta(seconds=10), NOW, "at least"),
    (datetime(2026, 10, 17, 9), datetime(2026, 10, 17, 10), "timezone-aware"),
])
def test_time_window_bounds(start, end, msg):
    with pytest.raises(ValidationError, match=msg):
        TimeWindow(start=start, end=end)


def test_incident_rejects_control_characters_and_unknown_alert_service():
    with pytest.raises(ValidationError):
        IncidentInput(title="bad\x00title")
    with pytest.raises(ValidationError):
        IncidentInput.model_validate({"title": "x" * 10, "alerts": [{"alertname": "HighErrorRate",
                                                                   "service": "incident-simulator"}]})


def _output(**over):
    base = {"status": "anomaly_found", "summary": "order-service pool exhausted",
            "observations": [{"id": "o1", "statement": "pool timeouts", "signal": "database", "direction": "increase",
                              "evidence_ids": ["ev-0123456789"]}],
            "hypotheses": [{"id": "h1", "summary": "pool exhaustion", "category": "database", "confidence": 0.6,
                            "component": {"kind": "service", "name": "order-service", "subsystem": "db_pool"},
                            "supporting_observation_ids": ["o1"]}]}
    base.update(over)
    return base


def test_findings_schema_accepts_a_well_formed_output():
    out = MetricsAnalysisOutput.model_validate(_output())
    assert out.hypotheses[0].component.name == "order-service"


@pytest.mark.parametrize("mutation", [
    {"hypotheses": [{"id": "h1", "summary": "the simulator did it", "category": "database", "confidence": 0.6,
                     "component": {"kind": "service", "name": "incident-simulator"},
                     "supporting_observation_ids": ["o1"]}]},
    {"observations": [{"id": "o1", "statement": "no evidence", "signal": "database", "direction": "increase",
                       "evidence_ids": []}]},
    {"observations": [{"id": "o1", "statement": "dup", "signal": "errors", "direction": "increase",
                       "evidence_ids": ["ev-0123456789"]}] * 2},
    {"status": "fixed_it"},
    {"remediation": "restart order-service"},
])
def test_findings_schema_rejects_invalid_outputs(mutation):
    with pytest.raises(ValidationError):
        MetricsAnalysisOutput.model_validate(_output(**mutation))


# --- Phase 1: the claims layer is harness-side only ---------------------------------------------------------------
def test_the_llm_facing_contracts_and_prompts_are_unchanged_by_the_claims_layer():
    """Fingerprints taken on HEAD 6eb1570 (before claims / provenance existed): the models see exactly what they
    saw.  A deliberate change of a contract or prompt must update these values on purpose."""
    import hashlib
    import json as _json

    from sre_agents.agents.logs_analysis.prompts import PROMPT_VERSION as LOGS_PROMPT
    from sre_agents.agents.metrics_analysis import PROFILES
    from sre_agents.contracts.logs_findings import LogsAnalysisOutput
    from sre_agents.tools.base import inline_schema, strict_schema

    def fingerprint(model):
        return hashlib.sha256(_json.dumps([inline_schema(model), strict_schema(model)],
                                          sort_keys=True).encode()).hexdigest()[:16]

    assert fingerprint(MetricsAnalysisOutput) == "d5acfd9612334c27"
    assert fingerprint(LogsAnalysisOutput) == "5826e30c3ed1016a"
    assert (PROFILES["v1"].prompt_version, PROFILES["v2"].prompt_version, LOGS_PROMPT) == \
        ("208e82186139", "2d955e1e82ef", "ce5e8897f6c3")
    for model in (MetricsAnalysisOutput, LogsAnalysisOutput):
        text = _json.dumps(inline_schema(model))
        assert "claim" not in text and "provenance" not in text
