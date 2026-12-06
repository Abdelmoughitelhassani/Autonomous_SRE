"""Phase 0 / P6 (2026-12-05): announced, deterministic normalisation of FORMAL overruns (``contracts.normalize``).

Only the experimental profile ``v3.2-p0`` uses it; v3.2 must still reject the same submission (asserted below and by
the unchanged v3.2 tests).  Semantic errors are never fixed.
"""

from __future__ import annotations

import json
import logging

import pytest
import structlog
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sre_agents.agents.metrics_analysis import MetricsAnalysisAgent
from sre_agents.agents.metrics_analysis.agent import MetricsAgentInput
from sre_agents.contracts.findings_v31 import MetricsAnalysisOutputV31
from sre_agents.contracts.incident import IncidentInput
from sre_agents.contracts.investigation_v31 import InvestigationStepV31
from sre_agents.contracts.normalize import ELLIPSIS, describe, normalize_json, normalize_payload
from sre_agents.llm.scripted import ScriptedLLM
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.prometheus.tools import build_registry
from tests.fakes import make_ctx
from tests.unit.test_dynamic_agents import W, world
from tests.unit.test_metrics_v31 import BUDGET, POOL, asyncio_run, evidence_of, q, report, results, step, turn


@pytest.fixture(autouse=True)
def _quiet():
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    yield
    structlog.reset_defaults()


class Item(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^h[0-9]$")
    code: str = Field(pattern=r"^[A-Z]+$", max_length=3)
    note: str = Field(max_length=20)
    score: float = 0.0
    kind: str = Field(default="a", max_length=2, json_schema_extra={"enum": ["a", "bb"]})


class Doc(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[Item] = Field(default_factory=list, max_length=2)
    ids: list[str] = Field(default_factory=list, max_length=3)
    title: str | None = Field(default=None, max_length=10)
    n: int = 0


# --- 1. the normaliser -----------------------------------------------------------------------------------------------
def test_list_over_max_items_keeps_the_first_items_and_names_the_dropped_ones():
    out, notes = normalize_payload({"ids": ["a", "b", "c", "d", "e"]}, Doc)
    assert out["ids"] == ["a", "b", "c"]
    assert notes == [{"path": "ids", "action": "truncated_list", "limit": 3, "got": 5, "dropped": ["d", "e"]}]
    out, notes = normalize_payload({"items": [{"id": f"h{i}", "code": "A", "note": "x"} for i in range(4)]}, Doc)
    assert [i["id"] for i in out["items"]] == ["h0", "h1"] and notes[0]["dropped"] == ["h2", "h3"]
    Doc.model_validate(out)


def test_free_text_is_cut_at_a_word_boundary_and_stays_within_the_limit():
    out, notes = normalize_payload({"items": [{"id": "h1", "code": "A", "note": "one two three four five six"}]}, Doc)
    note = out["items"][0]["note"]
    assert note.endswith(ELLIPSIS) and len(note) <= 20 and note == "one two three four" + ELLIPSIS
    assert notes == [{"path": "items.0.note", "action": "truncated_text", "limit": 20, "got": 27}]
    Doc.model_validate(out)
    # optional (anyOf null) strings too
    out, _ = normalize_payload({"title": "abcdefghijklmnop"}, Doc)
    assert len(out["title"]) <= 10 and out["title"].endswith(ELLIPSIS)


def test_ids_codes_and_enumerations_are_never_cut():
    data = {"items": [{"id": "h12", "code": "ABCDE", "note": "ok", "kind": "ccc"}]}
    out, notes = normalize_payload(data, Doc)
    assert out == data and notes == []                       # left for the validator to reject
    with pytest.raises(ValidationError):
        Doc.model_validate(out)


def test_unknown_fields_are_dropped_and_named():
    out, notes = normalize_payload({"ids": [], "bogus": 1, "items": [{"id": "h1", "code": "A", "note": "x",
                                                                      "extra": True}]}, Doc)
    assert "bogus" not in out and "extra" not in out["items"][0]
    assert {(n["path"], n["field"]) for n in notes} == {("(root)", "bogus"), ("items.0", "extra")}
    Doc.model_validate(out)


def test_simple_type_slips_are_fixed_and_others_are_left_to_the_validator():
    out, notes = normalize_payload({"ids": "ev-1", "n": "3", "items": [{"id": "h1", "code": "A", "note": "x",
                                                                       "score": "0.5"}]}, Doc)
    assert out["ids"] == ["ev-1"] and out["n"] == 3 and out["items"][0]["score"] == 0.5
    assert {n["action"] for n in notes} == {"wrapped_string_in_list", "parsed_numeric_string"}
    bad, notes2 = normalize_payload({"n": "three", "ids": 7, "items": "x"}, Doc)
    assert bad == {"n": "three", "ids": 7, "items": "x"} and notes2 == []
    with pytest.raises(ValidationError):
        Doc.model_validate(bad)
    out, _ = normalize_payload({"n": "2.5"}, Doc)                # not an integer: untouched
    assert out["n"] == "2.5"


def test_malformed_json_and_non_objects_are_returned_unchanged():
    assert normalize_json("{not json", Doc) == ("{not json", [])
    assert normalize_payload([1, 2], Doc) == ([1, 2], [])
    text = json.dumps({"ids": ["a"]})
    assert normalize_json(text, Doc) == (text, [])             # nothing to do: byte-identical


def test_real_contracts_formal_overruns_become_valid_and_semantic_errors_remain():
    ev = "ev-0123456789"
    r = report(ev, ev, verified_root_cause=None, inconclusive_reason="checks open")
    r["observations"][0]["evidence_ids"] = [ev] * 8
    r["observations"][1]["unit"] = "requests per second per service"
    r["summary"] = "word " * 200
    out, notes = normalize_payload(r, MetricsAnalysisOutputV31)
    MetricsAnalysisOutputV31.model_validate(out)                 # 8 x the same id: duplicates removed (lossless)
    assert {(n["path"], n["action"]) for n in notes} == {
        ("observations.0.evidence_ids", "removed_duplicate_references"), ("observations.1.unit", "truncated_text"),
        ("summary", "truncated_text")}
    # semantic: "no" detection with a suspected cause stays invalid
    sem = dict(out, incident_detected="no")
    out2, notes2 = normalize_payload(sem, MetricsAnalysisOutputV31)
    assert notes2 == [] and out2 == sem
    with pytest.raises(ValidationError):
        MetricsAnalysisOutputV31.model_validate(out2)
    # an evidence id is never altered (only whole items beyond the limit are dropped)
    assert all(e == ev for o in out["observations"] for e in o["evidence_ids"])


def test_evidence_references_are_never_truncated():
    ids = [f"ev-{i:010d}" for i in range(8)]                      # 8 DISTINCT ids for a limit of 5
    r = report(ids[0], ids[0], verified_root_cause=None, inconclusive_reason="checks open")
    r["observations"][0]["evidence_ids"] = ids
    r["supporting_evidence"] = [f"ev-{i:010d}" for i in range(14)]
    out, notes = normalize_payload(r, MetricsAnalysisOutputV31)
    assert out["observations"][0]["evidence_ids"] == ids and len(out["supporting_evidence"]) == 14
    assert notes == []                                           # left to the validator (structured formal error)
    with pytest.raises(ValidationError):
        MetricsAnalysisOutputV31.model_validate(out)


def test_journal_step_targets_and_goal():
    s = {"planned_checks": [{"id": "c1", "hypothesis_ids": ["h1"], "kind": "discriminate", "goal": "g " * 120,
                             "targets": ["db_pool", "db_query", "cpu", "http_client", "process"], "priority": 1}],
         "decision": "continue", "note": "next checks"}
    out, notes = normalize_payload(s, InvestigationStepV31)
    InvestigationStepV31.model_validate(out)
    assert out["planned_checks"][0]["targets"] == ["db_pool", "db_query", "cpu", "http_client"]
    assert {n["action"] for n in notes} == {"truncated_list", "truncated_text"}
    assert "items" in describe(notes) and len(describe(notes)) <= 300


# --- 2. in the runtime: v3.2 rejects, v3.2-p0 normalises and announces ------------------------------------------------
def _too_many(ev: str) -> dict:
    r = report(ev, ev, verified_root_cause=None, inconclusive_reason="checks open")
    r["observations"][0]["evidence_ids"] = [ev] * 8
    r["observations"][1]["unit"] = "requests per second per service"
    return r


async def _run(profile: str, steps):
    ctx = make_ctx(world("pool"))
    reg = build_registry(phase0=profile == "v3.2-p0")
    agent = MetricsAnalysisAgent(AgentRuntime(ScriptedLLM(steps), reg), BUDGET, profile=profile)
    return await agent.investigate(MetricsAgentInput(incident=IncidentInput(title="investigate"), window=W), ctx)


def _script(seen):
    def bad(messages, tools):
        seen["pool"] = evidence_of(messages, "db_pool_utilization")["evidence_id"]
        return turn(step(decision="conclude"), ("submit_findings", _too_many(seen["pool"])))

    def after(messages, tools):
        seen["reply"] = results(messages)[-1]
        return turn(("submit_findings", report(seen["pool"], seen["pool"], verified_root_cause=None,
                                               inconclusive_reason="checks open")))
    return [turn(q(POOL)), bad, after, after]


def test_v32_still_rejects_the_overrun_unchanged():
    seen: dict = {}
    result = asyncio_run(_run("v3.2", _script(seen)))
    assert seen["reply"]["status"] == "rejected" and "nothing was changed or truncated" in seen["reply"]["kept"]
    assert "normalized" not in seen["reply"] and "normalized_items" not in result.journal[-1]


def test_p0_accepts_the_normalised_submission_and_announces_every_change():
    seen: dict = {}
    result = asyncio_run(_run("v3.2-p0", _script(seen)))
    reply = seen.get("reply") or {}
    assert result.output is not None
    assert result.output.observations[0].evidence_ids == [seen["pool"]]
    assert len(result.output.observations[1].unit) <= 20
    adj = [a for a in result.output.harness_adjustments if a.startswith("harness normalised")]
    assert len(adj) == 1 and "observations.0.evidence_ids: duplicate ids removed" in adj[0]
    ledger = result.journal[-1]
    assert ledger["normalized_items"][0]["type"] == "submission"
    assert {n["path"] for n in ledger["normalized_items"][0]["notes"]} == {"observations.0.evidence_ids",
                                                                          "observations.1.unit"}
    assert result.journal[-1].get("format_repairs", 0) == 0           # no formal rejection was needed
    assert reply == {} or reply.get("status") == "accepted"


# --- 3. Metrics v3.2-p0: lossless split of an observation citing too much evidence ----------------------------------
def _ledger_with(values: dict[str, tuple[float, float]]):
    from sre_agents.contracts.common import utcnow
    from sre_agents.contracts.evidence import Evidence, SeriesSummary
    from sre_agents.tools.ledger import EvidenceLedger
    led = EvidenceLedger()
    for eid, (b, i) in values.items():
        led.add(Evidence(evidence_id=eid, tool="t", query_id="db.pool_utilization", description="d", unit="ratio",
                         promql="x", window=W, baseline_window=None, step_s=15, executed_at=utcnow(), status="ok",
                         series=[SeriesSummary(labels={"service": "order-service"}, points=4, incident_mean=i,
                                               incident_min=i, incident_max=i, incident_last=i, baseline_mean=b,
                                               baseline_max=b)]))
    return led


def _obs(ids, b=0.2, i=1.0):
    return {"id": "o3", "statement": "pool utilisation rose", "service": "order-service", "signal": "saturation",
            "direction": "increase", "baseline_value": b, "incident_value": i, "evidence_ids": ids}


IDS8 = [f"ev-{k:010d}" for k in range(8)]


def test_split_keeps_every_evidence_id_and_the_figures_in_every_part():
    from sre_agents.agents.metrics_analysis.p0 import split_observations
    from sre_agents.contracts.findings import Observation
    led = _ledger_with({**{e: (0.5, 0.5) for e in IDS8}, IDS8[6]: (0.2, 1.0)})     # only #6 carries the figures
    out, notes = split_observations({"observations": [{**_obs(IDS8), "id": "o1"}, _obs(IDS8)]}, led)
    parts = [o for o in out["observations"] if o["statement"] == "pool utilisation rose"]
    assert [o["id"] for o in out["observations"]] == ["o1", "o4", "o3", "o5"]
    for o in out["observations"]:
        Observation.model_validate(o)
        assert IDS8[6] in o["evidence_ids"] and len(o["evidence_ids"]) <= 5
    assert set(out["observations"][2]["evidence_ids"]) | set(out["observations"][3]["evidence_ids"]) == set(IDS8)
    assert notes[1] == {"path": "observations.1", "action": "split_observation", "got": 8, "into": ["o3", "o5"],
                        "anchors": [IDS8[6]]}
    assert len(parts) == 4


def test_split_refuses_when_no_cited_series_carries_the_figures():
    from sre_agents.agents.metrics_analysis.p0 import split_observations
    led = _ledger_with({e: (0.5, 0.5) for e in IDS8})
    data = {"observations": [_obs(IDS8)]}
    assert split_observations(data, led) == (data, [])           # left to the validator (value_mismatch)


def test_split_without_figures_and_the_observation_cap():
    from sre_agents.agents.metrics_analysis.p0 import split_observations
    led = _ledger_with({e: (0.5, 0.5) for e in IDS8})
    o = {**_obs(IDS8), "baseline_value": None, "incident_value": None}
    out, notes = split_observations({"observations": [o]}, led)
    assert [len(x["evidence_ids"]) for x in out["observations"]] == [5, 3] and notes
    full = {"observations": [{**_obs(IDS8[:1]), "id": f"o{k}"} for k in range(1, 25)] + [o]}
    assert split_observations(full, led) == (full, [])          # 26 observations would exceed the contract
