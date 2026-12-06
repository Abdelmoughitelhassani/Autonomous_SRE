"""Regression replay of the Metrics v3.1 r2 pilot (72 real calls, 11 windows) - offline, no provider, no network.

* baseline: the v3.1 harness fed the recorded answers reproduces the pilot EXACTLY (transcripts, findings, validation,
  statuses, usage) - which also proves the replay itself is faithful;
* candidate (v3.2): the same answers never produce a policy abort or a technical failure; no root cause becomes
  verified that the baseline did not verify; every cited evidence id was obtained by the agent in the replay; budgets
  hold; the pilot records are never modified.

What this does NOT show: how a model would answer under the v3.2 prompt (it never saw it).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from pathlib import Path

import pytest
import structlog

from sre_agents.runtime.runtime import FINAL_CALL_OVERSHOOT
from sre_eval.replay_pilot import Recording, denial_kind, replay

ROOT = Path(__file__).resolve().parents[2]
RECORDS = ROOT / "eval-data/campaigns/dynamic-compare-2026-12/llm/metrics-v31-pilot-2026-12-r2/records"
DET2 = ROOT / "eval-data/campaigns/dynamic-agents-upgrade/pilot-launch-preflight/det2_code_levels.json"
FILES = sorted(RECORDS.glob("W*-D-r1.json")) if RECORDS.is_dir() else []
pytestmark = pytest.mark.skipif(len(FILES) != 11 or not DET2.is_file(), reason="pilot records not available here")


@pytest.fixture(scope="module")
def replays():
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in FILES}
    det2 = json.loads(DET2.read_text())
    out = {}
    for p in FILES:
        r = Recording(p)
        out[r.rec["window_id"]] = (r, {prof: asyncio.run(replay(r, prof, det2.get(r.rec["window_id"])))
                                       for prof in ("v3.1", "v3.2")})
    after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in FILES}
    structlog.reset_defaults()
    assert before == after                                          # the pilot records are only read
    return out


def test_the_recording_holds_the_72_calls(replays):
    assert sum(len(r.answers) for r, _ in replays.values()) == 72


def test_baseline_replay_reproduces_the_pilot_exactly(replays):
    for wid, (rec, rp) in replays.items():
        base, orig = rp["v3.1"]["agents"]["metrics_dynamic"], rec.agent
        assert (base["outcome"], base["status"]) == (orig["outcome"], orig["status"]), wid
        assert base["findings"] == orig["findings"], wid
        assert base["validation"] == orig["validation"], wid
        assert [r["transcript"] for r in base["runs"]] == [r["transcript"] for r in orig["runs"]], wid
        assert [r["usage"]["input_tokens"] for r in base["runs"]] == [r["usage"]["input_tokens"] for r in orig["runs"]]
        assert rp["v3.1"]["replay"]["answers_used"] == len(rec.answers), wid


def test_candidate_has_no_policy_abort_and_no_technical_failure(replays):
    for wid, (_, rp) in replays.items():
        a = rp["v3.2"]["agents"]["metrics_dynamic"]
        assert a["findings"] is not None and a["outcome"] in (
            "validated", "validated_with_warnings", "inconclusive_fallback"), wid
        assert all(r["status"] != "aborted_policy" for r in a["runs"]), wid
        assert rp["v3.2"]["replay"]["tool_calls_without_recording"] == [], wid


def test_candidate_never_verifies_more_than_the_baseline_and_fallbacks_assert_nothing(replays):
    for wid, (_, rp) in replays.items():
        c = rp["v3.2"]["agents"]["metrics_dynamic"]["findings"]
        b = rp["v3.1"]["agents"]["metrics_dynamic"]["findings"]
        if c["verified_root_cause"] is not None:
            assert b is not None and b["verified_root_cause"] == c["verified_root_cause"], wid
        if b is not None and c["hypotheses"] and b["hypotheses"]:
            assert c["hypotheses"][0]["confidence"] <= b["hypotheses"][0]["confidence"], wid
        if rp["v3.2"]["agents"]["metrics_dynamic"]["outcome"] == "inconclusive_fallback":
            assert c["incident_detected"] == "uncertain" and c["hypotheses"] == [] and c["rca_status"] == "none"


def test_candidate_cites_only_evidence_the_agent_obtained_with_copied_values(replays):
    for wid, (_, rp) in replays.items():
        out = rp["v3.2"]
        obtained = {e["evidence_id"]: e for e in out["evidence"]
                    if any(p["agent"] == "metrics_analysis" for p in e.get("provenance") or [])}
        f = out["agents"]["metrics_dynamic"]["findings"]
        for o in f["observations"]:
            for eid in o["evidence_ids"]:
                assert eid in obtained, (wid, eid)
        if out["agents"]["metrics_dynamic"]["outcome"] == "inconclusive_fallback":
            for o in f["observations"]:
                series = obtained[o["evidence_ids"][0]]["series"]
                assert any(s["incident_mean"] == o["incident_value"] and s["baseline_mean"] == o["baseline_value"]
                           for s in series), wid


def test_candidate_respects_every_run_budget_and_uses_at_most_the_recorded_calls(replays):
    for wid, (rec, rp) in replays.items():
        b = rec.budget
        runs = rp["v3.2"]["agents"]["metrics_dynamic"]["runs"]
        for i, r in enumerate(runs):
            limit_calls = b.max_llm_calls if i == 0 else max(3, int(b.max_llm_calls * 0.5))
            limit_in = b.max_input_tokens if i == 0 else max(1_000, int(b.max_input_tokens * 0.5))
            assert r["usage"]["llm_calls"] <= limit_calls, wid
            assert r["usage"]["input_tokens"] <= limit_in * (1 + FINAL_CALL_OVERSHOOT), wid
        assert rp["v3.2"]["replay"]["answers_used"] <= len(rec.answers), wid


def test_recorded_refusals_are_classified_by_their_guard_rule():
    assert denial_kind("query could not be parsed: bad_data: 1:7: parse error") == "syntax"
    assert denial_kind("metric 'container_cpu_usage_seconds_total' is not in the catalogue allowlist") == \
        "unknown_metric"
    assert denial_kind("metric 'fault_injection_active' is not allowed") == "security"
    assert denial_kind("selecting job='incident-simulator' is not allowed") == "security"
    assert denial_kind("time modifiers (offset, @) are not allowed: use the tool's period arguments") == "limit"
