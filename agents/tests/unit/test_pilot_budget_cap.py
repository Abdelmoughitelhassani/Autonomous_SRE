"""Metrics v3.1 pilot: 0.5225 EUR is the ABSOLUTE cap, the 20 % safety reserve inside it.  Fake providers and temporary
ledgers only (no network, no key, no real ledger touched)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import sqlite3
import threading
from pathlib import Path

import pytest

from sre_agents.llm.base import ChatMessage, LLMError, LLMResponse, LLMUsage, ToolSpec
from sre_agents.llm.budget import BudgetedLLM, BudgetError, CampaignBudget
from sre_campaign.cli import open_budget, paths
from sre_campaign.plan import MIN_RESERVE_SHARE, load_manifest, load_pricing, plan

AGENTS = Path(__file__).resolve().parents[2]
EXP = AGENTS / "campaign" / "experiments"
EQ_LIVE = EXP / "manifest.dynamic-equal-budget-2026-12.json"
PILOT_V1 = EXP / "manifest.metrics-v31-pilot-2026-12.json"
PILOT = EXP / "manifest.metrics-v31-pilot-2026-12-r2.json"
ABSOLUTE_CAP_EUR = 0.5225
PILOT_V1_FILE_SHA = "f04203463ecc5e82b04b0e534c1977798253735085f9bcc8eaa6e3dd30a6a7ac"
PILOT_V1_APPROVAL_IF_ENABLED = "a02b47db694fc644489489bbb169e8deba40cf365b48b3384e72cb599835c553"
PILOT_FILE_SHA = "34921420c06344b2a3bae6a94e066cbc6d8cb4c314668995f02589e2b658fd46"
PILOT_APPROVAL_IF_ENABLED = "b7fa61d2115caa8b158713d850d4b78b3f7130efea424db5919325f00ca4cdb6"
# What the pilot may change with respect to Experiment 1 - nothing else (windows, model, prompts budget, pricing...)
ALLOWED_PILOT_CHANGES = {"campaign_id", "enabled", "purpose", "budget", "scenarios", "metrics_dynamic_profile"}


def pilot():
    m = load_manifest(PILOT)
    pricing, _ = load_pricing((PILOT.parent / m.pricing_file).resolve())
    return m, pricing


def guard_for(tmp: Path, m, pricing) -> CampaignBudget:
    return open_budget(m, pricing, tmp / "budget.sqlite3")


# --- the manifests ---------------------------------------------------------------------------------------------
def test_pilot_v1_is_kept_unchanged_disabled_and_superseded():
    """v1 (2026-12-03): its 20 % reserve was ABOVE the announced 0.5225 EUR (cap 0.6532): never to be run."""
    assert hashlib.sha256(PILOT_V1.read_bytes()).hexdigest() == PILOT_V1_FILE_SHA
    v1 = load_manifest(PILOT_V1)
    assert v1.enabled is False
    assert v1.model_copy(update={"enabled": True}).sha256() == PILOT_V1_APPROVAL_IF_ENABLED
    assert v1.budget.cap_eur > ABSOLUTE_CAP_EUR                     # the very reason it is superseded


def test_pilot_r2_is_disabled_with_its_recorded_approval_hash():
    assert hashlib.sha256(PILOT.read_bytes()).hexdigest() == PILOT_FILE_SHA
    m, _ = pilot()
    assert m.enabled is False
    assert m.model_copy(update={"enabled": True}).sha256() == PILOT_APPROVAL_IF_ENABLED


def test_pilot_r2_cap_is_absolute_with_the_reserve_inside():
    m, pricing = pilot()
    p = plan(m, pricing)
    assert m.budget.cap_eur == ABSOLUTE_CAP_EUR
    assert m.budget.internal_eur == pytest.approx(ABSOLUTE_CAP_EUR * (1 - MIN_RESERVE_SHARE))      # 0.418
    assert p["total"]["worst_case_eur"] <= m.budget.internal_eur < m.budget.cap_eur
    assert p["total"]["investigations"] == 11 and set(p["per_mode"]["D"]) and p["fits_internal_budget"]
    assert all(s.repetitions == {"A": 0, "B": 0, "C": 0, "D": 1, "E": 0} for s in m.scenarios)
    assert m.metrics_dynamic_profile == "v3.1"


def test_pilot_r2_differs_from_experiment_1_only_where_allowed():
    exp1, r2 = json.loads(EQ_LIVE.read_text()), json.loads(PILOT.read_text())
    changed = {k for k in exp1.keys() | r2.keys() if exp1.get(k) != r2.get(k)}
    assert changed <= ALLOWED_PILOT_CHANGES
    assert r2["metrics_dynamic_budget"] == exp1["metrics_dynamic_budget"] == exp1["metrics_budget"]
    for a, b in zip(exp1["scenarios"], r2["scenarios"], strict=True):         # same windows, labels, timeouts
        assert {k: v for k, v in a.items() if k != "repetitions"} == {k: v for k, v in b.items() if k != "repetitions"}
    m, _ = pilot()
    assert paths(m, PILOT, AGENTS / "eval-data")["ledger"] != paths(load_manifest(EQ_LIVE), EQ_LIVE,
                                                                  AGENTS / "eval-data")["ledger"]


@pytest.mark.parametrize("tamper", [
    lambda d: d["budget"].update(cap_eur=0.6532),
    lambda d: d["budget"].update(internal_eur=0.5),
    lambda d: d["metrics_dynamic_budget"].update(max_input_tokens=90_000),
    lambda d: d["scenarios"][0]["repetitions"].update(A=1),
    lambda d: d.update(enabled=True, purpose="approved with another text"),
])
def test_an_unauthorised_change_of_the_pilot_manifest_is_detected(tmp_path, tamper):
    d = json.loads(PILOT.read_text())
    tamper(d)
    copy = tmp_path / "experiments" / PILOT.name
    copy.parent.mkdir()
    copy.write_text(json.dumps(d, indent=1))
    (tmp_path / "pricing.gpt6-luna.json").write_bytes((PILOT.parent / d["pricing_file"]).read_bytes())
    try:
        m = load_manifest(copy)
    except ValueError:
        return                                                          # refused by the schema itself
    # neither the prepared (disabled) manifest nor the one an approval would name: an approval cannot match it
    assert m.sha256() not in (load_manifest(PILOT).sha256(), PILOT_APPROVAL_IF_ENABLED)


# --- the guard: reserve inside the cap -------------------------------------------------------------------------
def test_the_guard_refuses_a_budget_that_eats_into_the_reserve(tmp_path):
    m, pricing = pilot()
    kw = {"campaign_id": "t", "eur_per_usd": 1.0, "pricing": pricing, "model": m.provider.model,
          "manifest_sha256": "a" * 64}
    with pytest.raises(ValueError, match="safety reserve inside the cap"):
        CampaignBudget(tmp_path / "a.sqlite3", budget_eur=0.5225, cap_eur=0.5225, min_reserve_share=0.2, **kw)
    with pytest.raises(ValueError, match="safety reserve inside the cap"):
        CampaignBudget(tmp_path / "b.sqlite3", budget_eur=0.418001, cap_eur=0.5225, min_reserve_share=0.2, **kw)
    CampaignBudget(tmp_path / "c.sqlite3", budget_eur=0.418, cap_eur=0.5225, min_reserve_share=0.2, **kw)
    assert not (tmp_path / "a.sqlite3").exists() and not (tmp_path / "b.sqlite3").exists()   # nothing written
    g = guard_for(tmp_path, m, pricing)                       # the campaign path always applies the 20 % reserve
    assert g.summary()["budget_eur"] == 0.418 and g.summary()["cap_eur"] == ABSOLUTE_CAP_EUR


def test_the_experiment_1_configuration_still_opens_for_its_reconciliation(tmp_path):
    """The historical ledger must stay reconcilable: Experiment 1 (4 EUR inside 5 EUR) satisfies the reserve."""
    m = load_manifest(EQ_LIVE)
    pricing, _ = load_pricing((EQ_LIVE.parent / m.pricing_file).resolve())
    g = open_budget(m, pricing, tmp_path / "copy.sqlite3")                # a NEW temporary ledger, never the real one
    assert g.summary()["budget_eur"] == 4.0


# --- the guard under the pilot configuration: nothing above the cap can be admitted ----------------------------
class FakeProvider:
    """Answers at exactly the guaranteed bound (worst admissible billing), or as instructed."""

    name, model = "fake", "gpt-6-luna"

    def __init__(self, mode: str = "bound"):
        self.mode, self.sent = mode, 0

    async def chat(self, messages, tools, *, tool_choice, max_tokens, timeout_s, response_schema=None):
        self.sent += 1
        if self.mode == "timeout":
            raise TimeoutError()
        if self.mode == "server_error":
            raise LLMError("upstream 502", retryable=True, status_code=502)
        from sre_agents.llm.budget import bound_input_tokens
        inp = bound_input_tokens(messages, tools, response_schema)
        out = max_tokens * (3 if self.mode == "overrun" else 1)
        return LLMResponse(content="ok", tool_calls=(), usage=LLMUsage(inp, out), model="gpt-6-luna",
                           finish_reason="stop", request_id="r", service_tier="priority")

    async def aclose(self):
        return None


def _msgs(n: int) -> list[ChatMessage]:
    return [ChatMessage("system", "s" * 2000), ChatMessage("user", "u" * n)]


def _llm(g, inner, inv="i"):
    return BudgetedLLM(inner, g, agent="metrics_analysis", investigation_id=inv)


async def _spend_until_refused(g, inner, size=60_000, max_calls=500):
    refused = None
    for _ in range(max_calls):
        try:
            await _llm(g, inner).chat(_msgs(size), [ToolSpec("t", "d", {"type": "object"})], tool_choice="auto",
                                      max_tokens=2000, timeout_s=5)
        except BudgetError as exc:
            refused = exc
            break
    return refused


def test_worst_case_billing_never_admits_more_than_the_internal_budget(tmp_path):
    m, pricing = pilot()
    g = guard_for(tmp_path, m, pricing)
    inner = FakeProvider("bound")
    refused = asyncio.run(_spend_until_refused(g, inner))
    s = g.summary()
    assert refused is not None and s["halted"]
    assert s["committed_eur"] <= 0.418 <= ABSOLUTE_CAP_EUR                   # every request billed at its bound
    assert inner.sent == s["requests"]["settled"]                            # the refused one was never sent


def test_parallel_requests_cannot_overspend_the_pilot(tmp_path):
    m, pricing = pilot()
    g = guard_for(tmp_path, m, pricing)
    sent = []

    def worker(seed):
        rnd = random.Random(seed)
        inner = FakeProvider("bound")
        for _ in range(40):
            try:
                asyncio.run(_llm(g, inner, inv=f"i{seed}").chat(
                    _msgs(rnd.randint(1_000, 120_000)), [], tool_choice="auto", max_tokens=rnd.choice([500, 2000]),
                    timeout_s=5))
            except BudgetError:
                break
        sent.append(inner.sent)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    s = g.summary()
    assert s["committed_eur"] <= 0.418 and sum(sent) == s["requests"]["settled"]


def test_a_cost_above_its_reservation_is_recorded_and_blocks_at_once(tmp_path):
    m, pricing = pilot()
    g = guard_for(tmp_path, m, pricing)
    inner = FakeProvider("overrun")                                          # the provider bills 3x the output bound
    asyncio.run(_llm(g, inner).chat(_msgs(5_000), [], tool_choice="auto", max_tokens=2000, timeout_s=5))
    s = g.summary()
    assert s["halted"] and s["bound_violations"] == 1                       # recorded as billed, never truncated
    with sqlite3.connect(g.path) as c:
        actual, reserved = c.execute("SELECT actual_micro_eur, reserved_micro_eur FROM reservations").fetchone()
    assert actual > reserved
    with pytest.raises(BudgetError):
        asyncio.run(_llm(g, FakeProvider()).chat(_msgs(10), [], tool_choice="auto", max_tokens=100, timeout_s=5))
    assert s["committed_eur"] < ABSOLUTE_CAP_EUR


@pytest.mark.parametrize("mode", ["timeout", "server_error"])
def test_an_ambiguous_failure_stays_blocking_across_a_restart(tmp_path, mode):
    m, pricing = pilot()
    g = guard_for(tmp_path, m, pricing)
    with pytest.raises((asyncio.TimeoutError, LLMError)):
        asyncio.run(_llm(g, FakeProvider(mode)).chat(_msgs(10), [], tool_choice="auto", max_tokens=100, timeout_s=5))
    assert g.summary()["uncertain"] == 1 and g.blocked
    again = guard_for(tmp_path, m, pricing)                                  # a restart: same ledger, new session
    inner = FakeProvider()
    with pytest.raises(BudgetError):
        asyncio.run(_llm(again, inner).chat(_msgs(10), [], tool_choice="auto", max_tokens=100, timeout_s=5))
    assert inner.sent == 0 and again.summary()["uncertain"] == 1             # never released automatically


def test_a_request_that_cannot_be_fully_financed_is_refused_before_sending(tmp_path):
    from sre_agents.llm.budget import bound_input_tokens
    m, pricing = pilot()
    g = guard_for(tmp_path, m, pricing)
    inner = FakeProvider()
    msgs = _msgs(400_000)
    need = g.reservation_micro_eur(m.provider.model, bound_input_tokens(msgs, [], None), 2000)
    while True:
        remaining, before = g.remaining_micro_eur(), inner.sent
        try:
            asyncio.run(_llm(g, inner).chat(msgs, [], tool_choice="auto", max_tokens=2000, timeout_s=5))
        except BudgetError:
            break
        assert remaining >= need                                       # admitted only when fully financed
    assert remaining < need and inner.sent == before                   # refused BEFORE sending, never shrunk
    assert g.summary()["committed_eur"] <= 0.418


# --- the v3.1 repair runs (and is priced) at the repair budget ----------------------------------------------------
def test_the_planner_prices_the_v31_second_attempt_as_a_repair():
    from sre_agents.agents.logs_analysis.runner import repair_budget
    m, pricing = pilot()
    d = plan(m, pricing)["per_mode"]["D"]
    b, r = m.metrics_dynamic_budget, repair_budget(m.metrics_dynamic_budget)
    assert d["llm_calls"] == b.max_llm_calls + r.max_llm_calls == 8 + 4
    v3 = m.model_copy(update={"metrics_dynamic_profile": "v3"})
    assert plan(v3, pricing)["per_mode"]["D"]["llm_calls"] == 16           # v3: two full attempts, unchanged


def test_the_agent_repairs_under_the_repair_budget():
    from sre_agents.agents.logs_analysis.runner import repair_budget
    from sre_agents.agents.metrics_analysis import MetricsAnalysisAgent
    m, _ = pilot()
    seen = {}

    class Rt:
        async def resume(self, spec, previous, feedback, *, ctx, budget=None):
            seen["budget"] = budget
            return previous

    agent = MetricsAnalysisAgent(Rt(), m.metrics_dynamic_budget, profile="v3.1")
    from sre_agents.contracts.agent import AgentResult
    prev = AgentResult(agent="metrics_analysis", agent_version="0.3.1", prompt_version="x", status="completed",
                       stop_reason="submitted", usage={}, provider="p", model="m")
    asyncio.run(agent.repair(prev, ["fix"], ctx=None))
    assert seen["budget"] == repair_budget(m.metrics_dynamic_budget)
    assert seen["budget"].max_input_tokens == 30_000 and seen["budget"].max_llm_calls == 4
