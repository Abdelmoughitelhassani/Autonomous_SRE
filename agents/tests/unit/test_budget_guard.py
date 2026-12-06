"""The campaign budget guard (``sre_agents/llm/budget.py``) - mocked provider responses only, never OpenAI.

The real ``OpenAICompatProvider`` runs on ``httpx.MockTransport``: its request building, error mapping and usage
parsing are exercised, and no request can leave the process.
"""

from __future__ import annotations

import asyncio
import json
import threading
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from pydantic import SecretStr

from sre_agents.agents.metrics_analysis import MetricsAnalysisAgent
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.base import ChatMessage, LLMError
from sre_agents.llm.budget import (
    MICRO, BudgetBlocked, BudgetConfigMismatch, BudgetedLLM, BudgetExhausted, CampaignBudget, CampaignHalted,
    InvestigationCapReached, ModelPrice, PricingTable, UnknownModelPricing,
)
from sre_agents.llm.openai_compat import OpenAICompatProvider
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.prometheus.tools import build_registry
from sre_agents.workflow.graph import run_investigation
from tests.fakes import make_ctx, window
from tests.unit.test_workflow import POOL_INCIDENT, platform

MODEL = "gpt-4.1-mini"
PRICING = PricingTable([ModelPrice(MODEL, 0.40, 1.60)])
FAKE_KEY = "sk-test-NOT-A-REAL-KEY-0123456789abcdef"
MSGS = [ChatMessage("system", "s" * 350), ChatMessage("user", "u" * 350)]       # ~200 tokens


def budget(tmp_path, eur: float = 1.0, **kw) -> CampaignBudget:
    return CampaignBudget(tmp_path / "budget.sqlite3", campaign_id="test-campaign", budget_eur=eur, eur_per_usd=1.0,
                          pricing=kw.pop("pricing", PRICING), **kw)


def ok_body(prompt: int = 1000, completion: int = 200, *, usage: bool = True, model: str = MODEL) -> dict:
    body = {"model": model, "choices": [{"message": {"role": "assistant", "content": "done"},
                                         "finish_reason": "stop"}]}
    if usage:
        body["usage"] = {"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": prompt + completion}
    return body


class Mock:
    """A mocked OpenAI endpoint: counts requests, answers with ``reply(request)``."""

    def __init__(self, reply):
        self.reply, self.calls = reply, 0

    async def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        out = self.reply(request)
        if asyncio.iscoroutine(out):
            out = await out
        return out

    def provider(self, model: str = MODEL) -> OpenAICompatProvider:
        return OpenAICompatProvider("https://api.openai.com/v1", SecretStr(FAKE_KEY), model,
                                    transport=httpx.MockTransport(self.handler))


def ok(**kw):
    return lambda req: httpx.Response(200, json=ok_body(**kw), headers={"x-request-id": "req_test_123"})


async def call(llm: BudgetedLLM, max_tokens: int = 500):
    return await llm.chat(MSGS, [], tool_choice="auto", max_tokens=max_tokens, timeout_s=5)


def rows(b: CampaignBudget, iid: str = "inv-1") -> list[dict]:
    return b.investigation_rows(iid)


# --- reservation and settlement ---------------------------------------------------------------------------------------
async def test_the_worst_case_is_reserved_before_the_request_is_sent(tmp_path):
    b = budget(tmp_path)
    seen = {}

    def reply(req):
        seen.update(b.summary()["requests"])            # the ledger, at the moment the request goes out
        return ok()(req)
    llm = BudgetedLLM(Mock(reply).provider(), b, agent="metrics_analysis", investigation_id="inv-1")
    await call(llm, max_tokens=500)
    # hardening 2026-12-03: the request is marked "sending" (write-ahead) before it leaves; it was "reserved" before
    assert seen == {"sending": 1}
    r = rows(b)[0]
    assert r["status"] == "settled" and r["max_output_tokens"] == 500 and r["est_input_tokens"] > 0
    # reservation = GUARANTEED bound (prompt bytes + framing) + max_tokens of output, x2 premium tier (hardening
    # 2026-12-03; it was the estimate x 1.25 at standard prices); the estimate is kept for the investigation cap
    assert r["bound_input_tokens"] >= r["est_input_tokens"]
    assert r["reserved_micro_eur"] == PRICING.price(MODEL).micro_eur(r["bound_input_tokens"], 500, 1.0, 2.0)
    assert r["expected_micro_eur"] == PRICING.price(MODEL).micro_eur(r["est_input_tokens"], 500, 1.0)


async def test_settlement_uses_the_reported_usage_and_records_the_provider_proof(tmp_path):
    b = budget(tmp_path)
    llm = BudgetedLLM(Mock(ok(prompt=1000, completion=200, model="gpt-4.1-mini-2025-04-14")).provider(), b,
                      agent="metrics_analysis", investigation_id="inv-1")
    await call(llm)
    r = rows(b)[0]
    assert (r["input_tokens"], r["output_tokens"]) == (1000, 200)
    assert r["actual_micro_eur"] == 1000 * 0.40 + 200 * 1.60 == 720          # micro-EUR at 1 EUR per USD
    assert r["request_id"] == "req_test_123" and r["response_model"] == "gpt-4.1-mini-2025-04-14"
    assert r["flags"] == "" and r["provider_reported_cost"] is None           # chat completions report no cost
    assert b.summary()["settled_eur"] == 720 / MICRO


async def test_missing_usage_is_never_free(tmp_path):
    b = budget(tmp_path)
    llm = BudgetedLLM(Mock(ok(usage=False)).provider(), b, agent="logs_analysis", investigation_id="inv-1")
    resp = await call(llm)
    assert resp.usage.reported is False
    r = rows(b)[0]
    assert r["status"] == "settled" and r["flags"] == "usage_missing"
    assert r["actual_micro_eur"] == r["reserved_micro_eur"] > 0


async def test_a_response_from_another_model_is_charged_at_least_the_reservation(tmp_path):
    b = budget(tmp_path)
    llm = BudgetedLLM(Mock(ok(prompt=10, completion=1, model="gpt-4.1")).provider(), b, agent="a",
                      investigation_id="inv-1")
    await call(llm)
    r = rows(b)[0]
    assert r["flags"] == "model_mismatch" and r["actual_micro_eur"] == r["reserved_micro_eur"]


# --- refusal ----------------------------------------------------------------------------------------------------------
async def test_insufficient_budget_refuses_without_sending_and_halts_the_campaign(tmp_path):
    b = budget(tmp_path, eur=0.0005)                     # 500 micro-EUR < the worst case of one request
    mock = Mock(ok())
    llm = BudgetedLLM(mock.provider(), b, agent="metrics_analysis", investigation_id="inv-1")
    with pytest.raises(BudgetExhausted) as e:
        await call(llm, max_tokens=500)
    assert e.value.retryable is False and mock.calls == 0
    s = b.summary()
    assert s["halted"] and s["requests"] == {} and b.blocked
    with pytest.raises(CampaignHalted):                  # nothing fits any more, not even a tiny request
        await call(llm, max_tokens=1)
    assert mock.calls == 0


async def test_an_investigation_cap_stops_that_investigation_only(tmp_path):
    b = budget(tmp_path)
    mock = Mock(ok())
    capped = BudgetedLLM(mock.provider(), b, agent="metrics_analysis", investigation_id="inv-1",
                         investigation_cap_eur=0.0005)
    with pytest.raises(InvestigationCapReached):
        await call(capped)
    assert not b.summary()["halted"]
    await call(BudgetedLLM(mock.provider(), b, agent="metrics_analysis", investigation_id="inv-2"))
    assert mock.calls == 1


def test_unknown_models_and_unverified_prices_are_refused(tmp_path):
    b = budget(tmp_path)
    with pytest.raises(UnknownModelPricing):
        BudgetedLLM(Mock(ok()).provider(model="gpt-unknown"), b, agent="a", investigation_id="i")
    with pytest.raises(UnknownModelPricing):
        b.reserve(agent="a", investigation_id="i", model="gpt-unknown", est_input_tokens=1, max_output_tokens=1)
    with pytest.raises(ValueError, match="not marked verified"):
        PricingTable.from_json({"models": {MODEL: {"input_usd_per_mtok": 0.4, "output_usd_per_mtok": 1.6}}})
    with pytest.raises(ValueError, match="> 0"):
        ModelPrice(MODEL, 0.0, 1.6)                        # a free model is not a price


# --- uncertain billing ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("reply,expected", [
    (lambda req: (_ for _ in ()).throw(httpx.ReadTimeout("t", request=req)), "uncertain"),     # sent, no answer
    (lambda req: httpx.Response(503, json={"error": {"message": "overloaded"}}), "uncertain"),  # server error
    (lambda req: httpx.Response(200, json={"no": "choices"}), "uncertain"),                   # malformed answer
    (lambda req: (_ for _ in ()).throw(httpx.ConnectError("refused", request=req)), "released"),   # never sent
    (lambda req: httpx.Response(429, json={"error": {"message": "slow down"}}), "released"),  # rejected
    (lambda req: httpx.Response(401, json={"error": {"message": "bad key"}}), "released"),
])
async def test_failures_are_released_only_when_certainly_not_billed(tmp_path, reply, expected):
    b = budget(tmp_path)
    mock = Mock(reply)
    llm = BudgetedLLM(mock.provider(), b, agent="a", investigation_id="inv-1")
    with pytest.raises(LLMError):
        await call(llm)
    assert rows(b)[0]["status"] == expected
    if expected == "uncertain":
        with pytest.raises(BudgetBlocked):              # nothing more until an operator reconciles it
            await call(llm)
        assert mock.calls == 1 and b.blocked


async def test_an_uncertain_request_is_never_retried_by_the_runtime(tmp_path):
    """The runtime retries timeouts; with the guard, the possibly billed request is NOT sent again."""
    b = budget(tmp_path)
    mock = Mock(lambda req: (_ for _ in ()).throw(httpx.ReadTimeout("t", request=req)))
    llm = BudgetedLLM(mock.provider(), b, agent="metrics_analysis", investigation_id="inv-1")
    w = window()
    ctx = make_ctx(platform(POOL_INCIDENT), w)
    agent = MetricsAnalysisAgent(AgentRuntime(llm, build_registry()), Budget(max_llm_retries=2))
    state = await run_investigation(agent, ctx, "0" * 32, IncidentInput(title="checkout failing"), w)
    assert mock.calls == 1
    run = state["agent_runs"][-1]
    assert run.status == "failed" and "uncertain billing status" in (run.error or "")   # the guard stopped the retry
    assert [r["status"] for r in rows(b)] == ["uncertain"] and b.blocked


async def test_a_cancelled_request_is_uncertain(tmp_path):
    b = budget(tmp_path)

    async def slow(req):
        await asyncio.sleep(5)
        return ok()(req)
    llm = BudgetedLLM(Mock(slow).provider(), b, agent="a", investigation_id="inv-1")
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(call(llm), timeout=0.2)          # e.g. the runtime's or the campaign's timeout
    assert rows(b)[0]["status"] == "uncertain" and b.blocked


async def test_an_uncertain_request_is_reconciled_by_an_audited_operator_procedure(tmp_path):
    b = budget(tmp_path)
    llm = BudgetedLLM(Mock(lambda req: httpx.Response(500, json={})).provider(), b, agent="a", investigation_id="inv-1")
    with pytest.raises(LLMError):
        await call(llm)
    rid = rows(b)[0]["id"]
    with pytest.raises(ValueError, match="operator name and a note"):
        b.resolve_uncertain(rid, operator=" ", input_tokens=None, output_tokens=None, note="x")
    charged = b.resolve_uncertain(rid, operator="ops", input_tokens=None, output_tokens=None,
                                  note="usage dashboard shows nothing; charged at reservation")
    r = rows(b)[0]
    assert charged == r["reserved_micro_eur"] and r["status"] == "settled" and "reconciled" in r["flags"]
    assert r["note"].startswith("ops:") and not b.blocked
    with pytest.raises(ValueError):
        b.resolve_uncertain(rid, operator="ops", input_tokens=1, output_tokens=1, note="twice")


# --- concurrency, sharing, persistence --------------------------------------------------------------------------------
def test_parallel_reservations_never_overspend(tmp_path):
    """Two guard instances on one ledger (= two processes) and 12 threads: exactly what fits is granted."""
    one = PRICING.price(MODEL).micro_eur(1000, 500, 1.0, 2.0)          # 2400 micro-EUR per reservation (x2 tier)
    a = budget(tmp_path, eur=(5 * one + one // 2) / MICRO)               # room for exactly 5
    b2 = CampaignBudget(tmp_path / "budget.sqlite3", campaign_id="test-campaign",
                        budget_eur=(5 * one + one // 2) / MICRO, eur_per_usd=1.0, pricing=PRICING)
    granted, refused = [], []
    lock = threading.Lock()

    def worker(i):
        g = (a, b2)[i % 2]
        try:
            r = g.reserve(agent=f"agent{i % 3}", investigation_id=f"inv-{i}", model=MODEL, est_input_tokens=1000,
                          max_output_tokens=500)
            with lock:
                granted.append(r)
        except (BudgetExhausted, CampaignHalted):
            with lock:
                refused.append(i)

    with ThreadPoolExecutor(max_workers=12) as ex:
        list(ex.map(worker, range(12)))
    assert len(granted) == 5 and len(refused) == 7
    assert a.summary()["committed_eur"] * MICRO <= 5 * one + one // 2


async def test_metrics_and_logs_share_one_campaign_budget(tmp_path):
    b = budget(tmp_path)
    mock = Mock(ok(prompt=1000, completion=200))
    m = BudgetedLLM(mock.provider(), b, agent="metrics_analysis", investigation_id="inv-1/metrics_analysis")
    lg = BudgetedLLM(mock.provider(), b, agent="logs_analysis", investigation_id="inv-1/logs_analysis")
    await asyncio.gather(*(call(x) for x in (m, lg, m, lg)))
    s = b.summary()
    assert s["requests"] == {"settled": 4} and s["settled_eur"] == 4 * 720 / MICRO
    assert {r["agent"] for r in rows(b, "inv-1/metrics_analysis") + rows(b, "inv-1/logs_analysis")} == \
        {"metrics_analysis", "logs_analysis"}


async def test_spending_survives_a_restart_and_the_budget_cannot_be_reset(tmp_path):
    b = budget(tmp_path)
    await call(BudgetedLLM(Mock(ok()).provider(), b, agent="a", investigation_id="inv-1"))
    before = b.summary()
    again = budget(tmp_path)                                      # a new process opens the same ledger
    assert again.summary() == before and again.summary()["settled_eur"] > 0
    for kw in ({"eur": 5.0}, {"pricing": PricingTable([ModelPrice(MODEL, 0.01, 0.01)])}):
        with pytest.raises(BudgetConfigMismatch):
            budget(tmp_path, **kw)                                # no silent reset nor raise of the budget
    with pytest.raises(BudgetConfigMismatch):
        CampaignBudget(tmp_path / "budget.sqlite3", campaign_id="other", budget_eur=1.0, eur_per_usd=1.0,
                       pricing=PRICING)


def test_a_halt_survives_a_restart(tmp_path):
    b = budget(tmp_path, eur=0.0005)
    with pytest.raises(BudgetExhausted):
        b.reserve(agent="a", investigation_id="i", model=MODEL, est_input_tokens=1000, max_output_tokens=500)
    assert budget(tmp_path, eur=0.0005).summary()["halted"] is True


async def test_the_ledger_never_holds_the_key_or_a_prompt(tmp_path):
    b = budget(tmp_path)
    await call(BudgetedLLM(Mock(ok()).provider(), b, agent="a", investigation_id="inv-1"))
    raw = (tmp_path / "budget.sqlite3").read_bytes()
    for secret in (FAKE_KEY.encode(), b"Authorization", b"Bearer", b"s" * 50):
        assert secret not in raw
    assert json.dumps(b.summary())                                # the summary is plain data
