"""Pre-campaign hardening of the spending guard (2026-12-03): F1 strict internal budget, F2 mandatory reconciliation
after a crash, F3 token projection, ledger binding.  Fakes and mocked HTTP only - no request can leave the process.
"""

from __future__ import annotations

import json
import os
import random
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from sre_agents.agents.metrics_analysis import MetricsAgentInput, build_spec
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.base import ChatMessage, LLMResponse, ToolSpec
from sre_agents.llm.budget import (
    MICRO,
    PREMIUM_TIER_FACTOR,
    SCHEMA_VERSION,
    BudgetBlocked,
    BudgetConfigMismatch,
    BudgetedLLM,
    BudgetError,
    BudgetExhausted,
    CampaignBudget,
    CampaignHalted,
    ModelPrice,
    PricingTable,
    UnknownModelPricing,
    bound_input_tokens,
    read_ledger,
)
from sre_agents.llm.openai_compat import OpenAICompatProvider
from sre_agents.llm.scripted import ScriptedLLM, tool_call
from sre_agents.runtime.runtime import FINAL_CALL_OVERSHOOT, AgentRuntime
from sre_agents.tools.prometheus.tools import build_registry
from tests.fakes import FakePrometheus, make_ctx, window

MODEL = "gpt-6-luna"
PRICING = PricingTable([ModelPrice(MODEL, 0.25, 0.50)])
SHA = "a" * 64
FAKE_KEY = "sk-test-NOT-A-REAL-KEY-0123456789abcdef"
AGENTS = Path(__file__).resolve().parents[2]
DONE = {"status": "no_anomaly", "summary": "nothing deviates from the baseline"}


def guard(path: Path, eur: float = 1.0, **kw) -> CampaignBudget:
    kw = {"campaign_id": "hardening", "eur_per_usd": 1.0, "pricing": PRICING, "manifest_sha256": SHA, "model": MODEL,
          "cap_eur": max(eur, 5.0 * eur / 4.0), **kw}
    return CampaignBudget(path, budget_eur=eur, **kw)


def committed(b: CampaignBudget) -> int:
    return round(b.summary()["committed_eur"] * MICRO)


def luna(reply) -> OpenAICompatProvider:
    return OpenAICompatProvider("https://api.openai.com/v1", SecretStr(FAKE_KEY), MODEL, temperature=None,
                                reasoning_effort="none", max_tokens_param="max_completion_tokens",
                                service_tier="default", transport=httpx.MockTransport(reply))


def completion(prompt: int, completion_tokens: int, *, reasoning: int = 0, tier: str = "default",
               model: str = MODEL) -> dict:
    return {"model": model, "service_tier": tier,
            "choices": [{"message": {"role": "assistant", "content": "done"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": prompt, "completion_tokens": completion_tokens,
                      "completion_tokens_details": {"reasoning_tokens": reasoning}}}


MSGS = [ChatMessage("system", "s" * 3500), ChatMessage("user", "u" * 3500)]


# ======================================================================================================================
# F1 - the internal budget is a strict limit
# ======================================================================================================================
def test_the_reservation_is_a_guaranteed_bound_not_an_estimate(tmp_path):
    b = guard(tmp_path / "l.sqlite3")
    tools = [ToolSpec("t", "d" * 200, {"type": "object", "properties": {"x": {"type": "string"}}})]
    est = b.estimate_input_tokens(MSGS, tools)
    bound = bound_input_tokens(MSGS, tools)
    body = json.dumps({"messages": [m.as_openai() for m in MSGS], "tools": [t.as_openai() for t in tools]})
    assert bound >= len(body.encode()) and bound > est          # bytes >= tokens (byte-level BPE), never chars / 3.5
    r = b.reserve(agent="a", investigation_id="i", model=MODEL, est_input_tokens=est, bound_input_tokens=bound,
                  max_output_tokens=2000)
    # bound x the highest input rate + max output, x2 premium tier: the whole worst case is covered
    assert r.reserved_micro_eur == PRICING.price(MODEL).micro_eur(bound, 2000, 1.0, PREMIUM_TIER_FACTOR)


async def test_a_response_far_longer_than_estimated_stays_inside_its_reservation(tmp_path):
    """The provider bills 3x the estimated prompt and the full max_completion_tokens (reasoning included)."""
    b = guard(tmp_path / "l.sqlite3")
    est = b.estimate_input_tokens(MSGS, [])
    llm = BudgetedLLM(luna(lambda req: httpx.Response(200, json=completion(3 * est, 2000, reasoning=1500))), b,
                      agent="metrics_analysis", investigation_id="i")
    resp = await llm.chat(MSGS, [], tool_choice="auto", max_tokens=2000, timeout_s=5)
    r = b.investigation_rows("i")[0]
    assert resp.usage.output_tokens == 2000 and r["output_tokens"] == 2000       # reasoning is billed as output
    assert r["input_tokens"] == 3 * est > r["est_input_tokens"]
    assert r["actual_micro_eur"] <= r["reserved_micro_eur"] and "bound_violated" not in r["flags"]
    assert not b.summary()["halted"]


async def test_a_premium_response_at_full_usage_exactly_fits_its_reservation(tmp_path):
    """Worst case of the worst case: premium tier, prompt = its bound, output = max_completion_tokens."""
    probe = guard(tmp_path / "probe.sqlite3")
    bound = bound_input_tokens(MSGS, [])
    need = probe.reservation_micro_eur(MODEL, bound, 2000)
    b = guard(tmp_path / "l.sqlite3", eur=need / MICRO)                      # room for exactly this request
    llm = BudgetedLLM(luna(lambda req: httpx.Response(200, json=completion(bound, 2000, tier="priority"))), b,
                      agent="a", investigation_id="i")
    await llm.chat(MSGS, [], tool_choice="auto", max_tokens=2000, timeout_s=5)
    r = b.investigation_rows("i")[0]
    assert r["actual_micro_eur"] == r["reserved_micro_eur"] == need and "service_tier_priority" in r["flags"]
    assert committed(b) == need <= round(b.summary()["budget_eur"] * MICRO)


async def test_a_request_that_would_cross_the_budget_is_refused_before_sending(tmp_path):
    probe = guard(tmp_path / "probe.sqlite3")
    need = probe.reservation_micro_eur(MODEL, bound_input_tokens(MSGS, []), 500)
    calls = []

    def reply(req):
        calls.append(req)
        return httpx.Response(200, json=completion(10, 5))
    b = guard(tmp_path / "l.sqlite3", eur=(need - 1) / MICRO)                # one micro-euro short
    with pytest.raises(BudgetExhausted):
        await BudgetedLLM(luna(reply), b, agent="a", investigation_id="i").chat(
            MSGS, [], tool_choice="auto", max_tokens=500, timeout_s=5)
    assert calls == [] and b.summary()["requests"] == {} and b.summary()["halted"]
    exact = guard(tmp_path / "exact.sqlite3", eur=need / MICRO)              # exactly enough: granted
    await BudgetedLLM(luna(reply), exact, agent="a", investigation_id="i").chat(
        MSGS, [], tool_choice="auto", max_tokens=500, timeout_s=5)
    assert len(calls) == 1 and committed(exact) <= need


async def test_a_bound_violation_is_recorded_as_billed_halts_and_trips_the_cap(tmp_path):
    """If a provider ever billed beyond the guaranteed bound, the truth is recorded, flagged, and nothing more runs."""
    b = guard(tmp_path / "l.sqlite3", eur=0.004, cap_eur=0.005)
    llm = BudgetedLLM(luna(lambda req: httpx.Response(200, json=completion(40_000, 100))), b, agent="a",
                      investigation_id="i")
    await llm.chat([ChatMessage("user", "hi")], [], tool_choice="auto", max_tokens=100, timeout_s=5)
    r = b.investigation_rows("i")[0]
    s = b.summary()
    assert "bound_violated" in r["flags"] and r["actual_micro_eur"] == 10_050 > r["reserved_micro_eur"]
    assert s["halted"] and s["bound_violations"] == 1
    assert s["halted_reason"].startswith("request ") or "CAP" in s["halted_reason"]
    audit = [e["detail"] for e in b.audit_log() if e["event"] == "campaign_halted"]
    assert any("guaranteed bound" in d for d in audit) and any("AUTHORISED CAP EXCEEDED" in d for d in audit)
    with pytest.raises(CampaignHalted):
        await llm.chat([ChatMessage("user", "hi")], [], tool_choice="auto", max_tokens=1, timeout_s=5)


def test_the_authorised_cap_is_a_separate_frozen_limit(tmp_path):
    with pytest.raises(ValueError, match="cap cannot be below"):
        guard(tmp_path / "a.sqlite3", eur=4.0, cap_eur=3.0)
    b = guard(tmp_path / "b.sqlite3", eur=4.0, cap_eur=5.0)
    assert b.summary()["cap_eur"] == 5.0 and b.summary()["budget_eur"] == 4.0
    with pytest.raises(BudgetConfigMismatch, match="cap_micro_eur"):
        guard(tmp_path / "b.sqlite3", eur=4.0, cap_eur=10.0)                 # the cap cannot be raised either


def test_failed_cancelled_and_uncertain_requests_are_counted_conservatively(tmp_path):
    b = guard(tmp_path / "l.sqlite3", eur=0.01)
    r1 = b.reserve(agent="a", investigation_id="i", model=MODEL, est_input_tokens=100, max_output_tokens=100)
    b.mark_sending(r1)
    b.release(r1, "HTTP 429: not billed")                                    # certainly not billed -> 0
    r2 = b.reserve(agent="a", investigation_id="i", model=MODEL, est_input_tokens=100, max_output_tokens=100)
    b.mark_sending(r2)
    b.mark_uncertain(r2, "timeout")                                          # may be billed -> full reservation
    assert committed(b) == r2.reserved_micro_eur and b.blocked
    with pytest.raises(BudgetBlocked):
        b.reserve(agent="a", investigation_id="i", model=MODEL, est_input_tokens=1, max_output_tokens=1)
    with pytest.raises(ValueError):
        b.release(r2, "later")                                               # an uncertain request is never released
    assert b.resolve_uncertain(r2.id, operator="ops", input_tokens=None, output_tokens=None,
                               note="no usage record found") == r2.reserved_micro_eur
    assert not b.blocked and committed(b) == r2.reserved_micro_eur


@pytest.mark.parametrize("seed", range(6))
def test_no_random_sequence_of_operations_exceeds_the_internal_budget(tmp_path, seed):
    """Property: reserve / send / settle (any usage within the bound, any tier) / release / uncertain / reconcile,
    from 4 concurrent threads on 4 guard instances: committed never exceeds the budget, at any observed moment."""
    budget_micro = 50_000
    path = tmp_path / "l.sqlite3"
    guards = [guard(path, eur=budget_micro / MICRO) for _ in range(4)]
    seen: list[int] = []
    errors: list[Exception] = []

    def worker(i: int) -> None:
        rnd = random.Random(seed * 100 + i)
        g = guards[i]
        try:
            for _ in range(60):
                bound, out = rnd.randint(1, 20_000), rnd.randint(1, 3_000)
                try:
                    r = g.reserve(agent=f"a{i}", investigation_id=f"i{i}", model=MODEL,
                                  est_input_tokens=rnd.randint(0, bound), bound_input_tokens=bound,
                                  max_output_tokens=out)
                except (BudgetExhausted, CampaignHalted, BudgetBlocked):
                    seen.append(committed(g))
                    continue
                seen.append(committed(g))
                g.mark_sending(r)
                fate = rnd.random()
                if fate < 0.6:
                    g.settle(r, input_tokens=rnd.randint(0, bound), output_tokens=rnd.randint(0, out),
                             usage_reported=rnd.random() > 0.1, response_model=MODEL,
                             service_tier=rnd.choice(["default", "priority", None]))
                elif fate < 0.8:
                    g.release(r, "4xx")
                else:
                    g.mark_uncertain(r, "timeout")
                    known = rnd.random() < 0.5
                    g.resolve_uncertain(r.id, operator="ops", input_tokens=rnd.randint(0, bound) if known else None,
                                        output_tokens=rnd.randint(0, out) if known else None, note="dashboard")
                seen.append(committed(g))
        except Exception as exc:  # noqa: BLE001 - any error of a worker thread is surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors
    assert seen and max(seen) <= budget_micro and committed(guards[0]) <= budget_micro
    assert guards[0].summary()["bound_violations"] == 0


# --- real processes ---------------------------------------------------------------------------------------------------
CHILD_RESERVE = r"""
import sys, time
from pathlib import Path
from sre_agents.llm.budget import BudgetError, CampaignBudget, ModelPrice, PricingTable
ledger, out, go, done = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])
b = CampaignBudget(ledger, campaign_id="hardening", budget_eur=float(sys.argv[5]), eur_per_usd=1.0,
                   pricing=PricingTable([ModelPrice("gpt-6-luna", 0.25, 0.5)]), manifest_sha256="a" * 64,
                   model="gpt-6-luna", cap_eur=5.0)
while not go.exists():
    time.sleep(0.005)
n = 0
for _ in range(5):
    try:
        b.reserve(agent="p", investigation_id="i", model="gpt-6-luna", est_input_tokens=1000,
                  bound_input_tokens=1000, max_output_tokens=100)
        n += 1
    except BudgetError:
        pass
out.write_text(str(n))
while not done.exists():          # stay alive: an open reservation of a LIVE process is not an orphan
    time.sleep(0.01)
"""


def _env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": str(AGENTS)}


def test_concurrent_processes_at_the_exact_budget_boundary(tmp_path):
    """8 processes x 5 simultaneous attempts on a budget of exactly 7 reservations: exactly 7 are granted."""
    probe = guard(tmp_path / "probe.sqlite3")
    one = probe.reservation_micro_eur(MODEL, 1000, 100)
    eur = 7 * one / MICRO
    ledger = tmp_path / "l.sqlite3"
    parent = guard(ledger, eur=eur, cap_eur=5.0)
    script = tmp_path / "child.py"
    script.write_text(CHILD_RESERVE)
    go, done = tmp_path / "go", tmp_path / "done"
    procs = [subprocess.Popen([sys.executable, str(script), str(ledger), str(tmp_path / f"n{i}"), str(go), str(done),
                               repr(eur)], env=_env()) for i in range(8)]
    try:
        time.sleep(0.5)
        go.touch()
        deadline = time.time() + 60
        while not all((tmp_path / f"n{i}").exists() for i in range(8)) and time.time() < deadline:
            time.sleep(0.02)
        granted = sum(int((tmp_path / f"n{i}").read_text()) for i in range(8))
        assert granted == 7
        assert committed(parent) == 7 * one == round(eur * MICRO)           # exactly at, never above, the budget
        assert parent.summary()["orphaned"] == 0                             # live processes: no orphan
    finally:
        done.touch()
        for p in procs:
            p.wait(timeout=30)
    # the 8 processes are gone with their 7 requests open: they are now orphans and block everything
    assert parent.blocked and parent.summary()["orphaned"] == 7 and committed(parent) == 7 * one


# ======================================================================================================================
# F2 - a crash forces a reconciliation
# ======================================================================================================================
CHILD_CRASH = r"""
import asyncio, os, signal, sys
from sre_agents.llm.base import ChatMessage, LLMResponse, LLMUsage
from sre_agents.llm.budget import BudgetedLLM, CampaignBudget, ModelPrice, PricingTable
ledger, point = sys.argv[1], sys.argv[2]
C = CampaignBudget

def die():
    os.kill(os.getpid(), signal.SIGKILL)

class Inner:
    name, model = "fake", "gpt-6-luna"
    async def chat(self, messages, tools, **kw):
        if point == "after_send":
            die()                                   # the request left, the process died before any answer
        return LLMResponse(content="ok", usage=LLMUsage(100, 10), model="gpt-6-luna", request_id="req_1")
    async def aclose(self):
        pass

b = C(ledger, campaign_id="hardening", budget_eur=1.0, eur_per_usd=1.0, cap_eur=1.25,
      pricing=PricingTable([ModelPrice("gpt-6-luna", 0.25, 0.5)]), manifest_sha256="a" * 64, model="gpt-6-luna")
if point == "before_reserve":
    die()
if point == "after_reserve":
    C.mark_sending = lambda self, r: die()
if point == "after_response":
    C.charge = lambda self, r, **kw: die()          # the answer arrived, nothing was recorded
if point == "before_settle":
    charge = C.charge
    def charged_then_die(self, r, **kw):
        charge(self, r, **kw)
        die()
    C.charge = charged_then_die
if point == "during_settle":
    close = C._close
    def close_then_die(self, db, rid, status, *a, **kw):
        close(self, db, rid, status, *a, **kw)      # UPDATE executed inside the transaction, never committed
        if status == "settled":
            die()
    C._close = close_then_die
if point == "after_settle":
    settle = C.settle
    def settle_then_die(self, r, **kw):
        settle(self, r, **kw)
        die()
    C.settle = settle_then_die
asyncio.run(BudgetedLLM(Inner(), b, agent="metrics_analysis", investigation_id="inv").chat(
    [ChatMessage("user", "investigate")], [], tool_choice="auto", max_tokens=100, timeout_s=5))
"""


@pytest.mark.parametrize("point,expected", [
    ("before_reserve", "nothing"),
    ("after_reserve", "not_sent"),
    ("after_send", "sent"),
    ("after_response", "sent"),
    ("before_settle", "sent"),
    ("during_settle", "sent"),
    ("after_settle", "settled"),
])
def test_a_crash_at_any_point_blocks_new_requests_until_reconciled(tmp_path, point, expected):
    ledger = tmp_path / "l.sqlite3"
    script = tmp_path / "crash.py"
    script.write_text(CHILD_CRASH)
    proc = subprocess.run([sys.executable, str(script), str(ledger), point], env=_env(), capture_output=True,
                          timeout=60, check=False)
    assert proc.returncode == -9, proc.stderr.decode()[-500:]              # killed, not a clean exit
    b = guard(ledger, eur=1.0, cap_eur=1.25)                                 # restart: a new process opens the ledger
    rows = b.investigation_rows("inv")
    if expected == "nothing":
        assert rows == [] and not b.blocked
        b.reserve(agent="a", investigation_id="next", model=MODEL, est_input_tokens=1, max_output_tokens=1)
        return
    if expected == "settled":
        assert [r["status"] for r in rows] == ["settled"] and not b.blocked
        return
    reserved = rows[0]["reserved_micro_eur"]
    assert committed(b) == reserved                          # the spending survives the crash, at its worst case
    assert b.blocked                                         # ... and NOTHING new can be sent
    row = b.investigation_rows("inv")[0]
    assert row["status"] == "orphaned"
    pending = b.pending_reconciliation()
    assert [p["orphan_phase"] for p in pending] == [expected]
    with pytest.raises(BudgetBlocked):
        b.reserve(agent="a", investigation_id="next", model=MODEL, est_input_tokens=1, max_output_tokens=1)
    with pytest.raises(BudgetBlocked):                       # a further restart changes nothing: no auto-release
        guard(ledger, eur=1.0, cap_eur=1.25).reserve(agent="a", investigation_id="next", model=MODEL,
                                                     est_input_tokens=1, max_output_tokens=1)
    rid = row["id"]
    if expected == "not_sent":
        b.release_unsent(rid, operator="ops", note="process killed before the sending mark")
        assert committed(b) == 0
    else:
        with pytest.raises(ValueError, match="only an orphan that never reached"):
            b.release_unsent(rid, operator="ops", note="trying to release a possibly billed request")
        assert b.resolve_uncertain(rid, operator="ops", input_tokens=None, output_tokens=None,
                                   note="cost unknown: charged at the reservation") == reserved
        assert committed(b) == reserved
        with pytest.raises(ValueError):                      # never settled twice
            b.resolve_uncertain(rid, operator="ops", input_tokens=1, output_tokens=1, note="again")
    assert not b.blocked
    events = [e["event"] for e in b.audit_log()]
    assert "orphan_detected" in events and ("orphan_released_unsent" in events or "uncertain_resolved" in events)
    b.reserve(agent="a", investigation_id="next", model=MODEL, est_input_tokens=1, max_output_tokens=1)


def test_reconciliation_requires_an_operator_and_a_note(tmp_path):
    b = guard(tmp_path / "l.sqlite3")
    r = b.reserve(agent="a", investigation_id="i", model=MODEL, est_input_tokens=10, max_output_tokens=10)
    b.mark_sending(r)
    b.mark_uncertain(r, "timeout")
    for op, note in ((" ", "x"), ("ops", " ")):
        with pytest.raises(ValueError, match="operator name and a note"):
            b.resolve_uncertain(r.id, operator=op, input_tokens=None, output_tokens=None, note=note)
        with pytest.raises(ValueError, match="operator name and a note"):
            b.release_unsent(r.id, operator=op, note=note)
    with pytest.raises(ValueError, match="only an orphan"):
        b.release_unsent(r.id, operator="ops", note="an uncertain request is not provably unsent")
    assert b.blocked


# ======================================================================================================================
# Ledger binding (section 7)
# ======================================================================================================================
@pytest.mark.parametrize("change,field", [
    ({"campaign_id": "other"}, "campaign_id"), ({"manifest_sha256": "b" * 64}, "manifest_sha256"),
    ({"eur": 1.1}, "budget_micro_eur"), ({"cap_eur": 9.0}, "cap_micro_eur"), ({"eur_per_usd": 0.9}, "eur_per_usd"),
    ({"input_safety": 1.5}, "input_safety"), ({"max_tier_factor": 3.0}, "max_tier_factor"),
    ({"pricing": PricingTable([ModelPrice(MODEL, 0.10, 0.50)])}, "pricing_fingerprint"),
    ({"model": "", "pricing": PricingTable([ModelPrice(MODEL, 0.25, 0.50), ModelPrice("other", 1, 1)])},
     "pricing_fingerprint"),
])
def test_a_ledger_cannot_be_reused_by_another_campaign_or_configuration(tmp_path, change, field):
    path = tmp_path / "l.sqlite3"
    guard(path, eur=1.0, cap_eur=1.25)
    kw = {"eur": 1.0, "cap_eur": 1.25, **change}
    with pytest.raises(BudgetConfigMismatch, match=field):
        guard(path, **kw)


def test_the_ledger_is_bound_to_one_model(tmp_path):
    pricing = PricingTable([ModelPrice(MODEL, 0.25, 0.50), ModelPrice("gpt-other", 0.1, 0.1)])
    b = guard(tmp_path / "l.sqlite3", pricing=pricing)
    with pytest.raises(UnknownModelPricing):
        b.reserve(agent="a", investigation_id="i", model="gpt-other", est_input_tokens=1, max_output_tokens=1)
    with pytest.raises(UnknownModelPricing):
        BudgetedLLM(ScriptedLLM([]), b, agent="a", investigation_id="i")       # "scripted" is not the bound model


V1_SCHEMA = """
CREATE TABLE campaign (id INTEGER PRIMARY KEY CHECK (id = 1), campaign_id TEXT NOT NULL, schema_version INTEGER NOT NULL,
    budget_micro_eur INTEGER NOT NULL, eur_per_usd REAL NOT NULL, input_safety REAL NOT NULL,
    pricing_fingerprint TEXT NOT NULL, created_at REAL NOT NULL, halted INTEGER NOT NULL DEFAULT 0, halted_reason TEXT);
CREATE TABLE reservations (id TEXT PRIMARY KEY, created_at REAL NOT NULL, agent TEXT NOT NULL,
    investigation_id TEXT NOT NULL, model TEXT NOT NULL, est_input_tokens INTEGER NOT NULL,
    max_output_tokens INTEGER NOT NULL, reserved_micro_eur INTEGER NOT NULL, status TEXT NOT NULL,
    input_tokens INTEGER, output_tokens INTEGER, actual_micro_eur INTEGER, provider_reported_cost REAL,
    response_model TEXT, request_id TEXT, flags TEXT NOT NULL DEFAULT '', note TEXT, closed_at REAL);
CREATE TABLE audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, event TEXT NOT NULL,
    reservation_id TEXT, detail TEXT NOT NULL);
INSERT INTO campaign VALUES (1, 'pilot', 1, 2000000, 1.0, 1.25, 'f', 0, 0, NULL);
INSERT INTO reservations VALUES ('r1', 0, 'metrics_analysis', 'i', 'gpt-6-luna', 100, 100, 500, 'settled', 90, 20,
    300, NULL, 'gpt-6-luna', 'req', '', NULL, 1);
"""


def test_a_historical_v1_ledger_is_never_written_and_stays_readable(tmp_path):
    path = tmp_path / "pilot.sqlite3"
    conn = sqlite3.connect(path)
    conn.executescript(V1_SCHEMA)
    conn.close()
    before = path.read_bytes()
    with pytest.raises(BudgetConfigMismatch, match="schema v1"):
        guard(path, eur=2.0)
    assert path.read_bytes() == before                                       # not a single byte written
    view = read_ledger(path)
    assert view["schema_version"] == 1 and view["settled_eur"] == 300 / MICRO and view["read_only"]
    assert path.read_bytes() == before


def test_the_real_pilot_ledger_is_read_only_and_unchanged():
    pilot = AGENTS / "eval-data/campaigns/pilot-gpt6-luna-2026-12/llm/pilot-gpt6-luna-2026-12/budget.sqlite3"
    if not pilot.is_file():
        pytest.skip("pilot ledger not mounted")
    before = pilot.read_bytes()
    view = read_ledger(pilot)
    assert view["schema_version"] == 1 and view["over_reservation_rows"] == 0 and view["requests"] == {"settled": 21}
    assert pilot.read_bytes() == before


def test_the_new_ledger_schema_is_v2():
    assert SCHEMA_VERSION == 2


# ======================================================================================================================
# F3 - token projection: finish cleanly or stop explicitly incomplete
# ======================================================================================================================
async def _run_metrics(llm, **budget):
    async def no_sleep(_):
        return None
    spec = build_spec(Budget(**{"max_llm_calls": 6, "max_tool_calls": 6, **budget}))
    rt = AgentRuntime(llm, build_registry(), sleep=no_sleep)
    return await rt.run(spec, MetricsAgentInput(incident=IncidentInput(title="checkout errors"), window=window()),
                        system_prompt="sys", user_messages=["go"], ctx=make_ctx(FakePrometheus()))


async def test_an_exploration_call_that_would_overrun_the_input_budget_becomes_the_submission():
    llm = ScriptedLLM([tool_call("get_golden_signals", {"service": "order-service"}, input_tokens=19_900),
                       tool_call("submit_findings", DONE)])
    result = await _run_metrics(llm, max_input_tokens=20_000)
    assert [c.tool_choice for c in llm.calls] == ["auto", "submit_findings"]   # forced to conclude, not to overrun
    assert result.status == "completed" and result.output.status == "no_anomaly"
    assert result.usage.input_tokens <= 20_000 * (1 + FINAL_CALL_OVERSHOOT)


async def test_a_submission_that_cannot_fit_stops_explicitly_incomplete():
    long_reply = tool_call("get_golden_signals", {"service": "order-service"}, input_tokens=19_000)
    long_reply = LLMResponse(content="x" * 40_000, tool_calls=long_reply.tool_calls, usage=long_reply.usage,
                             model="scripted")                            # a far longer answer than planned
    llm = ScriptedLLM([long_reply, tool_call("submit_findings", DONE)])
    result = await _run_metrics(llm, max_input_tokens=20_000)
    assert len(llm.calls) == 1
    assert result.status == "budget_exhausted" and result.output is None   # never turned into a conclusion
    assert "incomplete" in result.stop_reason


async def test_a_guard_refusal_is_an_explicit_incomplete_run_after_one_submission_attempt(tmp_path):
    pricing = PricingTable([ModelPrice("scripted", 0.25, 0.50)])

    def setup(name: str, first_input: int, cap: float | None):
        b = CampaignBudget(tmp_path / name, campaign_id="f3", budget_eur=1.0, eur_per_usd=1.0, pricing=pricing)
        inner = ScriptedLLM([tool_call("get_golden_signals", {"service": "order-service"}, input_tokens=first_input),
                             tool_call("submit_findings", DONE)])
        return b, inner, BudgetedLLM(inner, b, agent="metrics_analysis", investigation_id="i",
                                     investigation_cap_eur=cap)
    b, inner, llm = setup("probe.sqlite3", 10, None)                 # measure the first request
    await _run_metrics(llm, max_input_tokens=200_000, max_tokens_per_call=500)
    first = b.investigation_rows("i")[0]
    # the 1st request bills 90 % of its guaranteed bound (> its estimate, no violation) and uses up the cap
    b, inner, llm = setup("l.sqlite3", int(first["bound_input_tokens"] * 0.9), 1.2 * first["expected_micro_eur"] / MICRO)
    result = await _run_metrics(llm, max_input_tokens=200_000, max_tokens_per_call=500)
    assert len(inner.calls) == 1                                  # nothing else was sent
    assert result.status == "budget_exhausted" and result.output is None
    assert "budget_investigation_cap" in result.stop_reason and not b.summary()["halted"]
    assert b.summary()["bound_violations"] == 0
    assert sum(1 for t in result.transcript if "Budget nearly exhausted" in (t.get("content") or "")) == 1


async def test_output_tokens_include_reasoning_in_the_runtime_and_the_ledger(tmp_path):
    b = guard(tmp_path / "l.sqlite3")

    def reply(req):
        body = json.loads(req.content)
        assert body["max_completion_tokens"] == 2000             # the bound sent covers reasoning + visible tokens
        return httpx.Response(200, json=completion(500, 1800, reasoning=1700))
    llm = BudgetedLLM(luna(reply), b, agent="a", investigation_id="i")
    resp = await llm.chat(MSGS, [], tool_choice="auto", max_tokens=2000, timeout_s=5)
    assert resp.usage.output_tokens == 1800 and resp.usage.reasoning_tokens == 1700
    assert b.investigation_rows("i")[0]["output_tokens"] == 1800


def test_budget_errors_are_not_retryable():
    assert BudgetExhausted("x").retryable is False and isinstance(BudgetExhausted("x"), BudgetError)
