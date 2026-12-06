"""GPT-6 Luna migration (Chat Completions, reasoning_effort "none") - mocked provider responses only, never OpenAI.

The real ``OpenAICompatProvider`` runs on ``httpx.MockTransport``.  For the end-to-end test the mocked endpoint
answers by delegating to the deterministic offline LLMs, so the real request building, multi-turn tool calling,
usage parsing, budget guard, claims and campaign runner are exercised with the GPT-6 Luna request shape - and no
request can leave the process.  None of this proves that the real model behaves the same way.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from sre_agents.contracts.incident import IncidentInput
from sre_agents.llm.base import ChatMessage, LLMError, ToolCall, ToolSpec
from sre_agents.llm.budget import BudgetedLLM, CampaignBudget
from sre_agents.llm.offline import OfflineHeuristicLLM
from sre_agents.llm.offline_logs import OfflineLogsLLM
from sre_agents.llm.openai_compat import OpenAICompatProvider
from sre_agents.tools.loki.client import LokiReadClient
from sre_campaign.cli import dry_run
from sre_campaign.plan import CampaignManifest, ProviderConfig, load_manifest, load_pricing, plan
from sre_campaign.runner import Deps, gates, run_campaign
from tests.loki_fakes import END, START, FakeLoki
from tests.unit.test_workflow import POOL_INCIDENT, platform

AGENTS = Path(__file__).resolve().parents[2]
PILOT = AGENTS / "campaign" / "manifest.pilot-gpt6-luna-2026-12.json"
FULL = AGENTS / "campaign" / "manifest.gpt6-luna-full-2026-12.json"
LUNA_PRICING = AGENTS / "campaign" / "pricing.gpt6-luna.json"
MODEL = "gpt-6-luna"
FAKE_KEY = "sk-test-NOT-A-REAL-KEY-0123456789abcdef"
TOOLS = [ToolSpec("get_golden_signals", "d", {"type": "object", "properties": {}, "additionalProperties": False})]
LUNA = {"temperature": None, "reasoning_effort": "none", "max_tokens_param": "max_completion_tokens",
        "service_tier": "default"}


def luna(handler, model: str = MODEL) -> OpenAICompatProvider:
    return OpenAICompatProvider("https://api.openai.com/v1", SecretStr(FAKE_KEY), model,
                                transport=httpx.MockTransport(handler), **LUNA)


def body(usage: dict | None = None, *, tier: str | None = "default", calls=()) -> dict:
    out = {"model": MODEL, "choices": [{"finish_reason": "tool_calls" if calls else "stop", "message": {
        "role": "assistant", "content": None if calls else "done",
        "tool_calls": [{"id": f"c{i}", "type": "function", "function": {"name": n, "arguments": "{}"}}
                       for i, n in enumerate(calls)] or None}}]}
    if usage is not None:
        out["usage"] = usage
    if tier:
        out["service_tier"] = tier
    return out


# --- request shape --------------------------------------------------------------------------------------------------
async def test_the_luna_request_uses_only_documented_parameters():
    seen = {}

    def handler(request):
        seen["url"], seen["body"] = str(request.url), json.loads(request.content)
        return httpx.Response(200, json=body({"prompt_tokens": 10, "completion_tokens": 2}, calls=("get_golden_signals",)))

    msgs = [ChatMessage("system", "s"), ChatMessage("user", "u"),
            ChatMessage("assistant", None, (ToolCall("c0", "get_golden_signals", "{}"),)),
            ChatMessage("tool", "{}", tool_call_id="c0")]
    resp = await luna(handler).chat(msgs, TOOLS, tool_choice="get_golden_signals", max_tokens=700, timeout_s=5)
    b = seen["body"]
    assert seen["url"] == "https://api.openai.com/v1/chat/completions"
    assert b["model"] == MODEL and b["max_completion_tokens"] == 700 and b["reasoning_effort"] == "none"
    assert b["service_tier"] == "default"
    assert "max_tokens" not in b and "temperature" not in b         # deprecated / undocumented for this model
    assert b["tool_choice"] == {"type": "function", "function": {"name": "get_golden_signals"}}
    assert b["messages"][3] == {"role": "tool", "content": "{}", "tool_call_id": "c0"}   # tool output continuation
    assert resp.tool_calls[0].name == "get_golden_signals" and resp.service_tier == "default"


async def test_the_resample_after_a_rejected_tool_call_sends_no_temperature_for_luna():
    seen = []

    def handler(request):
        seen.append(json.loads(request.content))
        if len(seen) == 1:
            return httpx.Response(400, json={"error": {"code": "tool_use_failed", "message": "bad call"}})
        return httpx.Response(200, json=body({"prompt_tokens": 1, "completion_tokens": 1}))
    p = luna(handler)
    with pytest.raises(LLMError, match="tool_use_failed"):
        await p.chat([ChatMessage("user", "u")], TOOLS, tool_choice="auto", max_tokens=10, timeout_s=5)
    await p.chat([ChatMessage("user", "u")], TOOLS, tool_choice="auto", max_tokens=10, timeout_s=5)
    assert all("temperature" not in b for b in seen)


def test_an_unknown_token_limit_parameter_is_refused():
    with pytest.raises(ValueError):
        OpenAICompatProvider("https://x.test/v1", SecretStr(FAKE_KEY), MODEL, max_tokens_param="max_output_tokens")


# --- usage --------------------------------------------------------------------------------------------------------
async def test_usage_details_are_parsed_and_reasoning_is_part_of_the_output():
    usage = {"prompt_tokens": 1000, "completion_tokens": 300, "prompt_tokens_details": {"cached_tokens": 800},
             "completion_tokens_details": {"reasoning_tokens": 120}}
    resp = await luna(lambda r: httpx.Response(200, json=body(usage))).chat(
        [ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=500, timeout_s=5)
    u = resp.usage
    assert (u.input_tokens, u.output_tokens, u.cached_input_tokens, u.reasoning_tokens) == (1000, 300, 800, 120)
    assert u.reported


async def test_an_inconsistent_reasoning_breakdown_is_charged_on_top_of_the_output():
    usage = {"prompt_tokens": 10, "completion_tokens": 5, "completion_tokens_details": {"reasoning_tokens": 40}}
    resp = await luna(lambda r: httpx.Response(200, json=body(usage))).chat(
        [ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=500, timeout_s=5)
    assert resp.usage.output_tokens == 45                         # never less than what was reported


# --- pricing and budget --------------------------------------------------------------------------------------------
def test_the_luna_price_is_verified_and_charged_conservatively():
    table, raw = load_pricing(LUNA_PRICING)                       # strict: every entry must be verified
    entry = raw["models"][MODEL]
    assert entry["verified"] is True and entry["verified_on"] and "developers.openai.com" in entry["source"]
    assert (entry["input_usd_per_mtok"], entry["cached_input_usd_per_mtok"], entry["output_usd_per_mtok"]) == (
        0.10, 0.01, 0.50)
    p = table.price(MODEL)
    assert p.input_usd_per_mtok == 0.25 and p.output_usd_per_mtok == 0.50   # highest input-side rate (cache write)
    with pytest.raises(ValueError, match="not marked verified"):           # the gpt-4.1-mini file is still unverified
        load_pricing(AGENTS / "campaign" / "pricing.openai.json")


def _budget(tmp_path, eur: float = 1.6) -> CampaignBudget:
    return CampaignBudget(tmp_path / "budget.sqlite3", campaign_id="luna-test", budget_eur=eur, eur_per_usd=1.0,
                          pricing=load_pricing(LUNA_PRICING)[0])


@pytest.mark.parametrize("tier,factor,flag", [("default", 1, ""), (None, 1, ""), ("priority", 2, "service_tier_priority")])
async def test_a_premium_service_tier_is_charged_double_and_flagged(tmp_path, tier, factor, flag):
    b = _budget(tmp_path)
    usage = {"prompt_tokens": 100_000, "completion_tokens": 50_000}
    llm = BudgetedLLM(luna(lambda r: httpx.Response(200, json=body(usage, tier=tier), headers={"x-request-id": "req_1"})),
                      b, agent="metrics_analysis", investigation_id="inv-1")
    await llm.chat([ChatMessage("user", "u" * 400_000)], [], tool_choice="auto", max_tokens=60_000, timeout_s=5)
    r = b.investigation_rows("inv-1")[0]
    standard = 100_000 * 0.25 + 50_000 * 0.50
    # hardening 2026-12-03: a premium response is charged exactly 2x its usage (it used to be at least the
    # reservation); the reservation already covers the x2 tier, so the charge stays inside it
    assert r["actual_micro_eur"] == standard * factor <= r["reserved_micro_eur"]
    assert (flag in r["flags"].split(",")) if flag else r["flags"] == ""
    assert r["request_id"] == "req_1" and r["response_model"] == MODEL


async def test_missing_usage_from_luna_is_never_free(tmp_path):
    b = _budget(tmp_path)
    llm = BudgetedLLM(luna(lambda r: httpx.Response(200, json=body(None))), b, agent="a", investigation_id="inv-1")
    await llm.chat([ChatMessage("user", "u")], [], tool_choice="auto", max_tokens=500, timeout_s=5)
    r = b.investigation_rows("inv-1")[0]
    assert r["flags"] == "usage_missing" and r["actual_micro_eur"] == r["reserved_micro_eur"] > 0


# --- manifest validation --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("over,msg", [
    ({"reasoning_effort": "low"}, "reasoning_effort=none"),
    ({"temperature": 0.0}, "without temperature"),
    ({"max_tokens_param": "max_tokens"}, "max_completion_tokens"),
    ({"service_tier": None}, "service_tier=default"),
    ({"reasoning_effort": ""}, "explicit reasoning_effort"),
])
def test_an_incompatible_luna_configuration_is_refused(over, msg):
    with pytest.raises(ValidationError, match=msg):
        ProviderConfig.model_validate({"model": MODEL, **LUNA, **over})


def test_the_historical_gpt41_mini_configuration_is_unchanged():
    p = ProviderConfig.model_validate({"model": "gpt-4.1-mini", "temperature": 0.0})
    assert (p.reasoning_effort, p.max_tokens_param, p.service_tier) == ("", "max_tokens", None)


# --- manifests and dry-run --------------------------------------------------------------------------------------------
def test_the_pilot_manifest_is_the_approved_one_small_and_fits_two_euros():
    m = load_manifest(PILOT)
    # approved and executed on 2026-12-03: enabled, and exactly the approved manifest
    assert m.enabled is True and m.sha256() == "358129fa42ccc465e5fc199b739f97138c3888686282cf49d738ff4f3905dce4"
    assert m.provider.model == MODEL and m.provider.reasoning_effort == "none"
    assert m.pricing_file == "pricing.gpt6-luna.json"
    assert m.budget.cap_eur == 2.0 and m.budget.internal_eur <= 1.6
    assert {(s.scenario_id, s.windows) for s in m.scenarios} == {
        ("db_pool_exhaustion", 1), ("payment_provider_outage", 1), ("control", 1)}
    assert all(s.repetitions == {"A": 1, "B": 1, "C": 0} for s in m.scenarios)   # independent, not collaborative
    p = plan(m, load_pricing(LUNA_PRICING)[0])
    assert p["total"]["investigations"] == 6 and p["fits_internal_budget"]
    assert p["total"]["worst_case_eur"] < m.budget.internal_eur


def test_the_full_luna_manifest_covers_every_scenario_and_both_controls():
    m = load_manifest(FULL)
    assert m.enabled is False and m.budget.internal_eur == 7.5 and m.budget.cap_eur == 10.0
    incidents = {s.scenario_id for s in m.scenarios if s.kind == "incident"}
    assert incidents == {"db_pool_exhaustion", "db_slow_queries", "payment_provider_outage", "inventory_latency",
                         "network_latency", "service_crash_loop", "cpu_saturation", "traffic_spike"}
    assert [s.windows for s in m.scenarios if s.kind == "control"] == [2]
    p = plan(m, load_pricing(LUNA_PRICING)[0])
    assert p["total"]["investigations"] == 20 and p["fits_internal_budget"]


def test_the_pilot_dry_run_writes_nothing_and_lists_only_operator_gates(tmp_path, monkeypatch):
    for var in ("LLM_PROVIDER", "LLM_API_KEY", "SRE_CAMPAIGN_APPROVED"):
        monkeypatch.delenv(var, raising=False)
    out = dry_run(PILOT, tmp_path)
    assert out["model"]["pricing_verified"] is True and out["eligible_to_start"] is False
    why = " ".join(out["not_eligible_because"])
    assert "not marked verified" not in why and "exceeds the internal budget" not in why
    assert not any(tmp_path.rglob("*"))


# --- the runner: labels and planned windows --------------------------------------------------------------------------
def _dataset(tmp_path, labels) -> Path:
    ds = tmp_path / "dataset"
    (ds / "inputs").mkdir(parents=True)
    neutral = IncidentInput(title="Investigate platform behaviour in this window", detected_at=END,
                            window={"start": START, "end": END})
    for i, label in enumerate(labels, 1):
        (ds / "inputs" / f"W{i:02d}.json").write_text(neutral.model_dump_json(), encoding="utf-8")
        (ds / "inputs" / f"W{i:02d}.scenario").write_text(label, encoding="utf-8")
    return ds


def test_a_missing_planned_window_blocks_the_start(tmp_path):
    m = load_manifest(PILOT)
    ds = _dataset(tmp_path, ["db_pool_exhaustion", "none"])         # payment_provider_outage never recorded
    reasons = gates(m, provider_name="openai_compat", api_key_present=True, budget=None, dataset_dir=ds,
                    pricing_verified=True)
    assert any("payment_provider_outage" in r for r in reasons)
    full = _dataset(tmp_path / "ok", ["none", "db_pool_exhaustion", "payment_provider_outage"])
    reasons = gates(m, provider_name="openai_compat", api_key_present=True, budget=None, dataset_dir=full,
                    pricing_verified=True)
    assert not any("planned windows" in r for r in reasons)          # "none" (driver label) counts as a control


# --- end to end: the luna request shape through the whole campaign path ---------------------------------------------
class OpenAIShapedOffline:
    """A mocked OpenAI Chat Completions endpoint whose answers come from a deterministic offline LLM."""

    def __init__(self, inner):
        self.inner, self.requests = inner, []

    async def handler(self, request: httpx.Request) -> httpx.Response:
        b = json.loads(request.content)
        self.requests.append(b)
        msgs = [ChatMessage(m["role"], m.get("content"),
                            tuple(ToolCall(c["id"], c["function"]["name"], c["function"]["arguments"])
                                  for c in m.get("tool_calls") or ()), m.get("tool_call_id")) for m in b["messages"]]
        tools = [ToolSpec(t["function"]["name"], t["function"]["description"], t["function"]["parameters"])
                 for t in b.get("tools", [])]
        tc = b.get("tool_choice", "auto")
        tc = tc["function"]["name"] if isinstance(tc, dict) else tc
        schema = (b.get("response_format") or {}).get("json_schema", {}).get("schema")
        r = await self.inner.chat(msgs, tools, tool_choice=tc, max_tokens=b["max_completion_tokens"], timeout_s=5,
                                  **({"response_schema": schema} if schema else {}))
        return httpx.Response(200, headers={"x-request-id": f"req_{len(self.requests)}"}, json={
            "model": MODEL, "service_tier": "default",
            "usage": {"prompt_tokens": r.usage.input_tokens or 500, "completion_tokens": r.usage.output_tokens or 50,
                      "completion_tokens_details": {"reasoning_tokens": 0}},
            "choices": [{"finish_reason": "tool_calls" if r.tool_calls else "stop", "message": {
                "role": "assistant", "content": r.content,
                "tool_calls": [{"id": c.id, "type": "function", "function": {"name": c.name, "arguments": c.arguments}}
                               for c in r.tool_calls] or None}}]})


async def test_the_pilot_runs_end_to_end_with_the_luna_request_shape(tmp_path):
    data = json.loads(PILOT.read_text(encoding="utf-8"))
    data["enabled"] = True
    m = CampaignManifest.model_validate(data)
    endpoints: list[OpenAIShapedOffline] = []

    def factory(agent: str) -> OpenAICompatProvider:
        ep = OpenAIShapedOffline(OfflineHeuristicLLM() if agent == "metrics_analysis" else OfflineLogsLLM())
        endpoints.append(ep)
        return luna(ep.handler)

    budget = CampaignBudget(tmp_path / "ledger.sqlite3", campaign_id=m.campaign_id, budget_eur=m.budget.internal_eur,
                            eur_per_usd=m.budget.eur_per_usd, pricing=load_pricing(LUNA_PRICING)[0])
    deps = Deps(llm_factory=factory, provider_name="openai_compat-mocked",
                prometheus=lambda: platform(POOL_INCIDENT).client(),
                loki=lambda: LokiReadClient("http://loki:3100", transport=FakeLoki().transport()), budget=budget)
    # "none" is what build-windows writes for a control; the 4th window is beyond the manifest's plan
    ds = _dataset(tmp_path, ["none", "db_pool_exhaustion", "payment_provider_outage", "none"])
    result = await run_campaign(m, ds, tmp_path / "out", deps, execute=True, gate_reasons=[])
    assert result["stopped"] is None
    assert sorted(result["done"]) == [f"W0{w}-{mode}-r1.json" for w in (1, 2, 3) for mode in ("A", "B")]
    assert result["skipped"] == [{"window": "W04", "reason": "beyond the 1 planned window(s)"}]

    requests = [r for ep in endpoints for r in ep.requests]
    assert requests and all(r["model"] == MODEL and r["reasoning_effort"] == "none" and r["service_tier"] == "default"
                            and "max_tokens" not in r and "temperature" not in r for r in requests)
    assert any(len(r["messages"]) > 3 and any(m["role"] == "tool" for m in r["messages"]) for r in requests)

    for rec_path in (tmp_path / "out" / "records").glob("*.json"):
        rec = json.loads(rec_path.read_text())
        assert rec["leak_hits"] == [] and rec["incident_input"]["title"].startswith("Investigate platform")
        assert all(r["status"] == "settled" and r["request_id"] and r["response_model"] == MODEL for r in rec["billing"])
        assert rec["provider_proof"]["with_request_id"] == rec["provider_proof"]["settled_requests"] > 0
        (agent,) = rec["agents"].values()
        assert agent["claims"] is not None and agent["validation"] is not None and agent["runs"]
    s = budget.summary()
    assert s["uncertain"] == 0 and not s["halted"] and 0 < s["committed_eur"] <= m.budget.internal_eur
