"""Dynamic investigation agents (Metrics v3, Logs v2): behaviour tests with REACTIVE scripted models.

The scripted "model" below is a small policy: each step reads the tool results it just received and decides the
next tool and its arguments from them.  It stands in for the LLM so that the HARNESS can be tested
deterministically: the same policy on two different worlds must take different paths, chosen from what it
observed - which is only possible if nothing (triage, overview, fixed sequence) decides for it.  These tests do not
measure the quality of a real model; they prove what the architecture lets a model do, and what it refuses.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from sre_agents.agents.logs_analysis import LogsAnalysisAgent, run_logs_investigation
from sre_agents.agents.logs_analysis.prompts import SYSTEM_PROMPT_V2
from sre_agents.agents.metrics_analysis import MetricsAnalysisAgent
from sre_agents.agents.metrics_analysis.agent import DYNAMIC_BUDGET, build_spec
from sre_agents.agents.metrics_analysis.prompts import SYSTEM_PROMPT_V3, render_user_message_v3
from sre_agents.contracts.agent import Budget
from sre_agents.contracts.common import TimeWindow
from sre_agents.contracts.incident import IncidentInput
from sre_agents.contracts.investigation import JOURNAL_TOOL
from sre_agents.llm.base import LLMResponse, LLMUsage, ToolCall
from sre_agents.llm.budget import BudgetedLLM, CampaignBudget, ModelPrice, PricingTable
from sre_agents.llm.scripted import ScriptedLLM
from sre_agents.runtime.runtime import AgentRuntime
from sre_agents.tools.base import LokiSource, ObservabilitySources, ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.client import LokiReadClient
from sre_agents.tools.loki.dynamic import CountLogsArgs, CountLogsTool, SearchArgs, SearchLogsTool
from sre_agents.tools.loki.evidence import LokiEvidenceCollector
from sre_agents.tools.loki.guard import DROP_MARKERS, LogQueryDenied
from sre_agents.tools.prometheus.tools import build_registry
from sre_agents.topology import APP_SERVICES
from sre_agents.workflow.graph import run_investigation
from tests.fakes import FakePrometheus, make_ctx, series, window
from tests.loki_fakes import END, START, FakeLoki, adversarial_corpus, honest_corpus

W = window()
T0 = W.start.timestamp()
SCENARIO_IDS = ("db_pool_exhaustion", "db_slow_queries", "payment_provider_outage", "inventory_latency",
                "network_latency", "service_crash_loop", "cpu_saturation", "traffic_spike")
ROOT_CAUSES = ("database_connection_pool_exhaustion", "slow_database_queries", "payment_provider_unavailable",
               "inventory_service_latency", "network_latency_between_services", "service_process_crash_loop")


# --- a world: what Prometheus answers --------------------------------------------------------------------------
def world(kind: str) -> FakePrometheus:
    """kind 'pool': order-service pool saturated, 10 active backends; 'cpu': inventory-service CPU-bound."""
    def fn(q: str, start: float, end: float) -> list[dict[str, Any]]:
        inc = start >= T0 - 1

        def v(base: float, hi: float) -> list[float]:
            return [hi if inc else base] * 4
        if "service:http_error_ratio:rate1m" in q:
            return [series({"service": s}, v(0.0, 0.6 if kind == "pool" and s == "order-service" else 0.0), start)
                    for s in APP_SERVICES]
        if "service:http_latency_p95:rate1m" in q:
            hot = {"pool": "order-service", "cpu": "inventory-service"}[kind]
            return [series({"service": s}, v(0.1, 5.0 if s == hot else 0.1), start) for s in APP_SERVICES]
        if "service:db_pool_utilization" in q:
            svc = re.search(r'service="([a-z-]+)"', q).group(1)
            return [series({"service": svc}, v(0.2, 1.0 if kind == "pool" and svc == "order-service" else 0.2), start)]
        if "pg_stat_activity_count" in q:
            return [series({"application_name": "order-service", "state": "active", "wait_event": "PgSleep"},
                           v(1.0, 10.0 if kind == "pool" else 1.0), start)]
        if "process_cpu_seconds_total" in q:
            job = re.search(r'job="([a-z-]+)"', q).group(1)
            return [series({"job": job}, v(0.05, 0.9 if kind == "cpu" and job == "inventory-service" else 0.05), start)]
        return [series({}, [0.1] * 4, start)]
    return FakePrometheus(series_fn=fn)


# --- helpers for reactive policies ------------------------------------------------------------------------------
def turn(*calls: tuple[str, dict[str, Any]]) -> LLMResponse:
    return LLMResponse(content=None, usage=LLMUsage(100, 20), model="scripted",
                       tool_calls=tuple(ToolCall(id=f"k{i}_{n}", name=n, arguments=json.dumps(a))
                                        for i, (n, a) in enumerate(calls)))


def latest(messages) -> dict[str, dict[str, Any]]:
    """Tool results of the last assistant turn, by tool name (last one wins)."""
    out: dict[str, dict[str, Any]] = {}
    names = {}
    for m in messages:
        if m.role == "assistant":
            names = {c.id: c.name for c in m.tool_calls}
            out = {}
        elif m.role == "tool":
            out[names.get(m.tool_call_id, "?")] = json.loads(m.content)
    return out


def ev0(result: dict[str, Any]) -> dict[str, Any]:
    return result["evidence"][0]


def step(**kw: Any) -> tuple[str, dict[str, Any]]:
    base = {"hypotheses": [], "planned_checks": [], "resolved_checks": [], "next_action": "continue",
            "decision": "continue", "rationale": "see results"}
    return JOURNAL_TOOL, {**base, **kw}


def q(promql: str, purpose: str, **kw: Any) -> tuple[str, dict[str, Any]]:
    return "query_metrics", {"promql": promql, "purpose": purpose, **kw}


def metrics_policy(trace: list[tuple[str, dict[str, Any]]]):
    """A reactive Metrics policy: orient broadly, follow the worst service, test a resource, adapt."""
    mem: dict[str, Any] = {}

    def record(*calls):
        trace.extend(c for c in calls if c[0] != JOURNAL_TOOL)
        return turn(*calls)

    def t1(messages, tools):
        return record(step(hypotheses=[{"id": "h1", "statement": "one service is degraded", "status": "open"},
                                       {"id": "h2", "statement": "no incident, only noise", "status": "open"}],
                           next_action="survey errors and latency of every service"),
                      q("service:http_error_ratio:rate1m", "errors of every service"),
                      q("service:http_latency_p95:rate1m", "latency of every service"))

    def t2(messages, tools):
        r = latest(messages)
        lat = ev0(r["query_metrics"])                      # the last query_metrics of the turn: latency
        worst = max(lat["series"], key=lambda s: s["incident_mean"])
        svc = worst["labels"]["service"]
        mem.update(svc=svc, lat_ev=lat["evidence_id"], lat=worst)
        return record(step(hypotheses=[{"id": "h1", "statement": f"{svc} connection pool saturated", "status": "open",
                                        "evidence_ids": [lat["evidence_id"]]},
                                       {"id": "h2", "statement": "no incident, only noise", "status": "weakened"},
                                       {"id": "h3", "statement": f"{svc} is CPU-bound", "status": "open"}],
                           planned_checks=[{"id": "c1", "hypothesis_ids": ["h1", "h3"], "kind": "discriminate",
                                            "goal": f"pool utilisation of {svc}: saturated or not"}],
                           next_action=f"check the pool of {svc}"),
                      q(f'service:db_pool_utilization{{service="{svc}"}}', f"is the pool of {svc} saturated"))

    def t3(messages, tools):
        pool = ev0(latest(messages)["query_metrics"])
        s = pool["series"][0]
        mem.update(pool_ev=pool["evidence_id"], pool=s)
        svc = mem["svc"]
        if s["incident_mean"] >= 0.9:                      # pool saturated: who holds the connections?
            mem["path"] = "pool"
            return record(step(resolved_checks=[{"id": "c1", "outcome": "done", "evidence_ids": [pool["evidence_id"]],
                                                 "result": "pool saturated", "effect": "supports"}],
                               hypotheses=[{"id": "h1", "statement": f"{svc} pool saturated", "status": "supported"},
                                           {"id": "h3", "statement": f"{svc} is CPU-bound", "status": "weakened"}],
                               planned_checks=[{"id": "c2", "hypothesis_ids": ["h1"], "kind": "confirm",
                                                "goal": "who holds the database connections"}],
                               next_action="look at database backends"),
                          q('pg_stat_activity_count{state="active"}', "who holds the connections"))
        mem["path"] = "cpu"                                # pool flat: refute h1, test the other hypothesis
        return record(step(resolved_checks=[{"id": "c1", "outcome": "done", "evidence_ids": [pool["evidence_id"]],
                                             "result": "pool not saturated", "effect": "refutes"}],
                           hypotheses=[{"id": "h1", "statement": f"{svc} pool saturated", "status": "refuted"},
                                       {"id": "h3", "statement": f"{svc} is CPU-bound", "status": "open"}],
                           planned_checks=[{"id": "c2", "hypothesis_ids": ["h3"], "kind": "confirm",
                                            "goal": f"CPU time of {svc}"}],
                           next_action=f"check CPU of {svc}"),
                      q(f'rate(process_cpu_seconds_total{{job="{svc}"}}[1m])', f"CPU of {svc}"))

    def t4(messages, tools):
        res = ev0(latest(messages)["query_metrics"])
        s = res["series"][0]
        svc, lat, pool = mem["svc"], mem["lat"], mem["pool"]
        obs = [{"id": "o1", "statement": f"{svc} p95 latency rose", "service": svc, "signal": "latency",
                "direction": "increase", "baseline_value": lat["baseline_mean"], "incident_value": lat["incident_mean"],
                "evidence_ids": [mem["lat_ev"]]}]
        if mem["path"] == "pool":
            obs += [{"id": "o2", "statement": f"{svc} pool utilisation at capacity", "service": svc,
                     "signal": "saturation", "direction": "increase", "baseline_value": pool["baseline_mean"],
                     "incident_value": pool["incident_mean"], "evidence_ids": [mem["pool_ev"]]},
                    {"id": "o3", "statement": "active database backends of order-service rose", "signal": "database",
                     "direction": "increase", "baseline_value": s["baseline_mean"], "incident_value": s["incident_mean"],
                     "evidence_ids": [res["evidence_id"]]}]
            hyp = {"id": "h1", "summary": f"{svc} connection pool is held by long-running sessions",
                   "component": {"kind": "service", "name": svc, "subsystem": "db_pool"}, "category": "database",
                   "confidence": 0.8, "supporting_observation_ids": ["o2", "o1", "o3"],
                   "refutation_checks": ["c1: pool utilisation", "c2: database backends"]}
        else:
            obs += [{"id": "o2", "statement": f"{svc} pool utilisation flat", "service": svc, "signal": "saturation",
                     "direction": "flat", "baseline_value": pool["baseline_mean"], "incident_value": pool["incident_mean"],
                     "evidence_ids": [mem["pool_ev"]]},
                    {"id": "o3", "statement": f"{svc} CPU time rose", "service": svc, "signal": "saturation",
                     "direction": "increase", "baseline_value": s["baseline_mean"], "incident_value": s["incident_mean"],
                     "evidence_ids": [res["evidence_id"]]}]
            hyp = {"id": "h1", "summary": f"{svc} is CPU-bound", "component": {"kind": "service", "name": svc,
                                                                               "subsystem": "cpu"},
                   "category": "compute", "confidence": 0.8, "supporting_observation_ids": ["o3", "o1"],
                   "contradicting_observation_ids": [], "refutation_checks": ["c2: CPU time"]}
        findings = {"status": "anomaly_found", "summary": f"{svc} degraded", "observations": obs, "hypotheses": [hyp],
                    "affected_services": [svc]}
        return turn(step(resolved_checks=[{"id": "c2", "outcome": "done", "evidence_ids": [res["evidence_id"]],
                                           "result": "checked", "effect": "supports"}], decision="conclude",
                         next_action="submit"),
                    ("submit_findings", findings))
    return [t1, t2, t3, t4]


async def run_v3(steps, prom: FakePrometheus, budget: Budget | None = None):
    llm = ScriptedLLM(steps)
    ctx = make_ctx(prom, W)
    agent = MetricsAnalysisAgent(AgentRuntime(llm, build_registry()), budget or DYNAMIC_BUDGET, profile="v3")
    state = await run_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), W)
    return state, ctx, llm


# --- 1-4: tools, parameters and strategy come from the observations --------------------------------------------
async def test_no_harness_query_runs_before_the_model_decides():
    prom = world("pool")
    seen_before_first_call: list[int] = []

    def first(messages, tools):
        seen_before_first_call.append(len(prom.requests))
        raise AssertionError("stop here")
    llm = ScriptedLLM([first])
    ctx = make_ctx(prom, W)
    agent = MetricsAnalysisAgent(AgentRuntime(llm, build_registry()), DYNAMIC_BUDGET, profile="v3")
    await run_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), W)
    assert seen_before_first_call == [0]                       # no triage, no pre-computed anomaly
    user = llm.calls[0].messages[1].content
    assert "TRIAGE" not in user and "No query has been run yet" in user
    offered = {t.name for t in llm.calls[0].tools}
    assert {"list_metrics", "explore_metric", "query_metrics", JOURNAL_TOOL} <= offered
    assert not any(n.startswith("triage") for n in offered)


async def test_the_same_policy_takes_different_paths_in_different_worlds():
    trace_pool: list = []
    trace_cpu: list = []
    s_pool, ctx_pool, _ = await run_v3(metrics_policy(trace_pool), world("pool"))
    s_cpu, ctx_cpu, _ = await run_v3(metrics_policy(trace_cpu), world("cpu"))
    q_pool = [a["promql"] for _, a in trace_pool]
    q_cpu = [a["promql"] for _, a in trace_cpu]
    # the service to follow came from an observation (the worst latency), not from the prompt
    assert 'service="order-service"' in q_pool[2] and 'service="inventory-service"' in q_cpu[2]
    # the next check depended on the pool result: different metric, different strategy
    assert q_pool[3].startswith("pg_stat_activity_count") and q_cpu[3].startswith("rate(process_cpu_seconds_total")
    assert q_pool != q_cpu
    for state, comp in ((s_pool, ("order-service", "db_pool")), (s_cpu, ("inventory-service", "cpu"))):
        assert state["outcome"] in ("validated", "validated_with_warnings"), state["validation"]
        top = state["findings"].hypotheses[0]
        assert (top.component.name, top.component.subsystem) == comp
    # every query was the model's own: dynamic evidence ids only, nothing from a catalogue sweep
    for ctx in (ctx_pool, ctx_cpu):
        assert all(e.query_id.startswith("dyn.") for e in ctx.ledger.of_source("prometheus"))


async def test_a_refuted_hypothesis_is_abandoned_and_a_new_one_followed():
    trace: list = []
    state, _, _ = await run_v3(metrics_policy(trace), world("cpu"))
    journal = state["agent_runs"][-1].journal
    steps = [e for e in journal if e["type"] == "step"]
    statuses = {h["id"]: h["status"] for h in steps[2]["hypotheses"]}
    assert statuses["h1"] == "refuted"
    checks = {c["id"]: c for c in journal[-1]["checks"]}
    assert checks["c1"]["status"] == "done" and checks["c1"]["effect"] == "refutes"
    assert checks["c2"]["status"] == "done"
    assert state["findings"].hypotheses[0].component.subsystem == "cpu"


async def test_injection_artefacts_in_label_values_never_reach_the_model():
    _, _, llm = await run_v3(metrics_policy([]), world("pool"))
    transcript = json.dumps([m.as_openai() for c in llm.calls for m in c.messages])
    assert "PgSleep" not in transcript and "[redacted]" in transcript


# --- 5-6: announced verifications must be executed --------------------------------------------------------------
async def test_a_submission_with_open_commitments_is_refused_until_the_check_is_run():
    prom = world("pool")
    mem: dict[str, Any] = {}

    def t1(messages, tools):
        return turn(step(hypotheses=[{"id": "h1", "statement": "order-service pool saturated", "status": "open"}]),
                    q("service:http_latency_p95:rate1m", "latency of every service"))

    def t2(messages, tools):            # commits to c1 AFTER the latency result, then submits without running it
        r = ev0(latest(messages)["query_metrics"])
        mem["lat"] = r
        s = next(x for x in r["series"] if x["labels"]["service"] == "order-service")
        mem["obs"] = [{"id": "o1", "statement": "order-service latency rose", "service": "order-service",
                       "signal": "latency", "direction": "increase", "baseline_value": s["baseline_mean"],
                       "incident_value": s["incident_mean"], "evidence_ids": [r["evidence_id"]]}]
        return turn(step(planned_checks=[{"id": "c1", "hypothesis_ids": ["h1"], "kind": "confirm",
                                          "goal": "pool utilisation of order-service"}]),
                    ("submit_findings", {"status": "inconclusive", "summary": "latency only", "observations": mem["obs"]}))

    def t3(messages, tools):
        rejected = latest(messages)["submit_findings"]
        mem["rejection"] = rejected
        # tries to resolve c1 with evidence obtained BEFORE the check was planned: refused by the runtime
        return turn(step(resolved_checks=[{"id": "c1", "outcome": "done", "evidence_ids": [mem["lat"]["evidence_id"]],
                                           "result": "latency", "effect": "supports"}]))

    def t4(messages, tools):
        mem["retrofit"] = latest(messages)[JOURNAL_TOOL]
        return turn(q('service:db_pool_utilization{service="order-service"}', "run c1"))

    def t5(messages, tools):
        pool = ev0(latest(messages)["query_metrics"])
        return turn(step(resolved_checks=[{"id": "c1", "outcome": "done", "evidence_ids": [pool["evidence_id"]],
                                           "result": "pool at capacity", "effect": "supports"}], decision="conclude"),
                    ("submit_findings", {"status": "inconclusive", "summary": "latency and pool", "observations": mem["obs"]}))
    state, _, _ = await run_v3([t1, t2, t3, t4, t5], prom)
    assert mem["rejection"]["status"] == "rejected" and mem["rejection"]["open_checks"][0]["id"] == "c1"
    assert mem["retrofit"]["rejected"][0]["id"] == "c1" and "after the check was planned" in mem["retrofit"]["rejected"][0]["reason"]
    run = state["agent_runs"][-1]
    assert run.status == "completed" and any(v.rule == "open_commitments" for v in run.violations)
    assert {c["id"]: c["status"] for c in run.journal[-1]["checks"]} == {"c1": "done"}


async def test_a_refutation_check_that_was_never_planned_invalidates_the_report():
    def only(messages, tools):
        return turn(step(hypotheses=[{"id": "h1", "statement": "order-service is slow", "status": "open"}]),
                    q("service:http_latency_p95:rate1m", "latency"))

    def submit(messages, tools):
        r = ev0(latest(messages)["query_metrics"])
        s = next(x for x in r["series"] if x["labels"]["service"] == "order-service")
        return turn(("submit_findings", {
            "status": "anomaly_found", "summary": "order-service slow",
            "observations": [{"id": "o1", "statement": "latency rose", "service": "order-service", "signal": "latency",
                              "direction": "increase", "baseline_value": s["baseline_mean"],
                              "incident_value": s["incident_mean"], "evidence_ids": [r["evidence_id"]]}],
            "hypotheses": [{"id": "h1", "summary": "order-service request handling is slow",
                            "component": {"kind": "service", "name": "order-service", "subsystem": "request_handling"},
                            "category": "compute", "confidence": 0.5, "supporting_observation_ids": ["o1"],
                            "refutation_checks": ["c9: a verification that never happened"]}]}))
    budget = DYNAMIC_BUDGET
    state, _, _ = await run_v3([only, submit, only, submit], world("pool"), budget)
    codes = {i.code for i in state["validation"].issues}
    assert "refutation_check_unknown" in codes and state["validation"].verdict == "invalid"


async def test_forced_finalisation_closes_open_checks_as_unexecuted():
    def t1(messages, tools):
        return turn(step(planned_checks=[{"id": "c1", "hypothesis_ids": ["h1"], "kind": "confirm", "goal": "x y z"}]),
                    q("service:http_latency_p95:rate1m", "latency"))

    def busy(messages, tools):                  # keeps querying (distinct calls) until the harness forces a submit
        n = len([m for m in messages if m.role == "assistant"])
        return turn(q("service:http_latency_p95:rate1m", "latency again", step_s=15 + n))

    def submit(messages, tools):
        return turn(("submit_findings", {"status": "inconclusive", "summary": "ran out of budget"}))
    from sre_agents.workflow.journal_checks import journal_issues
    budget = Budget(max_llm_calls=4, max_tool_calls=10)
    state, _, _ = await run_v3([t1, busy, submit] * 2, world("pool"), budget)
    run = state["agent_runs"][0]
    assert run.status == "completed"                        # the forced submission was accepted (budget gone)...
    assert run.journal[-1]["checks"][0]["status"] == "unresolved"     # ...and the promise is recorded as broken
    assert "unexecuted_verification" in {i.code for i in journal_issues(run.journal, run.output)}


# --- 7: the runtime still blocks what is not allowed -------------------------------------------------------------
async def test_unauthorised_tools_and_denied_queries_are_blocked_and_recorded():
    def t1(messages, tools):
        return turn(("count_logs", {"service": "all", "purpose": "a Loki tool"}),
                    q("fault_injection_active", "the injection flag"),
                    q('up{job="incident-simulator"}', "the simulator"))

    def t2(messages, tools):
        r = latest(messages)
        assert all(v["status"] == "error" for v in r.values())
        return turn(("submit_findings", {"status": "inconclusive", "summary": "nothing allowed"}))
    state, ctx, _ = await run_v3([t1, t2, t2], world("pool"))
    rules = [v.rule for r in state["agent_runs"] for v in r.violations]
    assert rules.count("tool_not_allowed") >= 1 and rules.count("denied_query") >= 2
    assert not ctx.ledger.of_source("prometheus")             # nothing was queried


def test_old_versions_are_unchanged():
    for profile in ("v1", "v2"):
        spec = build_spec(Budget(), profile)
        assert spec.journal_tool is None and not spec.require_verification
        assert "query_metrics" not in spec.allowed_tools
    from sre_agents.agents.logs_analysis.agent import build_spec as logs_spec
    v1 = logs_spec(None, "v1")
    assert v1.journal_tool is None and "count_logs" not in v1.allowed_tools and "get_log_signatures" in v1.allowed_tools


# --- 8: the shared budget is respected (journal steps are LLM calls like any other) ---------------------------------
async def test_the_campaign_budget_stops_a_dynamic_run(tmp_path):
    pricing = PricingTable([ModelPrice("scripted", 0.25, 0.5)])
    b = CampaignBudget(tmp_path / "b.sqlite3", campaign_id="dyn", budget_eur=0.0012, eur_per_usd=1.0, pricing=pricing)
    inner = ScriptedLLM(metrics_policy([]))
    llm = BudgetedLLM(inner, b, agent="metrics_analysis", investigation_id="i1")
    ctx = make_ctx(world("pool"), W)
    agent = MetricsAnalysisAgent(AgentRuntime(llm, build_registry()), DYNAMIC_BUDGET, profile="v3")
    state = await run_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), W)
    s = b.summary()
    assert s["halted"] and s["committed_eur"] <= 0.0012
    # hardening 2026-12-03 (F3): a guard refusal for lack of budget is an explicit "budget_exhausted" (incomplete)
    # run, no longer a generic "failed" one; either way it has no output
    assert state["agent_runs"][-1].status == "budget_exhausted" and state["agent_runs"][-1].output is None
    assert len(inner.calls) == s["requests"].get("settled", 0)          # nothing reached the model unreserved


# --- 9: ground truth stays out of reach ----------------------------------------------------------------------------
def test_prompts_carry_no_scenario_or_root_cause():
    user = render_user_message_v3({"title": "Investigate platform behaviour in this window"},
                                  {"start": "a", "end": "b"}, 24, [], baseline={"start": "c", "end": "d"})
    for text in (SYSTEM_PROMPT_V3, SYSTEM_PROMPT_V2, user):
        assert not any(x in text for x in (*SCENARIO_IDS, *ROOT_CAUSES))


def _loki_ctx(entries, hostile=False) -> ToolContext:
    client = LokiReadClient("http://loki:3100", transport=FakeLoki(entries, hostile=hostile).transport())
    return ToolContext(window=TimeWindow(start=START, end=END), ledger=EvidenceLedger(),
                       sources=ObservabilitySources(loki=LokiSource(client, LokiEvidenceCollector(client))))


async def test_dynamic_log_tools_drop_every_forbidden_entry_even_when_the_query_is_bypassed():
    ctx = _loki_ctx(adversarial_corpus(), hostile=True)          # Loki ignores the query and returns EVERYTHING
    out = []
    out.append((await CountLogsTool().run(CountLogsArgs(service="all", group_by=["event", "level", "error_type"],
                                                         purpose="everything"), ctx)).content)
    out.append((await SearchLogsTool().run(SearchArgs(service="order-service", level="ERROR", limit=20,
                                                      purpose="everything"), ctx)).content)
    text = json.dumps(out)
    assert not DROP_MARKERS.search(text) and "pg_sleep" not in text.lower() and "incident-simulator" not in text


@pytest.mark.parametrize("bad", [{"contains": "scenario"}, {"contains": "fault_injection"}, {"event": "fault_enabled"},
                                 {"contains": "pg_sleep"}, {"excludes": "ground truth"}])
async def test_dynamic_log_filters_cannot_name_the_control_plane(bad):
    ctx = _loki_ctx(honest_corpus())
    with pytest.raises(LogQueryDenied):
        await CountLogsTool().run(CountLogsArgs(service="all", purpose="probe", **bad), ctx)


def test_dynamic_log_tools_carry_no_precomputed_hints():
    import inspect

    from sre_agents.tools.loki.dynamic import LogOverviewTool
    assert "changes_to_report" not in inspect.getsource(LogOverviewTool.run)
    assert "suggested_calls" not in inspect.getsource(LogOverviewTool.run)


# --- Logs v2: a reactive investigation end to end ------------------------------------------------------------------
def logs_policy(trace: list):
    mem: dict[str, Any] = {}

    def rec(*calls):
        trace.extend(c for c in calls if c[0] != JOURNAL_TOOL)
        return turn(*calls)

    def t1(messages, tools):
        return rec(step(hypotheses=[{"id": "h1", "statement": "no new anomaly", "status": "open"},
                                    {"id": "h2", "statement": "new errors in one service", "status": "open"}]),
                   ("count_logs", {"service": "all", "group_by": ["event", "level"], "purpose": "survey all services"}))

    def t2(messages, tools):
        r = latest(messages)["count_logs"]["evidence"][0]
        severe = [x for x in r["rows"] if x["change"] in ("NEW", "UP") and x["level"] in ("WARNING", "ERROR")]
        mem.update(survey=r, severe=severe)
        top = next(x for x in severe if x["level"] == "ERROR")
        mem["top"] = top
        return rec(step(hypotheses=[{"id": "h1", "statement": "no new anomaly", "status": "refuted",
                                     "evidence_ids": [r["evidence_id"]]},
                                    {"id": "h2", "statement": f"{top['service']} {top['event']}", "status": "supported"}],
                        planned_checks=[{"id": "c1", "hypothesis_ids": ["h2"], "kind": "temporal_order",
                                         "goal": "which service logs errors first"},
                                        {"id": "c2", "hypothesis_ids": ["h2"], "kind": "confirm",
                                         "goal": "what the failing entries say"}]),
                   ("log_timeline", {"service": "all", "level": "ERROR", "step_s": 60, "purpose": "who first"}),
                   ("search_logs", {"service": top["service"], "event": top["event"], "limit": 3,
                                    "purpose": "read the entries"}))

    def t3(messages, tools):
        r = latest(messages)
        tl, se = r["log_timeline"]["evidence"][0], r["search_logs"]["evidence"][0]
        mem["fields"] = se["entries"][0]
        return rec(step(resolved_checks=[{"id": "c1", "outcome": "done", "evidence_ids": [tl["evidence_id"]],
                                          "result": "errors start in order-service", "effect": "supports"},
                                         {"id": "c2", "outcome": "done", "evidence_ids": [se["evidence_id"]],
                                          "result": "pool in_use = max", "effect": "supports"}],
                        planned_checks=[{"id": "c3", "hypothesis_ids": ["h2"], "kind": "independent_signal",
                                         "goal": "database side at the same time"}]),
                   ("get_database_logs", {}))

    def t4(messages, tools):
        db = latest(messages)["get_database_logs"]["evidence"][0]
        sv = mem["survey"]
        by_service: dict[str, list] = {}
        for x in mem["severe"]:
            by_service.setdefault(x["service"], []).append(x)
        findings = []
        for i, (svc, rows) in enumerate(sorted(by_service.items()), 1):
            findings.append({"id": f"f{i}", "title": f"new errors in {svc}", "service": svc,
                             "description": f"{len(rows)} new warning-or-error signatures in {svc}",
                             "anomaly_type": "new_error", "confidence": 0.9, "evidence_ids": [sv["evidence_id"]],
                             "justification": "NEW rows of the survey count",
                             "observations": [{"evidence_id": sv["evidence_id"],
                                               "labels": {k: x[k] for k in ("service", "event", "level")},
                                               "incident_count": x["incident"], "baseline_count": x["baseline"],
                                               "change": x["change"]} for x in rows]})
        out = {"status": "anomaly_found",
               "summary": f"anomaly_found: {len(findings)} findings, 0 persistent issues; baseline: unknown.",
               "findings": findings, "baseline_assessment": "unknown",
               "conclusion": {"most_significant": [f["id"] for f in findings],
                              "hypotheses": [{"statement": "the order-service pool may be exhausted (correlation only)",
                                              "supporting_finding_ids": ["f2"] if len(findings) > 1 else ["f1"]}]}}
        return turn(step(resolved_checks=[{"id": "c3", "outcome": "done", "evidence_ids": [db["evidence_id"]],
                                           "result": "slow statements at the same time", "effect": "supports"}],
                         decision="conclude"), ("submit_findings", out))
    return [t1, t2, t3, t4]


async def test_logs_v2_investigates_on_its_own_and_its_report_is_validated():
    trace: list = []
    llm = ScriptedLLM(logs_policy(trace))
    agent = LogsAnalysisAgent(AgentRuntime(llm, build_registry()), version="v2")
    ctx = _loki_ctx(honest_corpus())
    w = TimeWindow(start=START, end=END)
    result, runs = await run_logs_investigation(agent, ctx, "0" * 32, IncidentInput(title="investigate"), w)
    assert result.validation is not None and result.validation.verdict in ("valid", "valid_with_warnings"), \
        result.validation
    tools = [n for n, _ in trace]
    assert tools[0] == "count_logs" and "get_log_overview" not in tools and "get_log_signatures" not in tools
    assert trace[2][1]["service"] == "order-service" and trace[2][1]["event"] == "db_pool_acquire_timeout"
    checks = {c["id"]: c["status"] for c in runs[-1].journal[-1]["checks"]}
    assert checks == {"c1": "done", "c2": "done", "c3": "done"}
    first_user = llm.calls[0].messages[1].content
    assert "Start with the overview" not in first_user and "No query has been run yet" in first_user


async def test_logs_v2_cannot_hide_a_new_error_it_has_seen():
    """The survey showed NEW errors; a 'no_anomaly' submission is rejected by the validator."""
    def t1(messages, tools):
        return turn(step(), ("count_logs", {"service": "all", "group_by": ["event", "level"], "purpose": "survey"}))

    def t2(messages, tools):
        return turn(("submit_findings", {"status": "no_anomaly", "summary": "no_anomaly: 0 findings, 0 persistent "
                                         "issues; baseline: unknown.", "baseline_assessment": "unknown"}))
    global _loki_ctx_ledger
    agent = LogsAnalysisAgent(AgentRuntime(ScriptedLLM([t1, t2, t1, t2]), build_registry()), version="v2")
    ctx = _loki_ctx(honest_corpus())
    _loki_ctx_ledger = ctx.ledger
    _result, _ = await run_logs_investigation(agent, ctx, "0" * 32,
                                              IncidentInput(title="investigate"), TimeWindow(start=START, end=END),
                                              max_attempts=1)
    from sre_agents.agents.logs_analysis.validation import validate_logs_findings
    run = _[-1]
    runs_verdict = validate_logs_findings(run.output, _loki_ctx_ledger, run.evidence_ids,
                                          window=TimeWindow(start=START, end=END))
    codes = {i.code for i in runs_verdict.issues}
    assert run.output.status == "no_anomaly"                       # what the model claimed...
    assert "no_anomaly_with_new_errors" in codes and runs_verdict.verdict == "invalid"   # ...is rejected


# --- validator gap found by the real-data smoke run: a change reported as "flat" -------------------------------------
def test_a_strong_change_cannot_be_reported_as_flat():
    from datetime import UTC, datetime

    from sre_agents.contracts.evidence import Evidence, SeriesSummary
    from sre_agents.contracts.findings import MetricsAnalysisOutput
    from sre_agents.workflow.validation import validate_findings
    led = EvidenceLedger()
    ev = Evidence(evidence_id="ev-0123456789", tool="query_metrics", query_id="dyn.abcdef01.service:db_pool_utilization",
                  description="pool", unit="ratio", promql='service:db_pool_utilization{service="order-service"}',
                  window=W, baseline_window=W.baseline(), step_s=15, executed_at=datetime.now(UTC), status="ok",
                  series=[SeriesSummary(labels={"service": "order-service"}, points=20, incident_mean=0.8095,
                                        incident_min=0.0, incident_max=1.0, incident_last=1.0, baseline_mean=0.0,
                                        baseline_max=0.0, change_ratio=1e6)])
    led.add(ev)

    def out(direction: str, base: float, inc: float):
        return MetricsAnalysisOutput.model_validate({
            "status": "inconclusive", "summary": "x y z",
            "observations": [{"id": "o1", "statement": "pool utilisation", "service": "order-service",
                              "signal": "saturation", "direction": direction, "baseline_value": base,
                              "incident_value": inc, "evidence_ids": ["ev-0123456789"]}]})
    flat = validate_findings(out("flat", 0.0, 0.8095), led, profile="v2")
    assert "change_reported_as_flat" in {i.code for i in flat.issues} and flat.verdict == "invalid"
    up = validate_findings(out("increase", 0.0, 0.8095), led, profile="v2")
    assert "change_reported_as_flat" not in {i.code for i in up.issues}


# --- the campaign runner: modes D (Metrics v3) and E (Logs v2) behind the shared guard --------------------------------
COMPARE = __import__("pathlib").Path(__file__).resolve().parents[2] / "campaign" / "manifest.dynamic-compare-2026-12.json"


def test_the_comparison_manifest_is_disabled_and_never_loosens_a_limit():
    from sre_agents.agents.logs_analysis.agent import DYNAMIC_BUDGET as LOGS_DYN
    from sre_campaign.plan import CampaignManifest, load_manifest
    m = load_manifest(COMPARE)
    assert m.enabled is False and m.provider.model == "gpt-6-luna" and m.budget.cap_eur <= 5.0
    assert m.metrics_dynamic_budget == DYNAMIC_BUDGET and m.logs_dynamic_budget == LOGS_DYN
    assert all(s.repetitions == {"A": 1, "B": 1, "C": 0, "D": 1, "E": 1} for s in m.scenarios)
    data = json.loads(COMPARE.read_text())
    data["metrics_dynamic_budget"]["max_llm_calls"] += 1
    with pytest.raises(Exception, match="loosens the dynamic agent"):
        CampaignManifest.model_validate(data)
    data = json.loads(COMPARE.read_text())
    data["metrics_dynamic_budget"] = None
    with pytest.raises(Exception, match="mode D is planned"):
        CampaignManifest.model_validate(data)


async def test_modes_d_and_e_run_through_the_campaign_runner(tmp_path):
    from sre_campaign.plan import CampaignManifest
    from sre_campaign.runner import Deps, run_campaign
    from sre_campaign.scoring import score_record
    data = json.loads(COMPARE.read_text())
    data.update(enabled=True, provider={"model": "scripted", "temperature": 0.0})
    for s in data["scenarios"]:
        s["repetitions"] = {"D": 1, "E": 1}
    m = CampaignManifest.model_validate(data)
    ds = tmp_path / "ds"
    (ds / "inputs").mkdir(parents=True)
    inc = IncidentInput(title="Investigate platform behaviour in this window", detected_at=END,
                        window={"start": START, "end": END})
    (ds / "inputs" / "W01.json").write_text(inc.model_dump_json())
    (ds / "inputs" / "W01.scenario").write_text("db_pool_exhaustion")
    budget = CampaignBudget(tmp_path / "l.sqlite3", campaign_id="t", budget_eur=1.0, eur_per_usd=1.0,
                            pricing=PricingTable([ModelPrice("scripted", 0.25, 0.5)]))
    deps = Deps(llm_factory=lambda a: ScriptedLLM(metrics_policy([]) if a == "metrics_analysis" else logs_policy([])),
                provider_name="scripted", prometheus=lambda: world("pool").client(),
                loki=lambda: LokiReadClient("http://loki:3100", transport=FakeLoki(honest_corpus()).transport()),
                budget=budget)
    result = await run_campaign(m, ds, tmp_path / "out", deps, execute=True, gate_reasons=[])
    assert sorted(result["done"]) == ["W01-D-r1.json", "W01-E-r1.json"] and result["stopped"] is None
    d = json.loads((tmp_path / "out" / "records" / "W01-D-r1.json").read_text())
    e = json.loads((tmp_path / "out" / "records" / "W01-E-r1.json").read_text())
    assert set(d["agents"]) == {"metrics_dynamic"} and set(e["agents"]) == {"logs_dynamic"}
    assert d["agents"]["metrics_dynamic"]["agent_version"] == "0.3.0" and e["agents"]["logs_dynamic"]["version"] == "v2"
    assert d["agents"]["metrics_dynamic"]["runs"][0]["journal"] and e["agents"]["logs_dynamic"]["runs"][0]["journal"]
    assert d["leak_hits"] == [] and e["leak_hits"] == [] and d["billing"] and e["billing"]
    from sre_eval.ground_truth import EXPECTATIONS
    exp = EXPECTATIONS["database_connection_pool_exhaustion"]
    assert score_record(d, control=False, exp=exp)["metrics_dynamic"]["outcome"] == "CORRECT"
    assert score_record(e, control=False, exp=exp)["logs_dynamic"]["outcome"] in ("LOCALISED", "PARTIAL_LOCALISED")
