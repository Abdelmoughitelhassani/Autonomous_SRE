"""Incident Simulator: catalogue validation, scenario engine (with an in-memory
transport), safety rules and the control API."""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sandbox.simulator.app.catalog import CATALOG, SCENARIOS
from sandbox.simulator.app.engine import ScenarioEngine
from sandbox.simulator.app.models import FaultAction, ParamSpec, Scenario, StartRequest
from sandbox.simulator.app.transport import TransportError
from sre_common.errors import Conflict, NotFound, ValidationFailed
from sre_common.faults import KNOWN_FAULTS, FaultRegistry

SERVICE_FAULTS = {"payment-service": {"payment_provider_degraded"}}  # registered by the service itself
TRAFFIC_FAULTS = {"load"}


# --- catalogue --------------------------------------------------------------------------------------
def test_catalogue_is_well_formed():
    assert len(SCENARIOS) >= 8
    assert len({s.scenario_id for s in SCENARIOS}) == len(SCENARIOS)
    assert len({s.ground_truth.root_cause for s in SCENARIOS}) == len(SCENARIOS), "ground truths must be distinct"
    for s in SCENARIOS:
        assert s.expected_symptoms and s.acceptable_remediations and s.recovery_criteria
        assert s.ground_truth.root_cause not in s.public()["description"]  # not leaked through the description
        assert "ground_truth" not in s.public()
        assert {"metric", "log"} <= {sym.signal for sym in s.expected_symptoms} or s.scenario_id == "traffic_spike"


def test_every_action_uses_an_allowlisted_validated_fault():
    reg = FaultRegistry("check")
    for s in SCENARIOS:
        for a in s.actions:
            if a.service == "traffic-generator":
                assert a.fault in TRAFFIC_FAULTS
                continue
            allowed = set(KNOWN_FAULTS) | SERVICE_FAULTS.get(a.service, set())
            assert a.fault in allowed, f"{s.scenario_id}: {a.service}/{a.fault} is not a known fault"
            if a.fault in KNOWN_FAULTS:
                reg.validate(a.fault, a.params)   # bounds hold for the catalogue defaults
        for name, spec in s.parameters.items():
            assert spec.minimum <= spec.default <= spec.maximum, f"{s.scenario_id}.{name}"


def test_scenario_model_rejects_unsafe_definitions():
    base = CATALOG["inventory_latency"].model_dump()
    with pytest.raises(ValueError):
        Scenario(**{**base, "actions": [{"service": "postgres", "fault": "latency", "params": {}}]})
    with pytest.raises(ValueError):
        Scenario(**{**base, "parameters": {"nope": ParamSpec(description="x", default=1, minimum=0, maximum=2)}})
    with pytest.raises(ValueError):
        Scenario(**{**base, "default_duration_s": 3600, "max_duration_s": 60})
    with pytest.raises(ValueError):
        Scenario(**{**base, "shell": "rm -rf /"})


def test_parameter_overrides_are_bounded():
    s = CATALOG["inventory_latency"]
    assert s.resolve_actions({"delay_ms": 500})[0].params["delay_ms"] == 500
    with pytest.raises(ValueError):
        s.resolve_actions({"delay_ms": 10 ** 6})
    with pytest.raises(ValueError):
        s.resolve_actions({"route": "/"})          # not tunable
    with pytest.raises(ValueError):
        s.resolve_actions({"delay_ms": "500"})     # wrong type


# --- engine ------------------------------------------------------------------------------------------
class FakeTransport:
    """Records what the engine asks of each target; can simulate outages and restarts."""

    def __init__(self) -> None:
        self.faults: dict[str, dict[str, dict[str, Any]]] = {}
        self.calls: list[tuple] = []
        self.down: set[str] = set()
        self.crashes = 0

    async def enable(self, service, fault, params):
        self.calls.append(("enable", service, fault, dict(params)))
        if service in self.down:
            raise TransportError(service, f"{service} unreachable", reachable=False)
        if fault == "process_crash":
            self.crashes += 1
            return {"name": fault}
        self.faults.setdefault(service, {})[fault] = dict(params)
        return {"name": fault, "params": params}

    async def disable(self, service, fault):
        self.calls.append(("disable", service, fault))
        if service in self.down:
            raise TransportError(service, f"{service} unreachable", reachable=False)
        self.faults.get(service, {}).pop(fault, None)

    async def clear(self, service):
        self.calls.append(("clear", service))
        self.faults.pop(service, None)

    async def active(self, service):
        if service in self.down:
            return None
        return dict(self.faults.get(service, {}))

    async def aclose(self):
        pass


@pytest.fixture
def engine():
    t = FakeTransport()
    return ScenarioEngine(CATALOG, t, reconcile_interval_s=0.01), t


def test_start_stop_restores_and_is_idempotent(engine):
    eng, t = engine

    async def run():
        run_, created = await eng.start("db_pool_exhaustion")
        assert created and run_.status == "active"
        assert t.faults["order-service"]["db_pool_exhaustion"] == {"held_connections": 10}
        again, created = await eng.start("db_pool_exhaustion")
        assert not created and again is run_
        assert t.calls.count(("enable", "order-service", "db_pool_exhaustion", {"held_connections": 10})) == 1
        active = await eng.active()
        assert active[0]["actions"][0]["observed"] == "present"
        assert active[0]["ground_truth"]["root_cause"] == "database_connection_pool_exhaustion"

        res = await eng.stop("db_pool_exhaustion")
        assert res["was_active"] and res["restored"][0]["restored"]
        assert t.faults["order-service"] == {}
        assert eng.runs() == [] and eng.history()[-1].status == "stopped"
        res = await eng.stop("db_pool_exhaustion")            # idempotent: restore runs again, no error
        assert not res["was_active"] and res["restored"][0]["restored"]

    asyncio.run(run())


def test_unknown_scenario_and_bad_parameters(engine):
    eng, _ = engine
    with pytest.raises(NotFound):
        asyncio.run(eng.start("disk_full"))
    with pytest.raises(NotFound):
        asyncio.run(eng.stop("disk_full"))
    with pytest.raises(ValidationFailed):
        asyncio.run(eng.start("cpu_saturation", StartRequest(parameters={"workers": 99})))
    with pytest.raises(ValidationFailed):
        asyncio.run(eng.start("cpu_saturation", StartRequest(parameters={"exec": "sh"})))
    assert eng.runs() == []


def test_overrides_and_ttl_are_applied(engine):
    eng, t = engine

    async def run():
        run_, _ = await eng.start("inventory_latency", StartRequest(duration_s=60, parameters={"delay_ms": 1200}))
        assert run_.duration_s == 60 and t.faults["inventory-service"]["latency"]["delay_ms"] == 1200
        await eng.stop("inventory_latency")
        run_, _ = await eng.start("service_crash_loop", StartRequest(duration_s=3600))
        assert run_.duration_s == CATALOG["service_crash_loop"].max_duration_s   # capped
        await eng.stop("service_crash_loop")

    asyncio.run(run())


def test_conflicting_scenarios_are_rejected(engine):
    eng, t = engine
    extra = CATALOG["cpu_saturation"].model_copy(update={"scenario_id": "cpu_saturation_copy"})
    eng.catalog["cpu_saturation_copy"] = extra

    async def run():
        await eng.start("cpu_saturation")
        with pytest.raises(Conflict):
            await eng.start("cpu_saturation_copy")
        await eng.start("inventory_latency")                   # different target/fault: fine
        assert {r.scenario.scenario_id for r in eng.runs()} == {"cpu_saturation", "inventory_latency"}
        stopped = await eng.stop_all()
        assert len(stopped) == 2 and eng.runs() == [] and all(v == {} for v in t.faults.values())

    asyncio.run(run())


def test_failed_injection_rolls_back(engine):
    eng, t = engine
    t.down.add("traffic-generator")
    with pytest.raises(Exception) as exc:
        asyncio.run(eng.start("traffic_spike"))
    assert exc.value.status_code == 424           # precondition: the generator is not running
    assert eng.runs() == []
    assert ("disable", "traffic-generator", "load") in t.calls   # rollback attempted


def test_ttl_expiry_restores_automatically(engine):
    eng, t = engine

    async def run():
        run_, _ = await eng.start("cpu_saturation", StartRequest(duration_s=10))
        run_.started_at -= 11                                   # pretend it expired
        await eng.reconcile_once()
        assert eng.runs() == [] and t.faults["order-service"] == {}
        assert eng.history()[-1].stop_reason == "ttl_expired"

    asyncio.run(run())


def test_traffic_spike_duration_follows_the_scenario_ttl(engine):
    eng, t = engine

    async def run():
        await eng.start("traffic_spike", StartRequest(duration_s=120, parameters={"multiplier": 2.5}))
        params = t.faults["traffic-generator"]["load"]
        assert params["multiplier"] == 2.5 and 115 <= params["duration_s"] <= 120
        res = await eng.stop("traffic_spike")
        assert res["restored"][0]["restored"]

    asyncio.run(run())


def test_crash_loop_repeats_until_stopped(engine):
    eng, t = engine

    async def run():
        run_, _ = await eng.start("service_crash_loop")
        assert t.crashes == 1
        st = run_.actions[0]
        st.last_applied_at -= 46
        t.down.add("payment-service")            # still restarting: the retry must not blow up
        await eng.reconcile_once()
        assert t.crashes == 1 and "repeat failed" in st.detail
        t.down.discard("payment-service")
        st.last_applied_at -= 46
        await eng.reconcile_once()
        assert t.crashes == 2 and st.applied_count == 2
        t.down.add("payment-service")            # stopping while the target is down is still a success
        res = await eng.stop("service_crash_loop")
        assert res["restored"][0]["restored"]

    asyncio.run(run())


def test_stop_during_reconcile_never_refires_a_crash(engine):
    """A stop that lands while the reconciler is busy with another run must win: no crash after stop."""
    eng, t = engine
    gate = asyncio.Event()
    original_active = t.active

    async def blocking_active(service):
        if service == "order-service":
            await gate.wait()
        return await original_active(service)

    t.active = blocking_active

    async def run():
        await eng.start("cpu_saturation")            # processed first by the reconciler (blocks on gate)
        run_, _ = await eng.start("service_crash_loop")
        run_.actions[0].last_applied_at -= 60        # due for a repeat
        task = asyncio.create_task(eng.reconcile_once())
        await asyncio.sleep(0.05)                    # reconciler is now inside observe(cpu_saturation)
        stop = asyncio.create_task(eng.stop("service_crash_loop"))
        await asyncio.sleep(0.05)
        gate.set()
        await task
        await stop
        assert t.crashes == 1, "the stopped crash loop must not be re-fired"
        await eng.stop_all()

    asyncio.run(run())


def test_reconciler_reapplies_external_causes_and_records_internal_fixes(engine):
    eng, t = engine

    async def run():
        # external cause (PSP outage): a restart of payment-service must not "fix" it
        run_, _ = await eng.start("payment_provider_outage")
        t.faults["payment-service"].clear()      # the process restarted with an empty registry
        await eng.reconcile_once()
        assert "payment_provider_degraded" in t.faults["payment-service"]
        assert any(e["event"] == "scenario_action_reapplied" for e in run_.events)
        # internal cause (leaked pool): a restart genuinely fixes it -> recorded, not re-injected
        run2, _ = await eng.start("db_pool_exhaustion")
        t.faults["order-service"].clear()
        await eng.reconcile_once()
        assert "db_pool_exhaustion" not in t.faults["order-service"]
        assert run2.actions[0].status == "cleared_externally"
        assert run2.status == "active"           # the run stays open until stopped / expired
        await eng.stop_all()

    asyncio.run(run())


def test_orphan_sweep_clears_leftovers(engine):
    eng, t = engine
    t.faults["order-service"] = {"cpu_burn": {"workers": 2}}
    found = asyncio.run(eng.sweep_orphans(clear=True))
    assert found == {"order-service": ["cpu_burn"]}
    assert ("clear", "order-service") in t.calls and "order-service" not in t.faults


# --- API ----------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def api():
    import os
    os.environ["INTERNAL_ADMIN_TOKEN"] = "sim-secret"
    from sandbox.simulator.app import main as sim_main

    transport = FakeTransport()

    async def startup(app):
        app.state.transport = transport
        app.state.engine = ScenarioEngine(CATALOG, transport, reconcile_interval_s=0.05)

    sim_main.settings = sim_main.Settings(internal_admin_token="sim-secret")
    app = sim_main.create_app(sim_main.settings, title="sim", on_startup=startup)
    app.include_router(sim_main.router)
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c, transport


AUTH = {"Authorization": "Bearer sim-secret"}


def test_api_requires_token(api):
    c, _ = api
    assert c.get("/scenarios").status_code == 401
    assert c.post("/scenarios/cpu_saturation/start", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_api_lists_without_ground_truth_by_default(api):
    c, _ = api
    body = c.get("/scenarios", headers=AUTH).json()
    assert body["count"] == len(CATALOG)
    assert all("ground_truth" not in s and not s["active"] for s in body["scenarios"])
    full = c.get("/scenarios/network_latency", headers=AUTH).json()
    assert "ground_truth" not in full and full["expected_symptoms"] and full["restore"]["reapply_on_restart"]
    gt = c.get("/scenarios/network_latency/ground-truth", headers=AUTH).json()
    assert gt["ground_truth"]["root_cause"] == "network_latency_between_services"
    assert gt["ineffective_remediations"]
    assert c.get("/scenarios/nope", headers=AUTH).status_code == 404


def test_api_start_active_stop_flow(api):
    c, t = api
    r = c.post("/scenarios/db_slow_queries/start", json={"duration_s": 120, "parameters": {"delay_ms": 300}}, headers=AUTH)
    assert r.status_code == 200 and r.json()["created"], r.text
    assert t.faults["inventory-service"]["db_slow_query"]["delay_ms"] == 300
    r = c.post("/scenarios/db_slow_queries/start", headers=AUTH)
    assert r.status_code == 200 and not r.json()["created"]
    active = c.get("/scenarios/active", headers=AUTH).json()
    assert active["count"] == 1 and active["active"][0]["actions"][0]["observed"] == "present"
    assert c.get("/metrics").text.count('incident_scenario_active{scenario_id="db_slow_queries",service="incident-simulator"} 1.0') == 1
    r = c.post("/scenarios/db_slow_queries/stop", headers=AUTH)
    assert r.status_code == 200 and r.json()["was_active"]
    assert c.get("/scenarios/active", headers=AUTH).json()["count"] == 0
    assert c.get("/scenarios/history", headers=AUTH).json()["runs"][0]["events"][0]["event"] == "scenario_started"
    r = c.post("/scenarios/cpu_saturation/start", json={"parameters": {"workers": 40}}, headers=AUTH)
    assert r.status_code == 422 and r.json()["error"]["code"] == "INVALID_PARAMETERS"
    assert c.post("/scenarios/nope/start", headers=AUTH).status_code == 404
    assert c.post("/scenarios/stop-all", headers=AUTH).status_code == 200


def test_api_stop_all_and_conflict(api):
    c, t = api
    assert c.post("/scenarios/cpu_saturation/start", headers=AUTH).status_code == 200
    assert c.post("/scenarios/inventory_latency/start", headers=AUTH).status_code == 200
    body = c.post("/scenarios/stop-all", headers=AUTH).json()
    assert {s["scenario_id"] for s in body["stopped"]} == {"cpu_saturation", "inventory_latency"}
    assert all(v == {} for v in t.faults.values())
