"""Scenario engine: start / stop / observe scenarios, enforce the safety rules.

Rules the engine guarantees:

* only catalogue scenarios can run (no ad-hoc faults);
* parameter overrides are validated against the scenario's declared bounds;
* two scenarios never share a (service, fault) pair at the same time;
* every run has a TTL - it is restored automatically when it expires;
* ``stop`` is idempotent and always executes the restore actions;
* a background reconciler re-triggers repeating actions (crash loops),
  re-applies faults whose cause is external when the target restarted
  (``restore.reapply_on_restart``), and otherwise records when a fault
  disappeared without the simulator removing it (someone "fixed" it);
* everything the engine does is logged (``scenario_*`` events) and exposed
  as metrics - that is the ground-truth plane, kept separate from the
  symptoms the platform itself produces.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from sre_common.errors import AppError, Conflict, NotFound, ValidationFailed
from sre_common.logging import get_logger
from sre_common.metrics import business_counter, business_gauge

from .models import FaultAction, Scenario, StartRequest
from .transport import FaultTransport, TransportError

log = get_logger("incident-simulator")

SCENARIO_ACTIVE = business_gauge("incident_scenario_active", "1 while the scenario is injected.", ("scenario_id",))
SCENARIO_RUNS = business_counter("incident_scenario_runs_total", "Scenario lifecycle transitions.", ("scenario_id", "outcome"))
ACTION_FAILURES = business_counter("incident_action_failures_total", "Fault actions that could not be applied/restored.",
                                   ("service", "fault", "operation"))


class PreconditionFailed(AppError):
    status_code = 424
    code = "PRECONDITION_FAILED"


class InjectionFailed(AppError):
    status_code = 502
    code = "INJECTION_FAILED"


@dataclass
class ActionState:
    action: FaultAction
    status: str = "pending"          # pending | applied | fired | failed | missing | cleared_externally
    detail: str = ""
    applied_count: int = 0
    last_applied_at: float | None = None
    observed: str = "unknown"        # present | missing | unreachable | n/a

    def as_dict(self) -> dict[str, Any]:
        return {"service": self.action.service, "fault": self.action.fault, "params": self.action.params,
                "repeat_every_s": self.action.repeat_every_s, "status": self.status, "detail": self.detail,
                "applied_count": self.applied_count, "last_applied_at": self.last_applied_at, "observed": self.observed}


@dataclass
class Run:
    run_id: str
    scenario: Scenario
    actions: list[ActionState]
    parameters: dict[str, Any]
    started_at: float
    duration_s: int
    status: str = "active"           # active | stopped | expired
    stopped_at: float | None = None
    stop_reason: str | None = None
    events: list[dict[str, Any]] = field(default_factory=list)

    @property
    def expires_at(self) -> float:
        return self.started_at + self.duration_s

    def event(self, name: str, **detail: Any) -> None:
        self.events.append({"ts": time.time(), "event": name, **detail})
        if len(self.events) > 200:
            del self.events[: len(self.events) - 200]
        log.info(name, scenario_id=self.scenario.scenario_id, run_id=self.run_id, **detail)

    def as_dict(self, include_events: bool = False) -> dict[str, Any]:
        now = time.time()
        d = {"run_id": self.run_id, "scenario_id": self.scenario.scenario_id, "name": self.scenario.name,
             "status": self.status, "lifecycle": self.scenario.lifecycle, "target": self.scenario.target,
             "started_at": self.started_at, "duration_s": self.duration_s, "expires_at": self.expires_at,
             "remaining_s": max(0, round(self.expires_at - now)) if self.status == "active" else 0,
             "stopped_at": self.stopped_at, "stop_reason": self.stop_reason, "parameters": self.parameters,
             "actions": [a.as_dict() for a in self.actions],
             "ground_truth": self.scenario.ground_truth.model_dump()}
        if include_events:
            d["events"] = list(self.events)
        return d


class ScenarioEngine:
    def __init__(self, catalog: dict[str, Scenario], transport: FaultTransport, *, reconcile_interval_s: float = 5.0,
                 history_size: int = 50) -> None:
        self.catalog = catalog
        self.transport = transport
        self.reconcile_interval_s = reconcile_interval_s
        self._runs: dict[str, Run] = {}          # scenario_id -> active run
        self._history: list[Run] = []
        self._history_size = history_size
        self._lock = asyncio.Lock()
        self._task: asyncio.Task | None = None
        for sid in catalog:
            SCENARIO_ACTIVE.labels("incident-simulator", sid).set(0)

    # --- queries ---------------------------------------------------------------------------
    def scenario(self, scenario_id: str) -> Scenario:
        try:
            return self.catalog[scenario_id]
        except KeyError:
            raise NotFound(f"unknown scenario '{scenario_id}'", code="SCENARIO_NOT_FOUND") from None

    def runs(self) -> list[Run]:
        return list(self._runs.values())

    def history(self) -> list[Run]:
        return list(self._history)

    def in_use(self) -> dict[tuple[str, str], str]:
        return {(a.action.service, a.action.fault): r.scenario.scenario_id
                for r in self._runs.values() for a in r.actions}

    # --- start ------------------------------------------------------------------------------
    async def start(self, scenario_id: str, req: StartRequest | None = None) -> tuple[Run, bool]:
        """Returns (run, created).  Starting an active scenario is a no-op (idempotent)."""
        req = req or StartRequest()
        scenario = self.scenario(scenario_id)
        async with self._lock:
            existing = self._runs.get(scenario_id)
            if existing is not None:
                return existing, False
            try:
                actions = scenario.resolve_actions(req.parameters)
            except ValueError as exc:
                raise ValidationFailed(str(exc), code="INVALID_PARAMETERS")
            duration = min(req.duration_s or scenario.default_duration_s, scenario.max_duration_s)
            busy = self.in_use()
            for a in actions:
                owner = busy.get((a.service, a.fault))
                if owner is not None:
                    raise Conflict(f"{a.service}/{a.fault} is already used by scenario '{owner}'", code="SCENARIO_CONFLICT",
                                   details={"service": a.service, "fault": a.fault, "scenario_id": owner})
            run = Run(run_id=uuid.uuid4().hex[:12], scenario=scenario, actions=[ActionState(a) for a in actions],
                      parameters=dict(req.parameters), started_at=time.time(), duration_s=duration)
            # Inject; roll back what was applied if anything fails so the sandbox is never half-broken.
            for st in run.actions:
                try:
                    await self._apply(run, st)
                except TransportError as exc:
                    await self._restore_all(run, reason="rollback")
                    ACTION_FAILURES.labels("incident-simulator", st.action.service, st.action.fault, "enable").inc()
                    log.error("scenario_start_failed", scenario_id=scenario_id, service=exc.service, error=str(exc))
                    if not exc.reachable:
                        raise PreconditionFailed(
                            f"{exc.service} is not reachable - is it running with INTERNAL_ADMIN_ENABLED=true?",
                            details={"service": exc.service, "preconditions": scenario.preconditions}) from exc
                    raise InjectionFailed(str(exc), details={"service": exc.service, "status_code": exc.status_code}) from exc
            self._runs[scenario_id] = run
            SCENARIO_ACTIVE.labels("incident-simulator", scenario_id).set(1)
            SCENARIO_RUNS.labels("incident-simulator", scenario_id, "started").inc()
            run.event("scenario_started", target=scenario.target, duration_s=duration, parameters=run.parameters,
                      ground_truth=scenario.ground_truth.root_cause)
            return run, True

    async def _apply(self, run: Run, st: ActionState) -> None:
        a = st.action
        params = dict(a.params)
        if a.service == "traffic-generator":
            # the generator's own expiry is a second safety net aligned with the scenario TTL
            params["duration_s"] = int(max(1, min(3600, run.expires_at - time.time())))
        await self.transport.enable(a.service, a.fault, params)
        st.applied_count += 1
        st.last_applied_at = time.time()
        one_shot = run.scenario.lifecycle in ("repeating", "one_shot")
        st.status, st.detail = ("fired" if one_shot else "applied"), ""
        st.observed = "n/a" if one_shot else "present"

    # --- stop / restore -------------------------------------------------------------------------
    async def stop(self, scenario_id: str, reason: str = "requested") -> dict[str, Any]:
        """Idempotent: restore actions always run, even if the scenario is not (or no longer) active."""
        scenario = self.scenario(scenario_id)
        async with self._lock:
            run = self._runs.pop(scenario_id, None)
            if run is None:
                run = Run(run_id="-", scenario=scenario, actions=[ActionState(a) for a in scenario.actions],
                          parameters={}, started_at=time.time(), duration_s=0, status="stopped")
                restored = await self._restore_all(run, reason=reason)
                return {"scenario_id": scenario_id, "was_active": False, "restored": restored}
            restored = await self._restore_all(run, reason=reason)
            self._finish(run, "expired" if reason == "ttl_expired" else "stopped", reason)
            return {"scenario_id": scenario_id, "was_active": True, "restored": restored, "run": run.as_dict()}

    async def stop_all(self, reason: str = "stop_all") -> list[dict[str, Any]]:
        results = []
        for sid in list(self._runs):
            results.append(await self.stop(sid, reason=reason))
        return results

    async def _restore_all(self, run: Run, reason: str) -> list[dict[str, Any]]:
        results = []
        for st in run.actions:
            a = st.action
            try:
                await self.transport.disable(a.service, a.fault)
                ok, detail = True, ""
            except TransportError as exc:
                ok, detail = False, str(exc)
                if a.fault == "process_crash" and not exc.reachable:
                    ok, detail = True, "target restarting; nothing to disable"  # self-healing
                else:
                    ACTION_FAILURES.labels("incident-simulator", a.service, a.fault, "disable").inc()
                    log.error("scenario_restore_failed", scenario_id=run.scenario.scenario_id, service=a.service,
                              fault=a.fault, error=str(exc))
            results.append({"service": a.service, "fault": a.fault, "restored": ok, "detail": detail})
        return results

    def _finish(self, run: Run, status: str, reason: str) -> None:
        run.status, run.stopped_at, run.stop_reason = status, time.time(), reason
        SCENARIO_ACTIVE.labels("incident-simulator", run.scenario.scenario_id).set(0)
        SCENARIO_RUNS.labels("incident-simulator", run.scenario.scenario_id, status).inc()
        run.event("scenario_stopped", reason=reason, status=status,
                  duration_s=round(run.stopped_at - run.started_at, 1))
        self._history.append(run)
        if len(self._history) > self._history_size:
            del self._history[: len(self._history) - self._history_size]

    # --- observation ----------------------------------------------------------------------------
    async def observe(self, run: Run) -> None:
        """Refresh ``observed`` on every action by asking the targets what is really enabled."""
        cache: dict[str, dict[str, dict] | None] = {}
        for st in run.actions:
            a = st.action
            if run.scenario.lifecycle in ("repeating", "one_shot"):
                st.observed = "n/a"
                continue
            if a.service not in cache:
                try:
                    cache[a.service] = await self.transport.active(a.service)
                except TransportError:
                    cache[a.service] = None
            listing = cache[a.service]
            st.observed = "unreachable" if listing is None else ("present" if a.fault in listing else "missing")

    async def active(self, verify: bool = True) -> list[dict[str, Any]]:
        runs = self.runs()
        if verify:
            for r in runs:
                await self.observe(r)
        return [r.as_dict() for r in runs]

    # --- reconciliation ------------------------------------------------------------------------
    async def reconcile_once(self) -> None:
        for sid in list(self._runs):
            run = self._runs.get(sid)
            if run is None:
                continue
            if time.time() >= run.expires_at:
                await self.stop(sid, reason="ttl_expired")
                continue
            # Under the lock: a concurrent stop() either happened before (run gone -> skip) or waits
            # until this pass is done, so a stopped scenario can never be re-fired.
            async with self._lock:
                if self._runs.get(sid) is not run:
                    continue
                await self._reconcile_run(run)

    async def _reconcile_run(self, run: Run) -> None:
        now = time.time()
        for st in run.actions:
            a = st.action
            if a.repeat_every_s and st.last_applied_at is not None and now - st.last_applied_at >= a.repeat_every_s:
                try:
                    await self._apply(run, st)
                    run.event("scenario_action_repeated", service=a.service, fault=a.fault, count=st.applied_count)
                except TransportError as exc:
                    st.detail = f"repeat failed: {exc}"  # target probably still restarting: retry soon
                    st.last_applied_at = now - a.repeat_every_s + 2 * self.reconcile_interval_s
        if run.scenario.lifecycle != "continuous":
            return
        await self.observe(run)
        for st in run.actions:
            if st.observed != "missing":
                continue
            if run.scenario.restore.reapply_on_restart:
                try:
                    await self._apply(run, st)
                    run.event("scenario_action_reapplied", service=st.action.service, fault=st.action.fault,
                              message="target restarted; cause is external so the fault is re-injected")
                except TransportError as exc:
                    st.detail = f"reapply failed: {exc}"
            elif st.status != "cleared_externally":
                st.status, st.detail = "cleared_externally", "fault no longer present on the target (restart or manual fix)"
                run.event("scenario_action_cleared_externally", service=st.action.service, fault=st.action.fault)

    async def _loop(self) -> None:
        while True:
            try:
                await self.reconcile_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the reconciler must survive
                log.error("reconcile_failed", error=str(exc), error_type=type(exc).__name__)
            await asyncio.sleep(self.reconcile_interval_s)

    def start_background(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._loop(), name="scenario-reconciler")

    async def stop_background(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    # --- start-up hygiene -------------------------------------------------------------------------
    async def sweep_orphans(self, clear: bool) -> dict[str, list[str]]:
        """Faults left behind by a previous simulator process (or enabled by hand)."""
        services = sorted({a.service for s in self.catalog.values() for a in s.actions})
        found: dict[str, list[str]] = {}
        for svc in services:
            try:
                listing = await self.transport.active(svc)
            except TransportError:
                listing = None
            if listing:
                found[svc] = sorted(listing)
                if clear:
                    try:
                        await self.transport.clear(svc)
                    except TransportError as exc:
                        log.error("orphan_clear_failed", service=svc, error=str(exc))
        if found:
            log.warning("orphaned_faults_detected", faults=found, cleared=clear)
        return found
