"""incident-simulator: controlled, reproducible, observable incidents for the sandbox.

    GET    /scenarios                      catalogue (ground truth omitted; ?include_ground_truth=true)
    GET    /scenarios/active               running scenarios, with what the targets really report
    GET    /scenarios/history              last finished runs
    GET    /scenarios/{id}                 full definition (symptoms, remediations, recovery, restore)
    GET    /scenarios/{id}/ground-truth    the root cause - for the evaluation framework only
    POST   /scenarios/{id}/start           inject   {"duration_s": 300, "parameters": {...}}
    POST   /scenarios/{id}/stop            restore  (idempotent)
    POST   /scenarios/stop-all             restore everything

Every route needs ``Authorization: Bearer <INTERNAL_ADMIN_TOKEN>``.  The
service is only started with the ``simulator`` compose profile, listens on
localhost only, and can only talk to the allowlisted sandbox components.
"""

from __future__ import annotations

import hmac

import httpx
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, status

from sre_common.app import ServiceContext, create_app, run

from .catalog import CATALOG
from .engine import ScenarioEngine
from .models import StartRequest
from .settings import Settings
from .transport import HttpFaultTransport

settings = Settings()
router = APIRouter(prefix="/scenarios", tags=["scenarios"])


def _engine(request: Request) -> ScenarioEngine:
    return request.app.state.engine


async def require_token(request: Request) -> None:
    token = settings.api_token
    given = request.headers.get("authorization", "")
    if not token or not hmac.compare_digest(given.encode(), f"Bearer {token}".encode()):   # constant time
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid simulator token")


@router.get("", dependencies=[Depends(require_token)])
async def list_scenarios(request: Request, include_ground_truth: bool = False) -> dict:
    eng = _engine(request)
    active = {r.scenario.scenario_id for r in eng.runs()}
    items = []
    for s in eng.catalog.values():
        item = s.summary()
        item["active"] = s.scenario_id in active
        if include_ground_truth:
            item["ground_truth"] = s.ground_truth.model_dump()
        items.append(item)
    return {"scenarios": items, "count": len(items)}


@router.get("/active", dependencies=[Depends(require_token)])
async def active_scenarios(request: Request, verify: bool = True) -> dict:
    runs = await _engine(request).active(verify=verify)
    return {"active": runs, "count": len(runs)}


@router.get("/history", dependencies=[Depends(require_token)])
async def history(request: Request) -> dict:
    return {"runs": [r.as_dict(include_events=True) for r in reversed(_engine(request).history())]}


@router.post("/stop-all", dependencies=[Depends(require_token)])
async def stop_all(request: Request) -> dict:
    return {"stopped": await _engine(request).stop_all()}


@router.get("/{scenario_id}", dependencies=[Depends(require_token)])
async def get_scenario(request: Request, scenario_id: str, include_ground_truth: bool = False) -> dict:
    s = _engine(request).scenario(scenario_id)
    return s.model_dump() if include_ground_truth else s.public()


@router.get("/{scenario_id}/ground-truth", dependencies=[Depends(require_token)])
async def ground_truth(request: Request, scenario_id: str) -> dict:
    s = _engine(request).scenario(scenario_id)
    return {"scenario_id": s.scenario_id, "ground_truth": s.ground_truth.model_dump(),
            "acceptable_remediations": [r.model_dump() for r in s.acceptable_remediations],
            "ineffective_remediations": [r.model_dump() for r in s.evaluation.ineffective_remediations],
            "recovery_criteria": [c.model_dump() for c in s.recovery_criteria]}


@router.post("/{scenario_id}/start", dependencies=[Depends(require_token)])
async def start_scenario(request: Request, scenario_id: str, body: StartRequest | None = None) -> dict:
    run_, created = await _engine(request).start(scenario_id, body)
    return {"created": created, "run": run_.as_dict()}


@router.post("/{scenario_id}/stop", dependencies=[Depends(require_token)])
async def stop_scenario(request: Request, scenario_id: str) -> dict:
    return await _engine(request).stop(scenario_id)


# --- lifecycle --------------------------------------------------------------------------------------
def _health_check(url: str):
    async def check() -> bool:
        try:
            async with httpx.AsyncClient(timeout=2.0) as c:
                return (await c.get(f"{url}/health")).status_code == 200
        except httpx.HTTPError:
            return False
    return check


async def on_startup(app: FastAPI) -> None:
    ctx: ServiceContext = app.state.ctx
    if not settings.api_token:
        ctx.log.error("simulator_token_missing", message="set INTERNAL_ADMIN_TOKEN; every request will be rejected")
    transport = HttpFaultTransport(settings.targets(), settings.internal_admin_token)
    engine = ScenarioEngine(CATALOG, transport, reconcile_interval_s=settings.reconcile_interval_s)
    app.state.transport, app.state.engine = transport, engine
    for name, url in settings.targets().items():
        if name != "traffic-generator":  # optional component (profile)
            ctx.health.add_dependency(name, _health_check(url), critical=False)
    ctx.log.info("scenario_catalog_loaded", scenarios=sorted(CATALOG), targets=sorted(settings.targets()))
    await engine.sweep_orphans(clear=settings.clear_orphans_on_start)
    engine.start_background()


async def on_shutdown(app: FastAPI) -> None:
    engine: ScenarioEngine = app.state.engine
    await engine.stop_background()
    if settings.restore_on_shutdown and engine.runs():
        await engine.stop_all(reason="simulator_shutdown")
    await app.state.transport.aclose()


app = create_app(settings, title="Incident Simulator", on_startup=on_startup, on_shutdown=on_shutdown)
app.include_router(router)

if __name__ == "__main__":
    run(app, settings)
