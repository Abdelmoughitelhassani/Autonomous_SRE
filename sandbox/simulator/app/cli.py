"""Tiny command-line client for the simulator API (runs inside the container):

    python -m app.cli list
    python -m app.cli show <scenario_id> [--ground-truth]
    python -m app.cli start <scenario_id> [--duration 120] [--param delay_ms=1500 ...]
    python -m app.cli stop <scenario_id>
    python -m app.cli stop-all
    python -m app.cli active

``make sim-*`` / ``.\\make.ps1 sim-*`` wrap these through ``docker compose exec``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any

import httpx


def _client() -> httpx.Client:
    base = os.environ.get("SIMULATOR_URL", f"http://localhost:{os.environ.get('HTTP_PORT', '8000')}")
    token = os.environ.get("INTERNAL_ADMIN_TOKEN", "")
    return httpx.Client(base_url=base, timeout=30.0, headers={"Authorization": f"Bearer {token}"})


def _fail(resp: httpx.Response) -> None:
    try:
        body = resp.json()
    except ValueError:
        body = resp.text
    print(f"error {resp.status_code}: {json.dumps(body, indent=2) if isinstance(body, dict) else body}", file=sys.stderr)
    sys.exit(1)


def _row(cols: list[Any], widths: list[int]) -> str:
    return "  ".join(str(c).ljust(w)[:w] for c, w in zip(cols, widths))


def cmd_list(c: httpx.Client, _: argparse.Namespace) -> None:
    r = c.get("/scenarios")
    if r.status_code != 200:
        _fail(r)
    widths = [26, 10, 8, 8, 44, 28]
    print(_row(["SCENARIO", "CATEGORY", "DIFF.", "ACTIVE", "TARGET", "TUNABLE"], widths))
    for s in r.json()["scenarios"]:
        print(_row([s["scenario_id"], s["category"], s["difficulty"], "yes" if s["active"] else "-", s["target"],
                    ",".join(s["parameters"]) or "-"], widths))


def cmd_show(c: httpx.Client, a: argparse.Namespace) -> None:
    r = c.get(f"/scenarios/{a.scenario_id}", params={"include_ground_truth": str(a.ground_truth).lower()})
    if r.status_code != 200:
        _fail(r)
    print(json.dumps(r.json(), indent=2))


def cmd_start(c: httpx.Client, a: argparse.Namespace) -> None:
    params: dict[str, Any] = {}
    for kv in a.param or []:
        k, _, v = kv.partition("=")
        try:
            params[k] = float(v) if "." in v else int(v)
        except ValueError:
            params[k] = v
    body: dict[str, Any] = {"parameters": params}
    if a.duration:
        body["duration_s"] = a.duration
    r = c.post(f"/scenarios/{a.scenario_id}/start", json=body)
    if r.status_code != 200:
        _fail(r)
    out = r.json()
    run = out["run"]
    print(f"{'started' if out['created'] else 'already active'}: {run['scenario_id']} (run {run['run_id']}), "
          f"expires in {run['remaining_s']}s")
    for act in run["actions"]:
        print(f"  {act['service']:20} {act['fault']:26} {act['status']:8} {json.dumps(act['params'])}")
    print(f"  ground truth: {run['ground_truth']['root_cause']}")


def cmd_stop(c: httpx.Client, a: argparse.Namespace) -> None:
    r = c.post(f"/scenarios/{a.scenario_id}/stop")
    if r.status_code != 200:
        _fail(r)
    out = r.json()
    print(f"{'stopped' if out['was_active'] else 'was not active'}: {out['scenario_id']}")
    for res in out["restored"]:
        print(f"  {res['service']:20} {res['fault']:26} {'restored' if res['restored'] else 'FAILED'} {res['detail']}")


def cmd_stop_all(c: httpx.Client, _: argparse.Namespace) -> None:
    r = c.post("/scenarios/stop-all")
    if r.status_code != 200:
        _fail(r)
    stopped = r.json()["stopped"]
    print(f"stopped {len(stopped)} scenario(s): {', '.join(s['scenario_id'] for s in stopped) or '-'}")


def cmd_active(c: httpx.Client, _: argparse.Namespace) -> None:
    r = c.get("/scenarios/active")
    if r.status_code != 200:
        _fail(r)
    runs = r.json()["active"]
    if not runs:
        print("no active scenario")
        return
    for run in runs:
        started = time.strftime("%H:%M:%S", time.localtime(run["started_at"]))
        print(f"{run['scenario_id']}  run={run['run_id']}  since {started}  remaining {run['remaining_s']}s  "
              f"ground_truth={run['ground_truth']['root_cause']}")
        for act in run["actions"]:
            print(f"  {act['service']:20} {act['fault']:26} status={act['status']:18} observed={act['observed']:11} "
                  f"applied={act['applied_count']} {act['detail']}")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="simctl", description="Incident Simulator control")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    p = sub.add_parser("show")
    p.add_argument("scenario_id")
    p.add_argument("--ground-truth", action="store_true")
    p.set_defaults(fn=cmd_show)
    p = sub.add_parser("start")
    p.add_argument("scenario_id")
    p.add_argument("--duration", type=int, default=0)
    p.add_argument("--param", action="append", help="name=value (must be a tunable parameter)")
    p.set_defaults(fn=cmd_start)
    p = sub.add_parser("stop")
    p.add_argument("scenario_id")
    p.set_defaults(fn=cmd_stop)
    sub.add_parser("stop-all").set_defaults(fn=cmd_stop_all)
    sub.add_parser("active").set_defaults(fn=cmd_active)
    args = ap.parse_args(argv)
    with _client() as c:
        try:
            args.fn(c, args)
        except httpx.HTTPError as exc:
            print(f"simulator unreachable: {exc}", file=sys.stderr)
            sys.exit(2)


if __name__ == "__main__":
    main()
