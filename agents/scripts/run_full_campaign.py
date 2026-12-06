"""Controlled multi-incident collection campaign on the LOCAL sandbox (no LLM, no external API).

    python -I -B scripts/run_full_campaign.py preflight
    python -I -B scripts/run_full_campaign.py run --campaign DIR          (DIR holds plan.json and FROZEN.json)
    python -I -B scripts/run_full_campaign.py build-windows --campaign DIR

* Scenarios are started/stopped ONLY through the simulator's official CLI
  (``docker compose exec -T incident-simulator python -m app.cli ...``): the bearer token never leaves the container.
* Prometheus and Loki are only read (GET).  Nothing in the services, their configuration or retention is changed.
* One scenario at a time.  Before each run: no active scenario, no fault hook active, every target up and ready, no
  firing alert, the cool-down after the previous confirmed recovery elapsed.  After each run: stop, verify the
  scenario is gone, then wait for the catalogue's recovery criteria (all checks green twice, 30 s apart).  Any
  failure -> ``stop-all`` and the campaign stops (data already collected are kept).
* Every scenario has a TTL (window + 60 s) as a safety net in case this process dies.
* The timeline (scenario ids, run ids, parameters, raw CLI output) is EVALUATOR-ONLY: it lives in ``runs/`` and is
  never given to an agent.  ``build-windows`` turns it into neutral ``incident.json`` inputs (same title for every
  window, no scenario name, neutral window ids) and a separate evaluator-only ``labels/window_labels.json``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
AGENTS = REPO / "agents"
PROM = "http://localhost:9090"
LOKI = "http://localhost:3100"
APP = ("api-gateway", "order-service", "payment-service", "inventory-service")
SIM_CLI = ["docker", "compose", "exec", "-T", "incident-simulator", "python", "-m", "app.cli"]
NEUTRAL_TITLE = "Investigate platform behaviour in this window"

RECOVERY = {   # simulator catalogue recovery criteria (+ generic checks in healthy())
    "db_pool_exhaustion": [
        ('max(db_pool_connections{service="order-service",state="in_use"})', "<", 8),
        ('sum(rate(db_pool_acquire_timeouts_total{service="order-service"}[1m]))', "==", 0)],
    "db_slow_queries": [
        ('histogram_quantile(0.95, sum by (le) (rate(db_query_duration_seconds_bucket{service="inventory-service",'
         'operation=~"products.*"}[1m])))', "<", 0.05),
        ('max(service:http_latency_p95:rate1m{service="inventory-service"})', "<", 0.3)],
    "payment_provider_outage": [
        ('sum(rate(payment_provider_requests_total{outcome="timeout"}[1m]))', "<", 0.01),
        ("min(business:payment_success_ratio:rate5m)", ">", 0.9)],
    # added 2026-11-25 for the 8-scenario campaign, from sandbox/simulator/app/catalog.py recovery_criteria
    "inventory_latency": [
        ('max(service:http_latency_p95:rate1m{service="inventory-service"})', "<", 0.3),
        ('sum(rate(http_client_errors_total{service="order-service",target="inventory-service"}[1m]))', "==", 0)],
    "network_latency": [
        ('sum(rate(http_client_errors_total{service="order-service",target="inventory-service"}[1m]))', "==", 0),
        ('max(service_target:http_client_latency_p95:rate1m{service="order-service",target="inventory-service"})',
         "<", 0.3)],
    "service_crash_loop": [
        ('sum(increase(container_restarts_total{container_name="payment-service"}[3m]))', "==", 0),
        ('min_over_time(up{job="payment-service"}[3m])', "==", 1),
        ("max(orders_pending_payment)", "<", 5)],
    "cpu_saturation": [
        # the docker_stats metric is a PERCENT (catalogue writes 0.3 as a ratio) and spiky on WSL: 2 min average
        ('avg_over_time(container_cpu_utilization_ratio{container_name="order-service"}[2m])', "<", 30),
        ('max(service:http_latency_p95:rate1m{service="order-service"})', "<", 0.5)],
    "traffic_spike": [   # catalogue: "< 2x baseline"; full-2026-11-25b runs a steady 3 rps baseline
        ("max(traffic_target_rps)", "<", 6),
        ('max(service:http_latency_p95:rate1m{service="api-gateway"})', "<", 1)],
}


def now() -> float:
    return time.time()


def iso(t: float) -> str:
    return dt.datetime.fromtimestamp(t, dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def get(base: str, path: str, **params) -> dict:
    with urllib.request.urlopen(f"{base}{path}?{urllib.parse.urlencode(params)}", timeout=30) as r:
        return json.load(r)


def promq(q: str, t: float | None = None) -> list:
    p = {"query": q} | ({"time": f"{t:.3f}"} if t else {})
    return get(PROM, "/api/v1/query", **p)["data"]["result"]


def scalar(q: str) -> float | None:
    r = promq(q)
    return float(r[0]["value"][1]) if r else None


def sim(*args: str) -> tuple[int, str]:
    p = subprocess.run(SIM_CLI + list(args), cwd=REPO, capture_output=True, text=True, timeout=120)
    return p.returncode, (p.stdout + p.stderr).strip()


def healthy() -> dict:
    """Generic state of the sandbox (read-only)."""
    up = {r["metric"]["job"]: float(r["value"][1]) for r in
          promq('up{job=~"api-gateway|order-service|payment-service|inventory-service|postgres"}')}
    ready = {r["metric"]["service"]: float(r["value"][1]) for r in
             promq('min by (service) (service_ready{service=~"api-gateway|order-service|payment-service|inventory-service"})')}
    firing = sorted({f"{r['metric'].get('alertname')}{{{r['metric'].get('service') or r['metric'].get('job', '')}}}"
                     for r in promq('ALERTS{alertstate="firing"}')})
    faults = scalar("sum(fault_injection_active)")
    code, out = sim("active")
    return {"t": iso(now()), "up": up, "ready": ready, "firing_alerts": firing, "fault_hooks_active": faults,
            "simulator_active": out if code == 0 else f"CLI error {code}",
            "gateway_rps": scalar('sum(service:http_requests:rate1m{service="api-gateway"})'),
            "traffic_actual_rps": scalar("max(traffic_actual_rps)"), "traffic_target_rps": scalar("max(traffic_target_rps)")}


def is_green(h: dict, require_no_firing: bool = True) -> list[str]:
    bad = []
    if len(h["up"]) < 5 or any(v != 1 for v in h["up"].values()):
        bad.append(f"up {h['up']}")
    if len(h["ready"]) < 4 or any(v != 1 for v in h["ready"].values()):
        bad.append(f"ready {h['ready']}")
    if h["fault_hooks_active"] not in (None, 0.0):
        bad.append(f"fault hooks active {h['fault_hooks_active']}")
    if "no active scenario" not in h["simulator_active"]:
        bad.append("simulator reports an active scenario")
    if require_no_firing and h["firing_alerts"]:
        bad.append(f"firing {h['firing_alerts']}")
    return bad


def criteria_ok(scenario: str) -> list[str]:
    bad = []
    for q, op, v in RECOVERY.get(scenario, []):
        x = scalar(q)
        if x is None or math.isnan(x):
            continue      # no samples (e.g. no catalogue query in the last minute): not a failure signal
        if not {"<": x < v, ">": x > v, "==": x == v}[op]:
            bad.append(f"{q} = {x:.4g} (want {op} {v})")
    return bad


class Campaign:
    def __init__(self, root: Path):
        self.root = root
        self.plan = json.loads((root / "plan.json").read_text(encoding="utf-8"))
        self.runs = root / "runs"
        self.timeline = self.runs / "timeline.jsonl"
        self.last_tick = now()

    def log(self, event: str, **kw) -> None:
        rec = {"t": iso(now()), "event": event, **kw}
        with self.timeline.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(rec) + "\n")
        print(f"{rec['t']} {event} {json.dumps(kw)[:300]}", flush=True)

    def sleep_until(self, t: float) -> None:
        while (left := t - now()) > 0:
            time.sleep(min(5.0, left))
            jump = now() - self.last_tick
            if jump > 30:                       # host suspended / clock jump: record it, the window will be flagged
                self.log("clock_jump", seconds=round(jump, 1))
            self.last_tick = now()

    def wait_green(self, timeout_s: float, require_no_firing: bool, scenario: str | None = None) -> dict:
        deadline, streak, h = now() + timeout_s, 0, {}
        while now() < deadline:
            h = healthy()
            bad = is_green(h, require_no_firing) + (criteria_ok(scenario) if scenario else [])
            streak = streak + 1 if not bad else 0
            if streak >= 2:
                return h
            self.sleep_until(now() + 30)
        raise RuntimeError(f"not green after {timeout_s}s: {is_green(h, require_no_firing)} "
                           f"{criteria_ok(scenario) if scenario else ''}")

    def abort(self, reason: str) -> None:
        code, out = sim("stop-all")
        self.log("abort", reason=reason, stop_all_exit=code, stop_all_output=out)
        try:
            self.log("state_after_abort", **healthy())
        except Exception as exc:  # noqa: BLE001 - best effort
            self.log("state_after_abort_failed", error=str(exc))

    def run(self) -> int:
        self.runs.mkdir()
        p = self.plan
        self.log("campaign_start", plan=p)
        try:
            self.log("preflight", **healthy())
            last_recovery = now() - p["cooldown_after_recovery_s"]
            traffic_start = p["traffic_started_at"]
            for i, item in enumerate(p["sequence"], 1):
                d = p["window_s"][item]
                earliest = max(last_recovery + p["cooldown_after_recovery_s"],
                               dt.datetime.fromisoformat(traffic_start.replace("Z", "+00:00")).timestamp()
                               + p["min_traffic_warmup_s"])
                self.sleep_until(earliest)
                if item == "control":
                    h = healthy()                 # controls are NOT selected on alerts (no selection bias)
                    bad = is_green(h, require_no_firing=False)
                    if bad:
                        raise RuntimeError(f"sandbox not in a no-injection state before control: {bad}")
                    t0 = math.ceil(now())
                    self.log("control_start", block=i, baseline_start=iso(t0), window_s=d, state=h)
                    self.sleep_until(t0 + 2 * d)
                    h2 = healthy()
                    self.log("control_end", block=i, test_end=iso(t0 + 2 * d), state=h2)
                    if is_green(h2, require_no_firing=False):
                        raise RuntimeError(f"no-injection state lost during control: {is_green(h2, False)}")
                    last_recovery = now() - p["cooldown_after_recovery_s"]   # no fault: no cool-down needed
                    continue
                h = self.wait_green(p["precondition_timeout_s"], require_no_firing=True)
                t0 = math.ceil(now())
                test_start = t0 + d
                inj_at = test_start + p["injection_offset_s"]
                self.log("run_baseline_start", block=i, scenario=item, baseline_start=iso(t0), window_s=d, state=h)
                self.sleep_until(inj_at)
                params = p.get("scenario_params", {}).get(item, {})
                args = ["start", item, "--duration", str(d + 60)] + [x for k, v in params.items() for x in ("--param", f"{k}={v}")]
                t_cmd = now()
                code, out = sim(*args)
                self.log("scenario_start_cmd", block=i, scenario=item, at=iso(t_cmd), exit=code, output=out,
                         ttl_s=d + 60, params=params)
                if code != 0 or "started:" not in out:
                    raise RuntimeError(f"start failed: {out[:200]}")
                stop_at = test_start + d
                while now() < stop_at:            # watch the run: the scenario must stay alone and active
                    self.sleep_until(min(stop_at, now() + 60))
                    code, act = sim("active")
                    lines = [x for x in act.splitlines() if x and not x.startswith(" ")]
                    if code != 0 or len(lines) != 1 or not lines[0].startswith(item):
                        raise RuntimeError(f"unexpected active state during run: {act[:300]}")
                code, out = sim("stop", item)
                self.log("scenario_stop_cmd", block=i, scenario=item, at=iso(now()), exit=code, output=out)
                if code != 0 or "FAILED" in out:
                    raise RuntimeError(f"stop failed: {out[:200]}")
                self.sleep_until(now() + p["post_stop_observation_s"])
                h = self.wait_green(p["recovery_timeout_s"], require_no_firing=True, scenario=item)
                last_recovery = now()
                self.log("recovery_confirmed", block=i, scenario=item, at=iso(last_recovery), state=h,
                         criteria=[q for q, _, _ in RECOVERY.get(item, [])])
            self.log("campaign_end", state=healthy())
            return 0
        except BaseException as exc:  # noqa: BLE001 - always leave the sandbox restored
            self.abort(f"{type(exc).__name__}: {exc}")
            return 1


# ---------------------------------------------------------------- build-windows (after the run, read-only)
def loki_events(query: str, a: float, b: float) -> list[tuple[int, dict]]:
    out, cursor = [], int(a * 1e9)
    while True:
        r = get(LOKI, "/loki/api/v1/query_range", query=query, start=cursor, end=int(b * 1e9), limit=5000,
                direction="forward")["data"]["result"]
        rows = sorted((int(t), line) for s in r for t, line in s["values"])
        for t, line in rows:
            try:
                out.append((t, json.loads(line)))
            except ValueError:
                continue
        if len(rows) < 5000:
            return out
        cursor = rows[-1][0] + 1


def first_firing(a: float, b: float) -> dict | None:
    r = get(PROM, "/api/v1/query_range", query='ALERTS{alertstate="firing"}', start=f"{a:.0f}", end=f"{b:.0f}",
            step="15")["data"]["result"]
    best = None
    for s in r:
        t = float(s["values"][0][0])
        m = s["metric"]
        if best is None or t < best["t"]:
            best = {"t": t, "alertname": m.get("alertname"), "subject": m.get("service") or m.get("job") or "platform"}
    return best


def avg_over(q: str, a: float, b: float) -> float | None:
    r = promq(f"avg_over_time(({q})[{int(b - a)}s:15s])", t=b)
    return round(float(r[0]["value"][1]), 3) if r else None


def build_windows(root: Path) -> int:
    plan = json.loads((root / "plan.json").read_text(encoding="utf-8"))
    tl = [json.loads(x) for x in (root / "runs" / "timeline.jsonl").read_text(encoding="utf-8").splitlines() if x]
    ts = lambda s: dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    a, b = ts(tl[0]["t"]) - 3600, ts(tl[-1]["t"]) + 60
    sim_ev = [(t, j) for t, j in loki_events('{service_name="incident-simulator"} |= "scenario_"', a, b)
              if j.get("event") in ("scenario_started", "scenario_stopped")]
    traf = [(t, j) for t, j in loki_events('{service_name="traffic"} |~ "traffic_started|traffic_finished"', a - 86400, b)]
    jumps = [x for x in tl if x["event"] == "clock_jump"]
    ds = plan["dataset"]
    windows, inputs = [], {}
    n = 0
    for rec in tl:
        if rec["event"] not in ("control_start", "run_baseline_start"):
            continue
        n += 1
        wid = f"W{n:02d}"
        d = rec["window_s"]
        b0 = ts(rec["baseline_start"])
        s0, e0 = b0 + d, b0 + 2 * d
        inj = None
        if rec["event"] == "run_baseline_start":
            cmd = next(x for x in tl if x["event"] == "scenario_start_cmd" and x["block"] == rec["block"])
            run_id = cmd["output"].split("(run ")[1].split(")")[0]
            st = next((t, j) for t, j in sim_ev if j.get("run_id") == run_id and j["event"] == "scenario_started")
            sp = next((t, j) for t, j in sim_ev if j.get("run_id") == run_id and j["event"] == "scenario_stopped")
            inj = {"scenario_id": rec["scenario"], "run_id": run_id, "started_at": iso(st[0] / 1e9),
                   "stopped_at": iso(sp[0] / 1e9), "stop_reason": sp[1].get("reason"),
                   "requested_duration_s": st[1].get("duration_s"), "actual_duration_s": sp[1].get("duration_s"),
                   "parameters": cmd.get("params", {})}
        starts = {j["run_id"]: t / 1e9 for t, j in sim_ev if j["event"] == "scenario_started"}
        stops = {j["run_id"]: t / 1e9 for t, j in sim_ev if j["event"] == "scenario_stopped"}
        active = sorted(r for r, t in starts.items() if t <= e0 and stops.get(r, 1e18) >= b0)
        prev = [(t / 1e9, j) for t, j in sim_ev if j["event"] == "scenario_stopped" and t / 1e9 < b0]
        tr = [(t / 1e9, j) for t, j in traf if j.get("event") == "traffic_started" and t / 1e9 < b0]
        det = None
        if inj:
            ff = first_firing(ts(inj["started_at"]), ts(inj["stopped_at"]) + plan["post_stop_observation_s"] + 600)
            if ff:
                det = {"first_firing_alert_after_injection": {
                    "alertname": ff["alertname"], "subject": ff["subject"], "at": iso(ff["t"]),
                    "after_injection_s": round(ff["t"] - ts(inj["started_at"]), 1)}}
            else:
                det = {"first_firing_alert_after_injection": None}
        traffic = {seg: {"gateway_rps_avg": avg_over('sum(service:http_requests:rate1m{service="api-gateway"})', x, y),
                         "traffic_actual_rps_avg": avg_over("max(traffic_actual_rps)", x, y),
                         "traffic_target_rps_avg": avg_over("max(traffic_target_rps)", x, y)}
                   for seg, (x, y) in {"baseline": (b0, s0), "test": (s0, e0)}.items()}
        gaps = [x for x in jumps if b0 - 600 <= ts(x["t"]) <= e0 + 60]
        windows.append({
            "dataset": ds, "id": wid, "baseline_start": iso(b0), "test_start": iso(s0), "test_end": iso(e0),
            "expected_run_id": inj["run_id"] if inj else None, "injection": inj, "runs_active_during_window": active,
            "scenario_starts_inside_window": [{"ts": iso(t), "run_id": r} for r, t in starts.items() if b0 <= t <= e0],
            "scenario_stops_inside_window": [{"ts": iso(t), "run_id": r} for r, t in stops.items() if b0 <= t <= e0],
            "previous_scenario_stop_before_baseline": ({"ts": iso(prev[-1][0]), "run_id": prev[-1][1].get("run_id"),
                                                        "scenario_id": prev[-1][1].get("scenario_id")} if prev else None),
            "last_traffic_generator_start_before_baseline": ({"ts": iso(tr[-1][0]), "event": "traffic_started",
                                                              "shape": tr[-1][1].get("scenario"), "rps": tr[-1][1].get("rps")}
                                                             if tr else None),
            "detection": det, "measured_traffic": traffic,
            "telemetry_gaps_overlapping": [f"{x['t']} ({x['seconds']} s)" for x in gaps],
            "campaign_block": rec["block"]})
        inputs[wid] = {"title": NEUTRAL_TITLE, "detected_at": iso(e0)[:19] + "Z",
                       "window": {"start": iso(s0)[:19] + "Z", "end": iso(e0)[:19] + "Z"}, "alerts": []}
    labels_dir, inputs_dir = root / "labels", root / "inputs"
    labels_dir.mkdir()
    inputs_dir.mkdir()
    for wid, body in inputs.items():
        with (inputs_dir / f"{wid}.json").open("x", encoding="utf-8", newline="\n") as f:
            json.dump(body, f, indent=1)
        with (inputs_dir / f"{wid}.scenario").open("x", encoding="utf-8", newline="\n") as f:
            w = next(x for x in windows if x["id"] == wid)
            f.write(w["injection"]["scenario_id"] if w["injection"] else "none")
    doc = {"purpose": "EVALUATOR-ONLY labels of the campaign windows (scenario, run id, parameters, detection). "
                      "Derived from the campaign timeline and the restricted simulator/traffic streams. Never give "
                      "this file, runs/ or inputs/*.scenario to an agent; never use them as evidence.",
           "created_at": iso(now()), "dataset": ds,
           "provenance": {"timeline": "runs/timeline.jsonl", "loki": LOKI, "prometheus": PROM,
                          "queries": {"simulator": '{service_name="incident-simulator"} |= "scenario_"',
                                      "traffic": '{service_name="traffic"} |~ "traffic_started|traffic_finished"',
                                      "detection": 'ALERTS{alertstate="firing"} step 15s'}},
           "simulator_events": [{"ts": iso(t / 1e9), "event": j["event"], "scenario_id": j.get("scenario_id"),
                                 "run_id": j.get("run_id"), "reason": j.get("reason")} for t, j in sim_ev],
           "clock_jumps": jumps, "windows": windows}
    with (labels_dir / "window_labels.json").open("x", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print(f"{len(windows)} windows -> {labels_dir / 'window_labels.json'}")
    return 0


def check_frozen(root: Path) -> None:
    frozen = json.loads((root / "FROZEN.json").read_text(encoding="utf-8"))
    for rel, want in frozen["sha256"].items():
        got = hashlib.sha256((AGENTS / rel).read_bytes()).hexdigest()
        if got != want:
            raise SystemExit(f"frozen file changed: {rel} {got} != {want}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="run_full_campaign")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preflight")
    for name in ("run", "build-windows"):
        s = sub.add_parser(name)
        s.add_argument("--campaign", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.cmd == "preflight":
        h = healthy()
        print(json.dumps(h | {"problems": is_green(h)}, indent=1))
        return 0
    root = a.campaign.resolve()
    check_frozen(root)
    if a.cmd == "run":
        if (root / "runs").exists():
            raise SystemExit("runs/ already exists: refusing to overwrite a campaign")
        return Campaign(root).run()
    return build_windows(root)


if __name__ == "__main__":
    sys.exit(main())
