#!/usr/bin/env python3
"""Check that the collector discovers, polls and forgets containers correctly through the Docker API proxy (R3).

Runs on the Docker host (standard library + the ``docker`` CLI).  It only creates throwaway *witness*
containers (``alpine:3 sleep``, no network, label ``sre.verify=discovery``) and always removes them; with
``--allow-restarts`` it also restarts ``docker-socket-proxy`` and ``otel-collector`` (a gap of one collection
interval in the container metrics).  It never touches the application services, their data or volumes.

Two independent signals:

* **polls** - the proxy logs one ``stats`` request per container and per collection, with the container id:
  "discovered" = polled, "forgotten" = no poll after the container stopped (exact, clock of the Docker VM);
* **series** - Prometheus (``container_uptime_seconds{container_name=...}``) shows the end-to-end path.

Scenarios (each repeated ``--runs`` times): ``baseline`` (every running container is polled), ``late`` (started
after the collector), ``stop`` and ``restart`` (stopped, then started again), ``recreate`` (removed and
re-created under the same name: new id polled, old id never again), ``remove``, and with ``--allow-restarts``:
``proxy-restart`` (the collector's event stream is cut), ``proxy-down`` (a container starts while the proxy is
down: its event is only replayed from ``since``), ``collector-restart`` (initial listing; the metrics collector otel-collector-docker).

Exit code 0 only if every check of every run passed.  Usage:
    python scripts/verify_container_discovery.py --runs 3 --allow-restarts
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime

LABEL = "sre.verify=discovery"
PREFIX = "sre-discovery-witness"
IMAGE = "alpine:3"


def docker(*args: str, check: bool = True) -> str:
    out = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and out.returncode != 0:
        raise RuntimeError(f"docker {args[0]} failed: {out.stderr.strip()[:200]}")
    return out.stdout


def parse_ts(value: str) -> float:
    """Docker / proxy RFC 3339 timestamp (nanoseconds allowed) -> epoch seconds."""
    value = value.strip().replace("Z", "+00:00")
    head, _, rest = value.partition(".")
    if rest:
        frac, sign, zone = rest.partition("+") if "+" in rest else rest.partition("-")
        value = f"{head}.{frac[:6]}{sign}{zone}"
    return datetime.fromisoformat(value).timestamp()


def docker_now() -> float:
    """Current time of the Docker daemon's clock (the proxy logs use the same clock)."""
    return parse_ts(docker("info", "--format", "{{.SystemTime}}"))


def inspect(name: str, fmt: str) -> str:
    return docker("inspect", name, "--format", fmt).strip()


class Checker:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.results: list[tuple[str, int, str, bool, str]] = []

    # --- signals -------------------------------------------------------------------------------------------
    def polls(self, since: float) -> dict[str, list[float]]:
        """Container id (12) -> timestamps of the stats requests logged by the proxy since ``since``."""
        out = docker("logs", "--since", str(int(since) - 2), self.args.proxy, check=False)
        polls: dict[str, list[float]] = {}
        for line in out.splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("event") == "request" and rec.get("route") == "stats" and rec.get("container"):
                ts = parse_ts(rec["timestamp"])
                if ts >= since:
                    polls.setdefault(rec["container"], []).append(ts)
        return polls

    def series(self, name: str) -> int:
        query = urllib.parse.urlencode({"query": f'count(container_uptime_seconds{{container_name="{name}"}})'})
        with urllib.request.urlopen(f"{self.args.prometheus}/api/v1/query?{query}", timeout=10) as resp:
            result = json.load(resp)["data"]["result"]
        return int(float(result[0]["value"][1])) if result else 0

    def wait_polled(self, cid: str, since: float, timeout: float) -> float | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ts = self.polls(since).get(cid[:12])
            if ts:
                return min(ts) - since
            time.sleep(3)
        return None

    def wait_series(self, name: str, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.series(name) > 0:
                return True
            time.sleep(5)
        return False

    def record(self, scenario: str, run: int, check: str, ok: bool, detail: str = "") -> None:
        self.results.append((scenario, run, check, ok, detail))
        print(f"  [{'PASS' if ok else 'FAIL'}] {scenario} #{run} {check} {detail}", flush=True)

    # --- witnesses -----------------------------------------------------------------------------------------
    def start_witness(self, name: str) -> tuple[str, float]:
        before = docker_now()
        cid = docker("run", "-d", "--name", name, "--label", LABEL, "--network", "none", "--log-driver", "none",
                     IMAGE, "sleep", "3600").strip()
        return cid, before

    def check_discovered(self, scenario: str, run: int, name: str, cid: str, since: float,
                         series: bool = True) -> None:
        delay = self.wait_polled(cid, since, self.args.timeout)
        self.record(scenario, run, "polled", delay is not None,
                    f"after {delay:.0f}s" if delay is not None else f"not within {self.args.timeout:.0f}s")
        if series:
            ok = self.wait_series(name, self.args.timeout)
            self.record(scenario, run, "series", ok, "in Prometheus" if ok else "missing in Prometheus")

    def check_forgotten(self, scenario: str, run: int, cid: str, stopped_at: float | None = None) -> None:
        """No stats poll more than one interval after the stop (``stopped_at``: removed containers)."""
        finished = stopped_at if stopped_at is not None else parse_ts(inspect(cid, "{{.State.FinishedAt}}"))
        time.sleep(2 * self.args.interval + 5)
        late = [t for t in self.polls(finished).get(cid[:12], []) if t > finished + self.args.interval]
        self.record(scenario, run, "not polled after stop", not late,
                    f"{len(late)} poll(s) more than one interval after the stop" if late else "")

    def cleanup(self) -> None:
        ids = docker("ps", "-aq", "--filter", f"label={LABEL}").split()
        if ids:
            docker("rm", "-f", *ids, check=False)

    # --- scenarios -----------------------------------------------------------------------------------------
    def baseline(self, run: int) -> None:
        since = docker_now()
        time.sleep(2 * self.args.interval + 5)
        running = {c[:12] for c in docker("ps", "-q", "--no-trunc").split()}
        polled = set(self.polls(since))
        missing = running - polled
        self.record("baseline", run, "every running container polled", not missing,
                    f"{len(running)} running, {len(missing)} not polled")

    def late(self, run: int) -> None:
        name = f"{PREFIX}-late-{run}"
        cid, since = self.start_witness(name)
        self.check_discovered("late", run, name, cid, since)
        docker("rm", "-f", name)

    def stop_restart(self, run: int) -> None:
        name = f"{PREFIX}-stop-{run}"
        cid, since = self.start_witness(name)
        self.check_discovered("stop", run, name, cid, since, series=False)
        docker("stop", "-t", "1", name)
        self.check_forgotten("stop", run, cid)
        since = docker_now()
        docker("start", name)
        self.check_discovered("restart", run, name, cid, since, series=False)
        removed_at = docker_now()
        docker("rm", "-f", name)                                  # running container removed (kill + delete)
        self.check_forgotten("remove", run, cid, stopped_at=removed_at)

    def recreate(self, run: int) -> None:
        name = f"{PREFIX}-recreate-{run}"
        old, since = self.start_witness(name)
        self.check_discovered("recreate", run, name, old, since, series=False)
        docker("rm", "-f", name)
        new, since = self.start_witness(name)
        self.record("recreate", run, "new id", new != old)
        self.check_discovered("recreate", run, name, new, since, series=False)
        late = [t for t in self.polls(since).get(old[:12], []) if t > since + self.args.interval]
        self.record("recreate", run, "old id not polled", not late)
        docker("rm", "-f", name)

    def wait_healthy(self, name: str, timeout: float = 60) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = inspect(name, "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}")
            if state in ("healthy", "running") and (state == "healthy" or name != self.args.proxy):
                return True
            time.sleep(2)
        return False

    def proxy_restart(self, run: int) -> None:
        docker("restart", "-t", "5", self.args.proxy)
        self.record("proxy-restart", run, "proxy healthy again", self.wait_healthy(self.args.proxy))
        time.sleep(5)
        name = f"{PREFIX}-after-proxy-restart-{run}"
        cid, since = self.start_witness(name)
        self.check_discovered("proxy-restart", run, name, cid, since)
        docker("rm", "-f", name)

    def proxy_down(self, run: int) -> None:
        docker("stop", "-t", "5", self.args.proxy)
        name = f"{PREFIX}-while-proxy-down-{run}"
        cid, since = self.start_witness(name)
        time.sleep(10)
        docker("start", self.args.proxy)
        self.record("proxy-down", run, "proxy healthy again", self.wait_healthy(self.args.proxy))
        self.check_discovered("proxy-down", run, name, cid, since)
        docker("rm", "-f", name)

    def collector_restart(self, run: int) -> None:
        name = f"{PREFIX}-before-collector-restart-{run}"
        cid, _ = self.start_witness(name)
        since = docker_now()
        docker("restart", "-t", "10", self.args.collector)
        time.sleep(2 * self.args.interval + 10)
        running = {c[:12] for c in docker("ps", "-q", "--no-trunc").split()}
        missing = running - set(self.polls(since))
        self.record("collector-restart", run, "every running container polled", not missing,
                    f"{len(running)} running, {len(missing)} not polled")
        docker("rm", "-f", name)

    def run(self) -> int:
        scenarios = [self.baseline, self.late, self.stop_restart, self.recreate]
        if self.args.allow_restarts:
            scenarios += [self.proxy_restart, self.proxy_down, self.collector_restart]
        try:
            docker("image", "inspect", IMAGE)
        except RuntimeError:
            print(f"image {IMAGE} missing: docker pull {IMAGE}", file=sys.stderr)
            return 2
        self.cleanup()
        try:
            for run in range(1, self.args.runs + 1):
                print(f"== run {run}/{self.args.runs}", flush=True)
                for scenario in scenarios:
                    scenario(run)
        finally:
            self.cleanup()
            if self.args.allow_restarts and inspect(self.args.proxy, "{{.State.Status}}") != "running":
                docker("start", self.args.proxy, check=False)
        failed = [r for r in self.results if not r[3]]
        print(f"== {len(self.results) - len(failed)}/{len(self.results)} checks passed")
        for scenario, run, check, _, detail in failed:
            print(f"  FAILED: {scenario} #{run} {check} {detail}")
        return 0 if not failed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--interval", type=float, default=20.0, help="docker_stats collection_interval (s)")
    parser.add_argument("--timeout", type=float, default=75.0, help="max wait for a discovery (s)")
    parser.add_argument("--proxy", default="docker-socket-proxy")
    parser.add_argument("--collector", default="otel-collector-docker",
                        help="the collector running docker_stats")
    parser.add_argument("--prometheus", default="http://127.0.0.1:9090")
    parser.add_argument("--allow-restarts", action="store_true",
                        help="also restart the proxy and the collector (event stream cut, down window)")
    return Checker(parser.parse_args()).run()


if __name__ == "__main__":
    sys.exit(main())
