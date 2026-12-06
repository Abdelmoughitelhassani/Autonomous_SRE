"""Ground truth - EVALUATOR ONLY.

Read from the incident simulator (``GET /scenarios/{id}/ground-truth``, operator token in
``SIM_TOKEN``) or from the evaluator's cache (``eval-data/ground_truth/<scenario>.json``).  Nothing in
``sre_agents`` can import this module and nothing here is ever passed to an agent: the trial runner
gives the agent an ``IncidentInput`` and a capture, and keeps the scenario on the evaluator side.

``EXPECTATIONS`` translates each simulator root cause into what a correct agent output looks like in
the agent's own vocabulary (``ComponentRef``), plus the catalogue queries that discriminate it.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

import httpx

GROUND_TRUTH_DIR = "ground_truth"


@dataclass(frozen=True)
class Pattern:
    kind: str
    name: str
    subsystem: str | None = None      # None = any subsystem

    def matches(self, kind: str, name: str, subsystem: str | None) -> bool:
        return self.kind == kind and self.name == name and (self.subsystem is None or self.subsystem == subsystem)


# Scoring convention: CORRECT = component AND mechanism (subsystem) AND category; PARTIAL = the right
# mechanism attributed to an adjacent component (e.g. the pool blamed on PostgreSQL); anything else -
# including the right service with the wrong mechanism - is WRONG.


@dataclass(frozen=True)
class Expectation:
    root_cause: str
    category: str
    correct: tuple[Pattern, ...]
    partial: tuple[Pattern, ...]
    discriminators: frozenset[str]           # catalogue query ids whose deviation discriminates this cause
    scope: str | None = None                 # service the discriminators must be about (None = any)
    extra_markers: tuple[str, ...] = field(default_factory=tuple)


EXPECTATIONS: dict[str, Expectation] = {
    "database_connection_pool_exhaustion": Expectation(
        "database_connection_pool_exhaustion", "database",
        correct=(Pattern("service", "order-service", "db_pool"),),
        partial=(Pattern("database", "postgres", "db_pool"),),
        discriminators=frozenset({"db.acquire_timeouts", "db.pool_utilization", "db.pool_in_use", "db.acquire_wait_p95",
                                  "triage.db_pool_utilization", "triage.db_acquire_timeouts"}),
        scope="order-service"),
    "slow_database_queries": Expectation(
        "slow_database_queries", "database",
        correct=(Pattern("database", "postgres", "db_queries"), Pattern("service", "inventory-service", "db_queries")),
        partial=(Pattern("database", "postgres"), Pattern("service", "inventory-service", "db_pool")),
        discriminators=frozenset({"db.query_latency_p95_by_operation", "triage.db_query_latency_p95"}),
        scope="inventory-service"),
    "payment_provider_unavailable": Expectation(
        "payment_provider_unavailable", "dependency",
        correct=(Pattern("external_dependency", "payment-provider"),),
        partial=(Pattern("service", "payment-service", "outbound_client"),),
        discriminators=frozenset({"biz.provider_outcomes", "biz.provider_latency_p95", "biz.payment_failures_by_reason"})),
    "inventory_service_latency": Expectation(
        "inventory_service_latency", "compute",
        correct=(Pattern("service", "inventory-service", "request_handling"),),
        partial=(Pattern("network_path", "inventory-service"),),
        discriminators=frozenset({"golden.latency_p95", "triage.latency_p95"}), scope="inventory-service"),
    "network_latency_between_services": Expectation(
        "network_latency_between_services", "network",
        correct=(Pattern("network_path", "inventory-service"),),
        partial=(Pattern("service", "order-service", "outbound_client"),),
        discriminators=frozenset({"dep.client_latency_p95", "dep.client_errors_by_type", "triage.client_latency_p95",
                                  "triage.client_error_ratio"}), scope="order-service"),
    "service_process_crash_loop": Expectation(
        "service_process_crash_loop", "process",
        correct=(Pattern("service", "payment-service", "process"),),
        partial=(Pattern("service", "payment-service", "request_handling"),),
        discriminators=frozenset({"rt.process_restarts", "rt.container_restarts", "triage.process_restarts"}),
        scope="payment-service"),
    "cpu_saturation": Expectation(
        "cpu_saturation", "compute",
        correct=(Pattern("service", "order-service", "cpu"),),
        partial=(Pattern("service", "order-service", "request_handling"),),
        discriminators=frozenset({"rt.container_cpu", "rt.process_cpu", "triage.container_cpu"}), scope="order-service"),
    "traffic_spike": Expectation(
        "traffic_spike", "traffic",
        correct=(Pattern("ingress", "ingress"),),
        partial=(Pattern("service", "api-gateway", "request_handling"),),
        discriminators=frozenset({"triage.request_rate", "golden.request_rate"}), scope="api-gateway"),
}


def gt_dir(data_dir: Path) -> Path:
    return data_dir / GROUND_TRUTH_DIR


def load_ground_truth(data_dir: Path, scenario_id: str) -> dict:
    path = gt_dir(data_dir) / f"{scenario_id}.json"
    if not path.is_file():
        raise FileNotFoundError(f"no cached ground truth for {scenario_id}: run `fetch-ground-truth` first")
    return json.loads(path.read_text(encoding="utf-8"))


def fetch_ground_truth(data_dir: Path, scenario_id: str, simulator_url: str | None = None) -> dict:
    """Operator/evaluator action: needs SIM_TOKEN (the simulator token).  Caches the result."""
    token = os.environ.get("SIM_TOKEN", "")
    if not token:
        raise RuntimeError("SIM_TOKEN is not set")
    url = (simulator_url or os.environ.get("SIMULATOR_URL", "http://localhost:8085")).rstrip("/")
    r = httpx.get(f"{url}/scenarios/{scenario_id}/ground-truth", headers={"Authorization": f"Bearer {token}"},
                  timeout=10)
    r.raise_for_status()
    body = r.json()
    path = gt_dir(data_dir) / f"{scenario_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body, indent=1), encoding="utf-8")
    return body


def expectation_for(ground_truth: dict) -> Expectation:
    gt = ground_truth.get("ground_truth", ground_truth)
    return EXPECTATIONS[gt["root_cause"]]


def leak_markers(scenario_id: str, ground_truth: dict) -> list[str]:
    """Strings that must never appear in anything sent to the LLM (one definition: ``sre_campaign.leak``)."""
    from sre_campaign.leak import leak_markers as markers  # local import: sre_campaign imports sre_eval lazily

    return markers(scenario_id, ground_truth)
