"""Static topology of the System Under Observation.

These names come from ``docker-compose.yml`` and the ``service`` / ``target``
label values the services emit (verified against Prometheus).  They are public
architecture facts, not incident information.  The agent may only name
components listed here: anything else is rejected by the output schema.
"""

from __future__ import annotations

from typing import Literal, get_args

ServiceName = Literal["api-gateway", "order-service", "payment-service", "inventory-service"]
APP_SERVICES: tuple[str, ...] = get_args(ServiceName)

# Components a hypothesis may point at (services + their infrastructure + the external PSP,
# which appears as ``server="synthetic-psp"`` in the Tempo service graph).
ComponentName = Literal[
    "api-gateway", "order-service", "payment-service", "inventory-service",
    "postgres", "redis", "payment-provider", "ingress",
]

# Outbound HTTP dependencies (``http_client_requests_total{service,target}``).
DEPENDENCIES: dict[str, tuple[str, ...]] = {
    "api-gateway": ("order-service", "inventory-service", "payment-service"),
    "order-service": ("inventory-service", "payment-service"),
    "payment-service": (),
    "inventory-service": (),
}

SERVICES_REGEX = "|".join(APP_SERVICES)

# Scrape jobs that export metrics *about other containers*: their ``job`` label names the exporter, not
# the subject.  ``docker`` is the OTel Collector's docker_stats receiver (``observability/prometheus``);
# its series identify the container with ``container_name``, which covers every container of the stack.
CONTAINER_STATS_JOBS = frozenset({"docker"})


def series_subject(labels: dict[str, str]) -> str | None:
    """The component a series is about (the caller for outbound metrics), or None when unsure.

    ``service`` is emitted by the application itself.  Otherwise ``job`` is the scrape target, except for a
    container-stats exporter, whose series belong to ``container_name``.  A container name is attributed only
    when it is an application service: infrastructure containers, IDs or a missing name give None.
    """
    if labels.get("service"):
        return labels["service"]
    job = labels.get("job")
    if job and job not in CONTAINER_STATS_JOBS:
        return job
    container = labels.get("container_name")
    return container if container in APP_SERVICES else None
