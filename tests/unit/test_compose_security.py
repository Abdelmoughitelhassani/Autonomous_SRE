"""Network exposure and secret hygiene of the Compose stacks (cloud-readiness phase A, 2026-11-26).

Static checks of docker-compose.yml, agents/compose.yaml and the .dockerignore files, so that a later
edit cannot silently re-publish a port on 0.0.0.0, bring back a default password or bake a secret / ground
truth into an image.  Plain-text parsing (no YAML dependency in the test image).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = next(p for p in (Path(__file__).resolve().parents[2], Path("/app/service")) if (p / "docker-compose.yml").exists())
COMPOSE = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
AGENTS_COMPOSE = ROOT / "agents" / "compose.yaml"     # absent from the sandbox images (agents/ is ignored)

NEVER_PUBLISHED = {"postgres", "redis"}
ADMIN_SERVICES = {"order-service", "payment-service", "inventory-service", "traffic", "incident-simulator"}


def published_ports(text: str) -> dict[str, list[str]]:
    """service -> its 'ports' entries (strings), from the 'services:' section."""
    out: dict[str, list[str]] = {}
    service, in_services, in_ports = None, False, False
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line:
            continue
        if re.match(r"^\S", line):
            in_services = line.startswith("services:")
            service, in_ports = None, False
            continue
        if not in_services:
            continue
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            service, in_ports = m.group(1), False
            continue
        m = re.match(r"^    ports:\s*(.*)$", line)
        if m and service:
            inline = m.group(1)
            in_ports = not inline
            out.setdefault(service, []).extend(re.findall(r'"([^"]+)"', inline))
            continue
        if in_ports and re.match(r"^      - ", line):
            out[service].extend(re.findall(r'"([^"]+)"', line))
        elif re.match(r"^    \S", line):
            in_ports = False
    return out


def _host_ip(entry: str) -> str | None:
    """'127.0.0.1:${X:-8080}:8000' -> '127.0.0.1'; '8080:8000' / '${X}:8000' -> None (all interfaces)."""
    m = re.match(r"^(\d+\.\d+\.\d+\.\d+|\[[0-9a-f:]+\]):", entry)
    return m.group(1) if m else None


def test_the_parser_sees_every_published_service():
    ports = published_ports(COMPOSE)
    assert {"api-gateway", "grafana", "prometheus", "loki", "tempo", "otel-collector"} <= set(ports), ports


@pytest.mark.parametrize("text_name", ["sandbox", "agents"])
def test_every_published_port_is_bound_to_loopback(text_name):
    if text_name == "agents" and not AGENTS_COMPOSE.exists():
        pytest.skip("agents/ is not part of this build context")
    text = COMPOSE if text_name == "sandbox" else AGENTS_COMPOSE.read_text(encoding="utf-8")
    bad = {s: [p for p in ps if _host_ip(p) != "127.0.0.1"] for s, ps in published_ports(text).items()}
    assert not {s: p for s, p in bad.items() if p}, f"ports reachable from the network: {bad}"


def test_databases_and_collector_self_metrics_are_not_published():
    ports = published_ports(COMPOSE)
    assert not NEVER_PUBLISHED & set(ports), {s: ports[s] for s in NEVER_PUBLISHED & set(ports)}
    assert not any(p.endswith(":8888") for p in ports.get("otel-collector", []))


def test_services_serving_admin_endpoints_are_loopback_only():
    ports = published_ports(COMPOSE)
    for s in ADMIN_SERVICES & set(ports):
        assert all(_host_ip(p) == "127.0.0.1" for p in ports[s]), (s, ports[s])


def test_no_default_password_and_required_secrets_fail_fast():
    assert "${GRAFANA_ADMIN_PASSWORD:-" not in COMPOSE                    # no fallback value (was admin)
    assert "GF_SECURITY_ADMIN_PASSWORD: ${GRAFANA_ADMIN_PASSWORD:?" in COMPOSE
    assert re.search(r'""\|admin\|', COMPOSE), "the Grafana guard must refuse empty / default passwords"
    assert "--requirepass" in COMPOSE and "REDIS_PASSWORD: ${REDIS_PASSWORD:?" in COMPOSE
    urls = re.findall(r"REDIS_URL: (\S+)", COMPOSE)
    assert urls and all(u.startswith("redis://:${REDIS_PASSWORD:?") for u in urls), urls


def test_dangerous_prometheus_endpoints_are_off():
    assert "--web.enable-lifecycle" not in [line.strip().lstrip("- ").strip() for line in COMPOSE.splitlines()
                                            if not line.strip().startswith("#")]


def service_blocks(text: str) -> dict[str, str]:
    """service -> its text (comment lines removed), from the 'services:' section."""
    out: dict[str, list[str]] = {}
    service, in_services = None, False
    for raw in text.splitlines():
        if raw.lstrip().startswith("#") or not raw.strip():
            continue
        if re.match(r"^\S", raw):
            in_services, service = raw.startswith("services:"), None
            continue
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", raw)
        if in_services and m:
            service = m.group(1)
            out[service] = []
        elif in_services and service:
            out[service].append(raw.split(" #", 1)[0])
    return {s: "\n".join(lines) for s, lines in out.items()}


BLOCKS = service_blocks(COMPOSE)


COLLECTORS = ("otel-collector", "otel-collector-docker")


def test_collectors_run_without_capabilities():
    for name in COLLECTORS:
        block = BLOCKS[name]
        assert "cap_drop: [ALL]" in block and "no-new-privileges:true" in block and "read_only: true" in block
        assert "cap_add" not in block and "privileged" not in block


# --- R1 / R2 (docs/cloud-security.md): Docker socket and /var/lib/docker ----------------------------------------
def test_collectors_have_no_docker_access_and_are_not_root():
    for name in COLLECTORS:
        block = BLOCKS[name]
        assert "docker.sock" not in block and "/var/lib/docker" not in block
        assert not re.search(r'user:\s*"?0', block), f"{name} does not need uid 0"
    # logs + traces collector: published, unauthenticated receivers -> no route to the Docker API proxy and no
    # start-up dependency on it (a proxy outage must not stop logs and traces)
    main = BLOCKS["otel-collector"]
    assert "docker-api" not in main and "docker-socket-proxy" not in main
    docker = BLOCKS["otel-collector-docker"]
    assert "networks: [sre-net, docker-api]" in docker and "ports:" not in docker
    assert "docker-socket-proxy: { condition: service_healthy }" in docker


def test_only_the_metrics_collector_and_the_proxy_are_on_docker_api():
    on_docker_api = {s for s, b in BLOCKS.items() if re.search(r"networks:.*docker-api", b)}
    assert on_docker_api == {"docker-socket-proxy", "otel-collector-docker"}, on_docker_api


def test_only_the_proxy_mounts_the_docker_socket():
    mounting = {s for s, b in BLOCKS.items() if "docker.sock" in b}
    assert mounting == {"docker-socket-proxy"}, mounting
    assert not {s for s, b in BLOCKS.items() if "/var/lib/docker" in b}
    if AGENTS_COMPOSE.exists():
        agents = "\n".join(service_blocks(AGENTS_COMPOSE.read_text(encoding="utf-8")).values())
        assert "docker.sock" not in agents and "/var/lib/docker" not in agents


def test_proxy_is_unprivileged_read_only_and_internal():
    block = BLOCKS["docker-socket-proxy"]
    assert "/var/run/docker.sock:/var/run/docker.sock:ro" in block
    assert "cap_drop: [ALL]" in block and "no-new-privileges:true" in block and "read_only: true" in block
    assert "privileged" not in block and "cap_add" not in block and "user:" not in block   # image user 10002
    assert "ports:" not in block and "networks: [docker-api]" in block
    net = COMPOSE.split("\n  docker-api:", 1)[1].split("\n\n", 1)[0]
    assert "internal: true" in net


def test_every_compose_log_goes_through_the_forward_driver_on_loopback():
    anchor = COMPOSE.split("x-logging: &logging", 1)[1].split("\n\n", 1)[0]
    assert "driver: fluentd" in anchor and '"127.0.0.1:24224"' in anchor and "json-file" not in anchor
    assert 'fluentd-async: "true"' in anchor and "com.docker.compose.service" in anchor
    python_service = COMPOSE.split("x-python-service: &python-service", 1)[1].split("\n\n", 1)[0]
    assert "logging: *logging" in python_service
    for service, block in BLOCKS.items():
        assert "logging: *logging" in block or "<<: *python-service" in block, \
            f"{service} does not use the shared logging driver"
        assert "logging:" not in block.replace("logging: *logging", ""), f"{service} overrides the log driver"
    if AGENTS_COMPOSE.exists():
        agents = AGENTS_COMPOSE.read_text(encoding="utf-8")
        assert "json-file" not in agents and "driver: fluentd" in agents and '"127.0.0.1:24224"' in agents


def _active(name: str) -> str:
    config = (ROOT / "observability/otel" / name).read_text(encoding="utf-8")
    return "\n".join(line for line in config.splitlines() if not line.lstrip().startswith("#"))


def test_collector_configs_read_neither_log_files_nor_the_socket():
    main, docker = _active("collector.yaml"), _active("collector-docker.yaml")
    for active in (main, docker):
        assert "filelog" not in active and "/var/lib/docker" not in active and "unix://" not in active
    assert "fluentforward:" in main and "docker_stats" not in main and "docker-socket-proxy" not in main
    assert "endpoint: tcp://docker-socket-proxy:2375" in docker
    assert "fluentforward" not in docker and "otlp" not in docker and "receivers: [docker_stats]" in docker


def test_log_identity_cannot_come_from_the_line_content():
    """The compose service (-> service_name) and the partial-line flags come from the Docker daemon only: they are
    pinned before the line's JSON is merged, and the merge never overwrites an existing attribute."""
    main = _active("collector.yaml")
    merges = re.findall(r'merge_maps\(log\.attributes, ParseJSON\(log\.body\), "(\w+)"\)', main)
    assert merges == ["insert"], merges
    merge_at = main.index("merge_maps(")
    assert main.index('set(log.attributes["com.docker.compose.service"], "unknown")') < merge_at
    for flag in ("partial_message", "partial_last"):
        assert main.index(f'set(log.cache["{flag}"]') < merge_at
        assert main.index(f'delete_key(log.attributes, "{flag}")') < merge_at
    newline = next(line for line in main.splitlines() if "Concat([log.body" in line)
    assert 'log.attributes["partial' not in newline and 'log.cache["partial_last"]' in newline


def _ignore_patterns(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")]


def test_root_build_context_excludes_secrets_agents_and_ground_truth():
    pats = _ignore_patterns(ROOT / ".dockerignore")
    for required in ("**/.env", "**/.env.*", "agents", "**/eval-data"):
        assert required in pats, required


def test_agents_build_context_excludes_secrets_and_eval_data():
    path = ROOT / "agents" / ".dockerignore"
    if not path.exists():
        pytest.skip("agents/ is not part of this build context")
    pats = _ignore_patterns(path)
    for required in ("**/.env", "**/.env.*", "eval-data/", "**/eval-data"):
        assert required in pats, required
    assert "!.env.example" in pats          # the test target COPYs it; it holds no secret
