"""Static isolation guarantees: what the orchestrator *cannot* do, checked on the code and the deployment files."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import yaml

from sre_agents.tools.prometheus.tools import build_registry

ROOT = Path(__file__).parents[2]                 # agents/
PKG = ROOT / "sre_agents"
SOURCES = sorted(PKG.rglob("*.py"))

FORBIDDEN_MODULES = {"subprocess", "docker", "paramiko", "fabric", "pty", "socket", "ctypes", "multiprocessing",
                     "sre_common", "app", "simulator", "requests", "urllib.request", "ftplib", "smtplib", "telnetlib"}
FORBIDDEN_BUILTINS = {"eval", "exec", "compile", "__import__"}                     # called by bare name
FORBIDDEN_METHODS = {"system", "popen", "spawnl", "spawnv", "execv", "execve", "startfile", "fork"}  # os.*
# Allowed only where they define the denylists themselves.
DENYLIST_FILES = {"guard.py", "settings.py"}
SIMULATOR_MARKERS = re.compile(r"incident-simulator|/scenarios|/internal/faults|ground[-_ ]?truth|fault_injection|"
                               r"INTERNAL_ADMIN|SIM_TOKEN|docker\.sock", re.IGNORECASE)


def test_no_dangerous_imports_or_calls():
    for path in SOURCES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module or ""]
            else:
                names = []
            for n in names:
                assert n not in FORBIDDEN_MODULES and n.split(".")[0] not in FORBIDDEN_MODULES, f"{path}: {n}"
            if isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Name):
                    assert fn.id not in FORBIDDEN_BUILTINS, f"{path}:{node.lineno} calls {fn.id}"
                elif isinstance(fn, ast.Attribute):
                    assert fn.attr not in FORBIDDEN_METHODS, f"{path}:{node.lineno} calls {fn.attr}"


def test_no_reference_to_the_simulator_outside_denylists():
    for path in SOURCES:
        if path.name in DENYLIST_FILES:
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and not _is_docstring(node):
                assert not SIMULATOR_MARKERS.search(node.value), f"{path}:{node.lineno}: {node.value[:80]!r}"


def _is_docstring(node: ast.Constant) -> bool:
    return "\n" in node.value or len(node.value) > 120


def test_only_read_only_tools_exist():
    reg = build_registry()
    names = set(reg.names())
    assert names == {"get_golden_signals", "get_route_breakdown", "get_dependency_signals", "get_database_signals",
                     "get_runtime_signals", "get_business_signals", "get_service_graph", "get_firing_alerts",
                     "triage_overview", "triage_overview_v2",
                     "get_log_signatures", "get_log_signature_detail", "get_log_samples", "get_request_logs",
                     "get_trace_logs", "get_database_logs",
                     # dynamic investigation tools (Metrics v3 / Logs v2): still read-only
                     "list_metrics", "explore_metric", "query_metrics",
                     "count_logs", "log_timeline", "search_logs", "get_log_overview",
                     # Metrics v3.1: the v2 triage as an optional, budgeted tool (read-only)
                     "scan_anomalies"}
    assert not any(w in n for n in names for w in ("restart", "scale", "kill", "exec", "shell", "write", "delete",
                                                   "scenario", "fault", "rollback", "http"))


def test_compose_service_is_isolated():
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    svc = compose["services"]["agent-orchestrator"]
    env = svc.get("environment", {})
    env_keys = set(env) if isinstance(env, dict) else {e.split("=")[0] for e in env}
    assert not any(SIMULATOR_MARKERS.search(k) or "ADMIN" in k for k in env_keys)
    assert all("docker.sock" not in str(v) and "/var/lib/docker" not in str(v) for v in svc.get("volumes", []))
    assert not svc.get("privileged") and "ALL" in svc.get("cap_drop", [])
    assert svc.get("read_only") is True
    assert all(str(p).startswith("127.0.0.1:") for p in svc.get("ports", []))
    assert [e["path"] if isinstance(e, dict) else e for e in svc.get("env_file", [])] == [".env"]
    assert compose["networks"]["sre-net"]["external"] is True
    tests = compose["services"]["agent-tests"]
    assert "LLM_API_KEY" not in str(tests.get("environment", {})) and "env_file" not in tests
    live = compose["services"]["agent-live-tests"]          # the key only reaches the opt-in live tests
    assert live["profiles"] == ["live"] and "networks" not in live and "ports" not in live


def test_env_example_has_no_secret_values_and_no_admin_token():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "INTERNAL_ADMIN_TOKEN" not in text and "SIM_TOKEN" not in text
    assert re.search(r"^LLM_API_KEY=\s*$", text, re.MULTILINE)
    assert not re.search(r"gsk_[A-Za-z0-9]{8,}", text)


def test_image_contains_only_the_agent_package():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    copies = [ln.split()[1] for ln in dockerfile.splitlines() if ln.startswith("COPY")]
    assert copies and all(not c.startswith(("sandbox", "..", "/")) for c in copies), copies
    assert "USER app" in dockerfile
