"""Generate a brand-new environment for a cloud host from the versioned templates (cloud-readiness phase B).

    python3 scripts/generate_cloud_env.py --out /opt/autonomous-sre          # on the VM, never on a laptop
    -> /opt/autonomous-sre/.env          (sandbox: docker-compose.yml)
       /opt/autonomous-sre/agents/.env   (agent orchestrator: agents/compose.yaml)

* Every secret (keys ending in _PASSWORD, _TOKEN or _SECRET) gets a fresh random value from ``secrets`` (hex:
  safe inside the URLs that embed them: REDIS_URL, DATABASE_URL, DATA_SOURCE_NAME).  LLM keys stay EMPTY:
  the cloud stack runs ``LLM_PROVIDER=offline`` unless an operator adds a key by hand.
* Cloud defaults: TRAFFIC_RPS=3 (the campaign baseline), INTERNAL_ADMIN_ENABLED=false (``make sim-up`` turns
  it on), LLM_PROVIDER=offline, LOGS_AGENT_ENABLED=false.
* DOCKER_SOCKET_GID is read from the Docker socket of the host it runs on (the proxy's supplementary group);
  without a socket the template value (0, Docker Desktop) is kept and a warning is printed.
* Files are created with mode 0600, never overwritten, and no value is ever printed (only key names).
* Standard library only, Python >= 3.10.
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TEMPLATES = {".env": REPO / ".env.example", "agents/.env": REPO / "agents" / ".env.example"}
# Suffix match: AGENT_MAX_INPUT_TOKENS & co. are numeric budgets, not secrets.
SECRET_KEY = re.compile(r"_(PASSWORD|TOKEN|SECRET)$")
LEFT_EMPTY = {"LLM_API_KEY"}                      # never generated: a real provider key is added by hand, if ever
OVERRIDES = {".env": {"TRAFFIC_RPS": "3", "INTERNAL_ADMIN_ENABLED": "false"},
             "agents/.env": {"LLM_PROVIDER": "offline", "LOGS_AGENT_ENABLED": "false"}}
LINE = re.compile(r"^([A-Z][A-Z0-9_]*)=(.*)$")
DOCKER_SOCKET = Path("/var/run/docker.sock")


def host_overrides(socket: Path = DOCKER_SOCKET) -> dict[str, str]:
    """Settings that depend on the host: the group owning the Docker socket (docker-socket-proxy)."""
    try:
        return {"DOCKER_SOCKET_GID": str(socket.stat().st_gid)}
    except OSError:
        return {}


def render(template: str, overrides: dict[str, str]) -> tuple[str, list[str]]:
    """Template text -> (env text with fresh secrets, names of the generated keys)."""
    out, generated = [], []
    for raw in template.splitlines():
        m = LINE.match(raw.strip())
        if not m:
            out.append(raw.rstrip("\r"))
            continue
        key, value = m.groups()
        if key in LEFT_EMPTY:
            value = ""
        elif SECRET_KEY.search(key):
            value = secrets.token_hex(24)
            generated.append(key)
        elif key in overrides:
            value = overrides[key]
        out.append(f"{key}={value}")
    return "\n".join(out) + "\n", generated


def write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)      # O_EXCL: never overwrite
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    if os.name == "posix":
        os.chmod(path, 0o600)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, required=True, help="directory of the checkout on the cloud host")
    a = ap.parse_args(argv)
    targets = {rel: a.out / rel for rel in TEMPLATES}
    existing = [str(p) for p in targets.values() if p.exists()]
    if existing:
        print(f"refusing to overwrite: {', '.join(existing)}", file=sys.stderr)
        return 2
    host = host_overrides()
    if not host:
        print(f"warning: {DOCKER_SOCKET} not found: DOCKER_SOCKET_GID keeps the template value; set it to "
              "`stat -c %g /var/run/docker.sock` before `make up`", file=sys.stderr)
    for rel, tpl in TEMPLATES.items():
        overrides = {**OVERRIDES[rel], **(host if rel == ".env" else {})}
        text, generated = render(tpl.read_text(encoding="utf-8-sig"), overrides)
        write_private(targets[rel], text)
        print(f"{targets[rel]}: generated {len(generated)} secret(s): {', '.join(generated)}")
    print("values are not displayed; review the non-secret settings in both files before `make up`.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
