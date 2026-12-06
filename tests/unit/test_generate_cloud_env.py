"""scripts/generate_cloud_env.py: fresh secrets, no placeholder left, private files, nothing printed."""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from scripts import generate_cloud_env
from scripts.generate_cloud_env import LINE, OVERRIDES, TEMPLATES, host_overrides, main

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(not all(p.exists() for p in TEMPLATES.values()),
                                reason="agents/ is not part of this build context")


def _env(path: Path) -> dict[str, str]:
    return {m.group(1): m.group(2) for line in path.read_text(encoding="utf-8").splitlines()
            if (m := LINE.match(line))}


def test_generated_env_has_every_key_fresh_secrets_and_no_placeholder(tmp_path, capsys):
    assert main(["--out", str(tmp_path)]) == 0
    printed = capsys.readouterr().out
    for rel, tpl in TEMPLATES.items():
        got, template = _env(tmp_path / rel), _env(tpl)
        assert set(got) == set(template), rel                                   # nothing lost, nothing invented
        for key, value in got.items():
            if key == "LLM_API_KEY":
                assert value == ""
            elif re.search(r"_(PASSWORD|TOKEN|SECRET)$", key):
                assert re.fullmatch(r"[0-9a-f]{48}", value), key                # URL-safe, strong
                assert value != template[key] and value not in printed, key    # fresh, never displayed
            elif key in OVERRIDES[rel]:
                assert value == OVERRIDES[rel][key], key
            elif key == "DOCKER_SOCKET_GID":
                assert value == host_overrides().get(key, template[key]), key
            else:                                                              # budgets, ports...: untouched
                assert value == template[key], key
        if os.name == "posix":
            assert (tmp_path / rel).stat().st_mode & 0o777 == 0o600
    root = _env(tmp_path / ".env")
    assert root["TRAFFIC_RPS"] == "3" and root["INTERNAL_ADMIN_ENABLED"] == "false"
    assert root["GRAFANA_ADMIN_PASSWORD"] and root["REDIS_PASSWORD"]          # required by docker-compose.yml
    agents = _env(tmp_path / "agents/.env")
    assert agents["LLM_PROVIDER"] == "offline"
    assert agents["AGENT_MAX_INPUT_TOKENS"].isdigit() and agents["AGENT_MAX_TOKENS_PER_CALL"].isdigit()
    assert "AGENT_MAX_INPUT_TOKENS" not in printed                             # a budget, not a secret


def test_socket_group_is_read_from_the_host(tmp_path, monkeypatch, capsys):
    sock = tmp_path / "docker.sock"
    sock.write_text("", encoding="utf-8")
    monkeypatch.setattr(generate_cloud_env, "DOCKER_SOCKET", sock)
    monkeypatch.setattr(generate_cloud_env, "host_overrides",
                        lambda socket=sock: {"DOCKER_SOCKET_GID": str(sock.stat().st_gid)})
    assert main(["--out", str(tmp_path / "out")]) == 0
    assert _env(tmp_path / "out/.env")["DOCKER_SOCKET_GID"] == str(sock.stat().st_gid)
    assert _env(tmp_path / "out/agents/.env")["LOGS_AGENT_ENABLED"] == "false"
    assert "DOCKER_SOCKET_GID" not in _env(tmp_path / "out/agents/.env")
    assert host_overrides(tmp_path / "missing.sock") == {}


def test_two_runs_never_share_a_secret(tmp_path):
    main(["--out", str(tmp_path / "a")]); main(["--out", str(tmp_path / "b")])
    a, b = _env(tmp_path / "a/.env"), _env(tmp_path / "b/.env")
    assert all(a[k] != b[k] for k in a if re.search(r"PASSWORD|TOKEN", k))


def test_existing_files_are_never_overwritten(tmp_path):
    (tmp_path / ".env").write_text("KEEP=1\n", encoding="utf-8")
    assert main(["--out", str(tmp_path)]) == 2
    assert (tmp_path / ".env").read_text(encoding="utf-8") == "KEEP=1\n"
    assert not (tmp_path / "agents/.env").exists()
