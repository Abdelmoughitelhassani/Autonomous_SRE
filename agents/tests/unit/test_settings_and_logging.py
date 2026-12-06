from __future__ import annotations

import json

import pytest
from pydantic import SecretStr, ValidationError

from sre_agents.logs import REDACTED, configure_logging, get_logger, redact
from sre_agents.settings import ConfigError, Settings

FAKE_KEY = "gsk_" + "A1b2C3d4" * 6


@pytest.mark.parametrize("url", [
    "http://incident-simulator:8000", "http://order-service:8000", "http://grafana:3000",
    "http://prometheus:9090/api/v1/admin", "http://user:pw@prometheus:9090", "file:///etc/passwd",
])
def test_prometheus_url_cannot_point_elsewhere(url):
    with pytest.raises(ValidationError):
        Settings(prometheus_url=url)


@pytest.mark.parametrize("url", ["http://api.groq.com/openai/v1", "ftp://x", "http://incident-simulator:8000"])
def test_llm_url_must_be_https(url):
    with pytest.raises(ValidationError):
        Settings(llm_base_url=url)


def test_settings_offer_no_way_to_reach_the_simulator_or_docker():
    names = set(Settings.model_fields)
    for forbidden in ("simulator", "admin", "docker", "grafana", "sim_token", "internal"):
        assert not any(forbidden in n for n in names), forbidden


def test_llm_config_errors_never_contain_the_key():
    s = Settings(llm_provider="openai_compat", llm_api_key=SecretStr(FAKE_KEY), llm_model="")
    with pytest.raises(ConfigError) as exc:
        s.check_llm()
    assert FAKE_KEY not in str(exc.value)
    assert FAKE_KEY not in repr(s) and FAKE_KEY not in str(s.model_dump())
    with pytest.raises(ConfigError, match="LLM_API_KEY"):
        Settings(llm_provider="openai_compat", llm_model="some-model").check_llm()
    Settings().check_llm()  # offline needs nothing


def test_redaction_masks_secret_keys_and_values():
    event = {"event": "x", "headers": {"Authorization": f"Bearer {FAKE_KEY}"}, "api_key": FAKE_KEY,
             "message": f"calling with {FAKE_KEY} now", "input_tokens": 1200, "max_tokens_per_call": 2000}
    out = redact(event)
    dumped = json.dumps(out)
    assert FAKE_KEY not in dumped
    assert out["headers"]["Authorization"] == REDACTED and out["api_key"] == REDACTED
    assert out["input_tokens"] == 1200 and out["max_tokens_per_call"] == 2000


def test_log_output_is_json_and_redacted(capsys):
    configure_logging("agent-orchestrator", "INFO")
    get_logger("t").info("llm_call", authorization=f"Bearer {FAKE_KEY}", detail=f"key={FAKE_KEY}")
    line = capsys.readouterr().out.strip().splitlines()[-1]
    body = json.loads(line)
    assert body["event"] == "llm_call" and body["service"] == "agent-orchestrator"
    assert FAKE_KEY not in line
