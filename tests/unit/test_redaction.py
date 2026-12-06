"""Credential redaction of logged configuration and log fields (sre_common.redaction).

Regression guard for 2026-11-28: REDIS_URL carries the Redis password (redis://:<pw>@redis:6379/0) and
``safe_dict()`` only checked key names, so every service logged it in clear in ``service_starting``.
All credentials below are dummies.
"""

from __future__ import annotations

import io
import json
import logging

import pytest

from sre_common.config import BaseServiceSettings
from sre_common.logging import configure_logging, get_logger
from sre_common.redaction import REDACTED, is_secret_key, redact, redact_text

DUMMY = "dUmMyP4ss0rd"


@pytest.mark.parametrize(("raw", "expected"), [
    (f"redis://:{DUMMY}@redis:6379/0", "redis://***@redis:6379/0"),
    (f"redis://default:{DUMMY}@redis:6379/0", "redis://***@redis:6379/0"),
    (f"rediss://user:{DUMMY}@cache.example:6380", "rediss://***@cache.example:6380"),
    (f"postgresql://orders:{DUMMY}@postgres:5432/ecommerce", "postgresql://***@postgres:5432/ecommerce"),
    (f"https://user:{DUMMY}@api.example.com/v1?x=1", "https://***@api.example.com/v1?x=1"),
    (f"http://{DUMMY}@host/path", "http://***@host/path"),                      # token as the user part
    (f"amqp://guest:p@ss{DUMMY}@rabbit:5672/", "amqp://***@rabbit:5672/"),      # raw "@" in the password
    (f"connect to redis://:{DUMMY}@redis:6379/0 failed: refused", "connect to redis://***@redis:6379/0 failed: refused"),
    (f"a=redis://:{DUMMY}@r1:1 b=redis://:{DUMMY}@r2:2", "a=redis://***@r1:1 b=redis://***@r2:2"),
    (f"https://api.example.com/x?password={DUMMY}&page=2", "https://api.example.com/x?password=***&page=2"),
    (f"https://api.example.com/x?page=2&access_token={DUMMY}", "https://api.example.com/x?page=2&access_token=***"),
    (f"https://api.example.com/x?api-key={DUMMY}#frag", "https://api.example.com/x?api-key=***#frag"),
])
def test_credentials_are_removed_from_strings(raw: str, expected: str) -> None:
    out = redact_text(raw)
    assert out == expected
    assert DUMMY not in out


@pytest.mark.parametrize("raw", [
    "redis://redis:6379/0", "http://otel-collector:4317", "https://api.groq.com/openai/v1", "postgres",
    "user@example.com", "mailto:ops@example.com", "not a url", "", "://@", "redis://", "redis://@host:1",
    "https://example.com/?page=2&sort=asc", "idempotency_key=abc", "a=b",
])
def test_strings_without_credentials_are_unchanged(raw: str) -> None:
    assert redact_text(raw) == raw


@pytest.mark.parametrize("value", [None, 0, 3.5, True, b"redis://:x@y", object])
def test_non_strings_are_returned_unchanged(value: object) -> None:
    assert redact(value) is value


def test_secret_named_keys_and_nested_values() -> None:
    doc = {
        "db_password": DUMMY, "internal_admin_token": DUMMY, "client_secret": DUMMY, "llm_api_key": DUMMY,
        "empty_token": "", "none_password": None,
        "redis_url": f"redis://:{DUMMY}@redis:6379/0", "orders_dsn": f"postgresql://u:{DUMMY}@db/x",
        "nested": {"callback_url": f"https://u:{DUMMY}@hook.example/x", "list": [f"redis://:{DUMMY}@r:1", 7]},
        "idempotency_key": "order-123", "order_service_url": "http://order-service:8000", "port": 8000,
    }
    out = redact(doc)
    assert DUMMY not in json.dumps(out)
    assert out["db_password"] == out["internal_admin_token"] == out["client_secret"] == out["llm_api_key"] == REDACTED
    assert out["empty_token"] == "" and out["none_password"] == ""            # "configured or not" stays visible
    assert out["redis_url"] == "redis://***@redis:6379/0"
    assert out["orders_dsn"] == "postgresql://***@db/x"
    assert out["nested"]["callback_url"] == "https://***@hook.example/x"
    assert out["nested"]["list"] == ["redis://***@r:1", 7]
    assert out["idempotency_key"] == "order-123"                               # business field kept
    assert out["order_service_url"] == "http://order-service:8000" and out["port"] == 8000
    assert doc["redis_url"].endswith("@redis:6379/0") and DUMMY in doc["redis_url"]   # input not mutated


def test_is_secret_key() -> None:
    assert all(is_secret_key(k) for k in ("db_password", "INTERNAL_ADMIN_TOKEN", "api_key", "x_secret"))
    assert not any(is_secret_key(k) for k in ("idempotency_key", "redis_url", "key", "monkey", 3, None))


def test_safe_dict_redacts_the_redis_url_and_secrets() -> None:
    settings = BaseServiceSettings(redis_url=f"redis://:{DUMMY}@redis:6379/0", db_password=DUMMY,
                                   internal_admin_token=DUMMY)
    safe = settings.safe_dict()
    assert DUMMY not in json.dumps(safe)
    assert safe["redis_url"] == "redis://***@redis:6379/0"
    assert safe["db_password"] == "***" and safe["internal_admin_token"] == "***"
    assert safe["http_port"] == settings.http_port and safe["db_host"] == settings.db_host   # the rest is kept
    # the agents' Loki guard accepts exactly these values for the start-up flags
    assert BaseServiceSettings(internal_admin_token="").safe_dict()["internal_admin_token"] == ""


def test_every_log_line_is_redacted(monkeypatch: pytest.MonkeyPatch) -> None:
    """The structlog pipeline itself drops embedded credentials (error strings, stdlib loggers)."""
    stream = io.StringIO()
    monkeypatch.setattr("sys.stdout", stream)
    configure_logging("redaction-test", "0.0.0", "INFO", "json")
    try:
        log = get_logger("redaction-test")
        log.info("service_starting", config=BaseServiceSettings(redis_url=f"redis://:{DUMMY}@redis:6379/0").safe_dict())
        log.error("dependency_failed", error=f"Error connecting to redis://:{DUMMY}@redis:6379/0", token=DUMMY,
                  idempotency_key="order-9")
        logging.getLogger("asyncpg").warning("cannot connect to postgresql://u:%s@postgres/db", DUMMY)
    finally:
        logging.getLogger().handlers.clear()
    text = stream.getvalue()
    assert DUMMY not in text
    lines = [json.loads(line) for line in text.splitlines() if line.strip()]
    assert len(lines) == 3
    assert lines[0]["config"]["redis_url"] == "redis://***@redis:6379/0"
    assert lines[1]["error"] == "Error connecting to redis://***@redis:6379/0" and lines[1]["token"] == "***"
    assert lines[1]["idempotency_key"] == "order-9"
    assert "postgresql://***@postgres/db" in lines[2]["event"]
