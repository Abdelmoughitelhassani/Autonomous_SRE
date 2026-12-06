"""Credential redaction for logged values (configuration dumps, error messages, any log field).

Two kinds of leaks are covered:

* **secret-named keys** (containing ``password``, ``passwd``, ``token``, ``secret``, ``credential``, ``apikey``,
  ``api_key``, ``access_key``, ``private_key``): the whole value becomes ``"***"`` (``""`` when unset, so
  "configured or not" stays visible; the Loki guard of the agents relies on exactly these two values).
  A generic ``*_key`` is deliberately not matched (``idempotency_key`` is a business field);
* **credentials embedded in strings**, whatever the key: the userinfo of a URL
  (``redis://:pw@redis:6379/0`` -> ``redis://***@redis:6379/0``, ``https://user:pw@host`` ->
  ``https://***@host``) and secret-named query parameters (``?password=...``, ``&token=...``).

Host, port, path and the other parameters are kept: they are what an operator needs to debug a connection.
The functions never raise on odd input (``None``, numbers, invalid URLs are returned unchanged) and never
echo the redacted part anywhere.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED = "***"

# scheme://userinfo@  - userinfo stops at "/", whitespace, "?", "#", quotes; the last "@" before the host wins
# (passwords sometimes contain a raw "@").
_URL_USERINFO = re.compile(r"(?P<scheme>\b[A-Za-z][A-Za-z0-9+.\-]*://)(?P<userinfo>[^/\s?#\"'<>]*)@")
# Deliberately explicit words: a generic "*_key" would also hide business fields such as idempotency_key.
_SECRET_WORDS = ("password", "passwd", "token", "secret", "credential", "apikey", "api_key", "api-key",
                 "access_key", "private_key")
_SECRET_WORD_RE = "|".join(re.escape(w) for w in _SECRET_WORDS)
_QUERY_SECRET = re.compile(
    r"(?P<name>[?&;][A-Za-z0-9_\-]*?(?:" + _SECRET_WORD_RE + r")[A-Za-z0-9_\-]*=)(?P<value>[^&;#\s\"'<>]*)",
    re.IGNORECASE)
_SECRET_KEY = re.compile(_SECRET_WORD_RE, re.IGNORECASE)


def is_secret_key(key: object) -> bool:
    """True for configuration / log keys whose value is a secret as a whole."""
    return isinstance(key, str) and bool(_SECRET_KEY.search(key))


def redact_text(value: str) -> str:
    """Remove URL userinfo and secret-named query parameter values from a string."""
    if "://" not in value and "=" not in value:
        return value
    value = _URL_USERINFO.sub(lambda m: f"{m.group('scheme')}{REDACTED}@" if m.group("userinfo") else m.group(0),
                              value)
    return _QUERY_SECRET.sub(lambda m: f"{m.group('name')}{REDACTED}" if m.group("value") else m.group(0), value)


def redact(value: Any, _depth: int = 0) -> Any:
    """Recursively redact a value (dict keys by name, every string by content).  Never raises."""
    if _depth > 20:
        return value
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: ((REDACTED if v not in (None, "") else "") if is_secret_key(k) else redact(v, _depth + 1))
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(redact(v, _depth + 1) for v in value)
    return value
