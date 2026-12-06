"""Outbound HTTP client for service-to-service calls.

* explicit connect/read timeouts;
* bounded retries with exponential back-off, only for *safe* calls
  (idempotent methods, or POSTs carrying an ``Idempotency-Key``) and only on
  transport errors / 502 / 503 / 504;
* ``X-Request-ID`` propagation (trace context is propagated by the httpx
  OpenTelemetry instrumentation);
* per-target metrics (dependency latency, errors, retries);
* an ``outbound`` fault hook.  A ``dependency_timeout`` fault asks for a delay
  (``context["delay_s"]``); the client's deadline is enforced across the delay
  *and* the real call, so an injected delay longer than the timeout is a real
  timeout as seen by every metric, log and span of the caller - while the
  callee never sees the request (exactly like a black-holed network path).
"""

from __future__ import annotations

import asyncio
import random
import time
from typing import Any

import httpx
import structlog

from .faults import FaultRegistry
from .logging import get_logger
from .metrics import (
    HTTP_CLIENT_ERRORS_TOTAL,
    HTTP_CLIENT_REQUEST_DURATION,
    HTTP_CLIENT_REQUESTS_TOTAL,
    HTTP_CLIENT_RETRIES_TOTAL,
)

log = get_logger(__name__)

RETRYABLE_STATUS = {502, 503, 504}
IDEMPOTENT_METHODS = {"GET", "HEAD", "OPTIONS", "PUT", "DELETE"}


class UpstreamError(Exception):
    """A dependency call failed (after retries)."""

    def __init__(self, target: str, message: str, status_code: int | None = None,
                 body: Any = None, error_type: str = "upstream_error") -> None:
        super().__init__(message)
        self.target = target
        self.status_code = status_code
        self.body = body
        self.error_type = error_type


class ServiceClient:
    def __init__(self, service: str, target: str, base_url: str, timeout_s: float = 5.0,
                 max_retries: int = 2, faults: FaultRegistry | None = None) -> None:
        self.service = service
        self.target = target
        self.max_retries = max_retries
        self._faults = faults
        self._timeout_s = timeout_s
        self._client = httpx.AsyncClient(
            base_url=base_url,
            timeout=httpx.Timeout(timeout_s, connect=min(2.0, timeout_s)),
            limits=httpx.Limits(max_connections=50, max_keepalive_connections=20),
            headers={"user-agent": f"{service}/httpx"},
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(self, method: str, path: str, *, json: Any = None, params: dict | None = None,
                      headers: dict[str, str] | None = None, retries: int | None = None,
                      timeout_s: float | None = None) -> httpx.Response:
        method = method.upper()
        hdrs = dict(headers or {})
        request_id = structlog.contextvars.get_contextvars().get("request_id")
        if request_id and "x-request-id" not in {k.lower() for k in hdrs}:
            hdrs["X-Request-ID"] = str(request_id)

        safe = method in IDEMPOTENT_METHODS or "idempotency-key" in {k.lower() for k in hdrs}
        max_retries = (retries if retries is not None else self.max_retries) if safe else 0

        injected_delay = 0.0
        if self._faults is not None:
            injected_delay = float((await self._faults.outbound(self.target, method)).get("delay_s", 0.0))
        budget = timeout_s if timeout_s is not None else self._timeout_s

        attempt = 0
        while True:
            start = time.perf_counter()
            try:
                if injected_delay > 0:
                    if injected_delay >= budget:
                        await asyncio.sleep(budget)
                        raise httpx.ReadTimeout("deadline exceeded", request=None)
                    await asyncio.sleep(injected_delay)
                resp = await self._client.request(
                    method, path, json=json, params=params, headers=hdrs,
                    timeout=(budget - injected_delay) if injected_delay > 0 else
                            (timeout_s if timeout_s is not None else httpx.USE_CLIENT_DEFAULT),
                )
                self._observe(method, str(resp.status_code), start)
                if resp.status_code in RETRYABLE_STATUS and attempt < max_retries:
                    attempt += 1
                    await self._backoff(attempt, path, f"http_{resp.status_code}")
                    continue
                return resp
            except httpx.TimeoutException as exc:
                self._observe(method, "timeout", start)
                if attempt < max_retries:
                    attempt += 1
                    await self._backoff(attempt, path, "timeout")
                    continue
                HTTP_CLIENT_ERRORS_TOTAL.labels(self.service, self.target, "timeout").inc()
                log.error("upstream_timeout", target=self.target, method=method, path=path, attempts=attempt + 1)
                raise UpstreamError(self.target, f"{self.target} timed out", error_type="timeout") from exc
            except httpx.TransportError as exc:
                self._observe(method, "connection_error", start)
                if attempt < max_retries:
                    attempt += 1
                    await self._backoff(attempt, path, "connection_error")
                    continue
                HTTP_CLIENT_ERRORS_TOTAL.labels(self.service, self.target, "connection_error").inc()
                log.error("upstream_unreachable", target=self.target, method=method, path=path,
                          error=str(exc), attempts=attempt + 1)
                raise UpstreamError(self.target, f"{self.target} unreachable: {exc}",
                                    error_type="connection_error") from exc

    async def _backoff(self, attempt: int, path: str, reason: str) -> None:
        HTTP_CLIENT_RETRIES_TOTAL.labels(self.service, self.target).inc()
        delay = min(0.1 * (2 ** (attempt - 1)), 1.0) * (0.8 + 0.4 * random.random())
        log.warning("upstream_retry", target=self.target, path=path, attempt=attempt, reason=reason,
                    delay_ms=round(delay * 1000))
        await asyncio.sleep(delay)

    def _observe(self, method: str, status: str, start: float) -> None:
        HTTP_CLIENT_REQUEST_DURATION.labels(self.service, self.target, method).observe(time.perf_counter() - start)
        HTTP_CLIENT_REQUESTS_TOTAL.labels(self.service, self.target, method, status).inc()

    # --- convenience ---------------------------------------------------------------
    async def get_json(self, path: str, **kw) -> Any:
        resp = await self.request("GET", path, **kw)
        return self._json_or_raise(resp)

    async def post_json(self, path: str, json: Any, **kw) -> Any:
        resp = await self.request("POST", path, json=json, **kw)
        return self._json_or_raise(resp)

    def _json_or_raise(self, resp: httpx.Response) -> Any:
        if resp.status_code >= 500:
            HTTP_CLIENT_ERRORS_TOTAL.labels(self.service, self.target, f"http_{resp.status_code}").inc()
            raise UpstreamError(self.target, f"{self.target} returned {resp.status_code}",
                                status_code=resp.status_code, body=_safe_json(resp),
                                error_type=f"http_{resp.status_code}")
        if resp.status_code >= 400:
            raise UpstreamError(self.target, f"{self.target} rejected the request ({resp.status_code})",
                                status_code=resp.status_code, body=_safe_json(resp),
                                error_type="client_error")
        return _safe_json(resp)

    async def health(self) -> bool:
        try:
            resp = await self.request("GET", "/health", retries=0, timeout_s=2.0)
            return resp.status_code == 200
        except UpstreamError:
            return False


def _safe_json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        return {"raw": resp.text[:500]}
