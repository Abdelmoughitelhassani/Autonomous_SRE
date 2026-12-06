"""The only HTTP client the tools have.

* bound to one base URL (``PROMETHEUS_URL``), redirects disabled;
* GET only, and only on an allowlist of read endpoints - no ``/targets``,
  ``/series``, ``/label/*/values`` (they would enumerate the ground-truth
  plane), no ``/federate``, ``/admin`` or lifecycle endpoints;
* bounded response size and timeouts.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import httpx

ALLOWED_PATHS = frozenset({
    "/api/v1/query",
    "/api/v1/query_range",
    "/api/v1/alerts",
    "/api/v1/parse_query",
    "/-/ready",
})
MAX_RESPONSE_BYTES = 5_000_000


class PrometheusError(Exception):
    pass


class ForbiddenEndpoint(PrometheusError):
    pass


class PrometheusReadClient:
    def __init__(self, base_url: str, timeout_s: float = 10.0,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self._timeout_s = timeout_s
        self._client = httpx.AsyncClient(base_url=self.base_url, timeout=timeout_s, follow_redirects=False,
                                         transport=transport)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _get(self, path: str, params: dict[str, Any] | None = None) -> tuple[Any, bytes]:
        if path not in ALLOWED_PATHS:
            raise ForbiddenEndpoint(f"endpoint not allowed: {path}")
        try:
            resp = await self._client.get(path, params=params)
        except httpx.TimeoutException:
            raise PrometheusError("prometheus request timed out") from None
        except httpx.HTTPError as exc:
            raise PrometheusError(f"prometheus unreachable: {type(exc).__name__}") from None
        if len(resp.content) > MAX_RESPONSE_BYTES:
            raise PrometheusError("prometheus response too large")
        if path == "/-/ready":
            return resp.status_code == 200, resp.content
        try:
            body = resp.json()
        except ValueError:
            raise PrometheusError(f"non-JSON response (HTTP {resp.status_code})") from None
        if body.get("status") != "success":
            raise PrometheusError(f"{body.get('errorType', 'error')}: {str(body.get('error', ''))[:300]}")
        return body["data"], resp.content

    async def ready(self) -> bool:
        try:
            ok, _ = await self._get("/-/ready")
            return bool(ok)
        except PrometheusError:
            return False

    async def parse_query(self, promql: str) -> dict[str, Any]:
        data, _ = await self._get("/api/v1/parse_query", {"query": promql})
        return data

    async def query_range(self, promql: str, start: datetime, end: datetime, step_s: int) -> tuple[Any, bytes]:
        return await self._get("/api/v1/query_range", {
            "query": promql, "start": f"{start.timestamp():.3f}", "end": f"{end.timestamp():.3f}",
            "step": str(step_s), "timeout": f"{int(self._timeout_s)}s"})

    async def query(self, promql: str, at: datetime) -> tuple[Any, bytes]:
        """Instant query at ``at`` (used by the dynamic exploration tools, behind the same guard)."""
        return await self._get("/api/v1/query", {"query": promql, "time": f"{at.timestamp():.3f}",
                                                 "timeout": f"{int(self._timeout_s)}s"})

    async def alerts(self) -> tuple[Any, bytes]:
        return await self._get("/api/v1/alerts")
