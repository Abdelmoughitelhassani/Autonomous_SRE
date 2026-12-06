"""How the simulator reaches the sandbox: plain HTTP to allowlisted hosts.

There is exactly one way to inject a fault - the target's token-protected
admin endpoint (``/internal/faults/{name}`` on services, ``/control/load`` on
the traffic generator).  No docker socket, no shell, no host access: if a
scenario cannot be expressed through those endpoints it cannot exist.
"""

from __future__ import annotations

from typing import Any, Protocol

import httpx

from .models import TargetName


class TransportError(Exception):
    def __init__(self, service: str, message: str, status_code: int | None = None, reachable: bool = True) -> None:
        super().__init__(message)
        self.service = service
        self.status_code = status_code
        self.reachable = reachable


class FaultTransport(Protocol):
    async def enable(self, service: TargetName, fault: str, params: dict[str, Any]) -> dict[str, Any]: ...
    async def disable(self, service: TargetName, fault: str) -> None: ...
    async def clear(self, service: TargetName) -> None: ...
    async def active(self, service: TargetName) -> dict[str, dict[str, Any]] | None:
        """Active faults keyed by name; ``None`` when the service is unreachable."""
        ...

    async def aclose(self) -> None: ...


class HttpFaultTransport:
    def __init__(self, base_urls: dict[str, str], token: str, timeout_s: float = 10.0) -> None:
        self._urls = dict(base_urls)
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(timeout_s, connect=2.0),
                                         headers={"authorization": f"Bearer {token}",
                                                  "user-agent": "incident-simulator/httpx"})

    def url(self, service: str) -> str:
        try:
            return self._urls[service]
        except KeyError:  # not allowlisted - the model already forbids it, this is defence in depth
            raise TransportError(service, f"'{service}' is not an allowed target") from None

    async def _call(self, service: str, method: str, path: str, **kw) -> httpx.Response:
        try:
            resp = await self._client.request(method, f"{self.url(service)}{path}", **kw)
        except httpx.HTTPError as exc:
            raise TransportError(service, f"{service} unreachable: {exc}", reachable=False) from exc
        if resp.status_code >= 400:
            raise TransportError(service, f"{service} answered {resp.status_code}: {resp.text[:300]}",
                                 status_code=resp.status_code)
        return resp

    # --- services: /internal/faults --------------------------------------------------------------
    async def enable(self, service: TargetName, fault: str, params: dict[str, Any]) -> dict[str, Any]:
        if service == "traffic-generator":
            if fault != "load":
                raise TransportError(service, f"traffic-generator has no fault '{fault}'", status_code=404)
            return (await self._call(service, "PUT", "/control/load", json=params)).json()
        return (await self._call(service, "PUT", f"/internal/faults/{fault}", json={"params": params})).json()

    async def disable(self, service: TargetName, fault: str) -> None:
        if service == "traffic-generator":
            await self._call(service, "DELETE", "/control/load")
            return
        await self._call(service, "DELETE", f"/internal/faults/{fault}")

    async def clear(self, service: TargetName) -> None:
        if service == "traffic-generator":
            await self._call(service, "DELETE", "/control/load")
            return
        await self._call(service, "DELETE", "/internal/faults")

    async def active(self, service: TargetName) -> dict[str, dict[str, Any]] | None:
        try:
            if service == "traffic-generator":
                st = (await self._call(service, "GET", "/control")).json()
                return {"load": st} if st.get("active") else {}
            body = (await self._call(service, "GET", "/internal/faults")).json()
            return {f["name"]: f for f in body.get("active", [])}
        except TransportError as exc:
            if exc.reachable:
                raise
            return None

    async def aclose(self) -> None:
        await self._client.aclose()
