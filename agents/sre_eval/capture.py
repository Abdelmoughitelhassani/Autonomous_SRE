"""Capture and offline replay of the Prometheus and Loki interactions of an investigation.

A capture holds the *raw* backend responses (before the agent's guard), keyed by endpoint and
normalised parameters.  Replaying it through ``ReplayTransport`` makes the agent's own client, guard,
evidence collector and tools run unchanged, offline.  A request that is not in the capture is
answered with an explicit ``replay_miss`` error (never with invented data) and counted.

``meta.backend`` says which backend was recorded (captures written before it existed are Prometheus).
``save`` refuses to overwrite an existing file and stores ``meta.fingerprint`` (SHA-256 over every request
key and response body); ``load`` recomputes it and refuses a capture whose content was modified.  The gzip
header carries no timestamp, so saving the same capture twice gives the same bytes.

Captures contain telemetry only - never ground truth (that lives in the evaluator's trial records).
"""

from __future__ import annotations

import gzip
import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl, urlencode, urlparse

import httpx
from pydantic import BaseModel, Field

from sre_agents.contracts.common import TimeWindow, utcnow

CaptureSource = Literal["live", "reconstructed_from_tsdb", "synthetic"]
CaptureBackend = Literal["prometheus", "loki"]
READY_PATHS = {"/-/ready": "Prometheus Server is Ready (replay).", "/ready": "ready (replay)"}
IGNORED_PARAMS = frozenset({"timeout"})   # client-side setting, not part of what was asked


def request_key(method: str, path: str, params: dict[str, str]) -> str:
    clean = sorted((k, v) for k, v in params.items() if k not in IGNORED_PARAMS)
    return f"{method.upper()} {path}?{urlencode(clean)}"


class Interaction(BaseModel):
    method: str
    path: str
    params: dict[str, str]
    status: int
    body: str

    @property
    def key(self) -> str:
        return request_key(self.method, self.path, self.params)


class CaptureMeta(BaseModel):
    capture_id: str
    created_at: datetime = Field(default_factory=utcnow)
    source: CaptureSource
    window: TimeWindow
    backend: CaptureBackend = "prometheus"
    collector: dict[str, int] = Field(description="Collector limits used (Prometheus: max_series / max_points / "
                                                  "min_step_s; Loki: max_entries / max_samples / ...): replay "
                                                  "must use the same")
    fingerprint: str | None = Field(default=None, description="Capture.fingerprint() at save time.")
    notes: list[str] = Field(default_factory=list)


class CaptureIntegrityError(ValueError):
    """The capture on disk does not match the fingerprint it was saved with."""


class Capture(BaseModel):
    meta: CaptureMeta
    interactions: list[Interaction] = Field(default_factory=list)

    def index(self) -> dict[str, Interaction]:
        return {i.key: i for i in self.interactions}

    def save(self, path: Path, *, overwrite: bool = False) -> None:
        if path.exists() and not overwrite:
            raise FileExistsError(f"refusing to overwrite an existing capture: {path}")
        self.meta.fingerprint = self.fingerprint()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        with tmp.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as fh:
            fh.write(self.model_dump_json().encode("utf-8"))
        if path.exists() and not overwrite:          # created meanwhile: never clobber it
            tmp.unlink()
            raise FileExistsError(f"refusing to overwrite an existing capture: {path}")
        tmp.replace(path)

    @classmethod
    def load(cls, path: Path, *, verify: bool = True) -> Capture:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            cap = cls.model_validate_json(fh.read())
        if verify and cap.meta.fingerprint is not None and cap.meta.fingerprint != cap.fingerprint():
            raise CaptureIntegrityError(f"{path}: content does not match its fingerprint {cap.meta.fingerprint}")
        return cap

    def fingerprint(self) -> str:
        h = hashlib.sha256()
        for i in sorted(self.interactions, key=lambda x: x.key):
            h.update(i.key.encode())
            h.update(hashlib.sha256(i.body.encode()).digest())
        return h.hexdigest()[:16]


def _params(request: httpx.Request) -> dict[str, str]:
    return dict(parse_qsl(urlparse(str(request.url)).query, keep_blank_values=True))


class RecordingTransport(httpx.AsyncBaseTransport):
    """Forwards to a real transport and records every exchange into ``capture``."""

    def __init__(self, inner: httpx.AsyncBaseTransport, capture: Capture) -> None:
        self._inner = inner
        self.capture = capture

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        resp = await self._inner.handle_async_request(request)
        body = await resp.aread()
        self.capture.interactions.append(Interaction(
            method=request.method, path=urlparse(str(request.url)).path, params=_params(request),
            status=resp.status_code, body=body.decode("utf-8", errors="replace")))
        # ``aread`` returns the decoded body: drop the transfer headers so the client does not decode it twice.
        headers = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-encoding", "content-length",
                                                                               "transfer-encoding")}
        return httpx.Response(resp.status_code, headers=headers, content=body, request=request)

    async def aclose(self) -> None:
        await self._inner.aclose()


class ReplayTransport(httpx.AsyncBaseTransport):
    """Serves a capture offline.  Misses are answered with an explicit error and recorded."""

    def __init__(self, capture: Capture) -> None:
        self._index = capture.index()
        self.misses: list[str] = []
        self.hits = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        path = urlparse(str(request.url)).path
        if path in READY_PATHS:
            return httpx.Response(200, text=READY_PATHS[path], request=request)
        key = request_key(request.method, path, _params(request))
        hit = self._index.get(key)
        if hit is None:
            self.misses.append(key)
            return httpx.Response(200, request=request, json={
                "status": "error", "errorType": "replay_miss", "error": "request not present in the capture"})
        self.hits += 1
        return httpx.Response(hit.status, request=request, content=hit.body.encode(),
                              headers={"content-type": "application/json"})


def dump_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, default=str)
