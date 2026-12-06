#!/usr/bin/env python3
"""Read-only, field-projecting Docker Engine API proxy for the ``docker_stats`` receiver of otel-collector-docker.

Why it exists (docs/cloud-security.md, R1/R2): the Docker socket is root-equivalent (``:ro`` on the mount does
not restrict the API), and a plain path filter (HAProxy, docker-socket-proxy...) still hands out
``GET /containers/{id}/json``, whose ``Config.Env`` carries every container's secrets.  This proxy is the only
component that touches the socket; the metrics collector (otel-collector-docker, the only other member of the
internal network docker-api) talks to it and gets:

* **only** ``GET`` (405 otherwise), no request body, no ``Upgrade`` / ``Expect`` / ``Transfer-Encoding``;
* **only** four routes, matched on the raw path (no percent-encoding, no ``..``, no ``//``, hex container ids):
  ``/containers/json``, ``/containers/{id}/json``, ``/containers/{id}/stats?stream=false``, and
  ``/events`` restricted to container events - each with an allowlist of query parameters and of ``filters``
  keys (no ``label=``: it would be an oracle on the hidden labels) - 403 otherwise;
* **projected** answers: list, inspect and events keep an allowlist of fields (no ``Env``, no ``Labels``, no
  mounts, no command line, no health-check output, no ``State.Error``); event ``Action`` / ``status`` are cut
  to the event name (Docker appends the exec command line: ``exec_start: <cmd>``); stats (numbers) are
  re-serialised as is;
* bounded memory: at most ``MAX_UPSTREAM`` answers (<= ``MAX_BODY_BYTES`` each) buffered at once, the others wait.

The request sent to the socket is rebuilt from the validated parts (method, canonical path, re-encoded query,
fixed headers, ``Connection: close``): nothing the client sent is forwarded verbatim.  Standard library only.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import signal
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode

SOCKET = os.environ.get("DOCKER_SOCKET", "/var/run/docker.sock")
LISTEN_HOST = os.environ.get("PROXY_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("PROXY_LISTEN_PORT", "2375"))
MAX_CONNECTIONS = int(os.environ.get("PROXY_MAX_CONNECTIONS", "32"))
MAX_EVENT_STREAMS = int(os.environ.get("PROXY_MAX_EVENT_STREAMS", "4"))
HEADER_TIMEOUT_S = 10.0
UPSTREAM_TIMEOUT_S = 30.0
MAX_HEADER_BYTES = 8192
MAX_HEADERS = 40
MAX_QUERY_VALUE = 4096
# Memory bound (container limit 64 MiB): at most MAX_UPSTREAM answers buffered at once, each <= MAX_BODY_BYTES
# (a list of ~1 000 containers; an inspect is ~10 KiB, a stats answer ~3 KiB).  Extra requests wait, they are
# not refused: the collector polls every container in parallel and one stats answer takes ~1.6 s (Docker
# samples twice), so 16 in flight keep a 20-container host well under the collector's 18 s timeout.
MAX_UPSTREAM = int(os.environ.get("PROXY_MAX_UPSTREAM", "16"))
MAX_BODY_BYTES = 1024 * 1024
MAX_EVENT_BYTES = 256 * 1024
HEALTH_PATH = "/_proxy/healthz"

API = r"(?:/v1\.[0-9]{2})?"
CID = r"[a-f0-9]{12,64}"
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
TARGET = re.compile(r"/[A-Za-z0-9._/-]*(?:\?[A-Za-z0-9._~%=&+:,-]*)?")
BOOL = frozenset({"0", "1", "true", "false"})
# Filter keys accepted in ``filters``: what discovery needs, nothing that could serve as an oracle on hidden
# fields (``label=`` would reveal label values - compose paths, user names - one guess at a time).
LIST_FILTER_KEYS = frozenset({"status", "id", "name"})
EVENT_FILTER_KEYS = frozenset({"type", "event", "container"})


@dataclass(frozen=True)
class Route:
    name: str
    pattern: re.Pattern[str]
    query: frozenset[str]
    streaming: bool = False


ROUTES = (
    Route("list", re.compile(rf"{API}/containers/json"), frozenset({"all", "filters", "limit"})),
    Route("inspect", re.compile(rf"{API}/containers/(?P<id>{CID})/json"), frozenset()),
    Route("stats", re.compile(rf"{API}/containers/(?P<id>{CID})/stats"), frozenset({"stream", "one-shot"})),
    Route("events", re.compile(rf"{API}/events"), frozenset({"since", "until", "filters"}), streaming=True),
)


class Denied(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass(frozen=True)
class Allowed:
    route: Route
    upstream_target: str
    container: str | None


# --- request validation -------------------------------------------------------------------------------------
def parse_head(head: bytes) -> tuple[str, str, dict[str, str]]:
    """Request line and headers of a request head (``\\r\\n\\r\\n`` excluded).  Raises Denied(400)."""
    try:
        text = head.decode("ascii")
    except UnicodeDecodeError:
        raise Denied(400, "non-ascii request head") from None
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
        raise Denied(400, "malformed request line")
    method, target, _ = parts
    if len(lines) - 1 > MAX_HEADERS:
        raise Denied(400, "too many headers")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep or not TOKEN.fullmatch(name):           # also rejects obs-fold (leading whitespace)
            raise Denied(400, "malformed header")
        key = name.lower()
        if key in headers:
            raise Denied(400, f"duplicate header {key}")
        headers[key] = value.strip()
    return method, target, headers


def check_headers(headers: dict[str, str]) -> None:
    if "transfer-encoding" in headers or headers.get("content-length", "0") != "0":
        raise Denied(400, "request body not allowed")
    if "upgrade" in headers or "upgrade" in headers.get("connection", "").lower():
        raise Denied(403, "protocol upgrade not allowed")
    if "expect" in headers:
        raise Denied(417, "expect not allowed")


def _filters(raw: str) -> dict[str, object]:
    try:
        value = json.loads(raw)
    except ValueError:
        raise Denied(403, "filters is not JSON") from None
    if not isinstance(value, dict):
        raise Denied(403, "filters is not an object")
    return value


def _check_filters(filters: dict[str, object], allowed: frozenset[str]) -> None:
    for key, value in filters.items():
        if key not in allowed:
            raise Denied(403, f"filter not allowed: {str(key)[:32]}")
        _filter_values(value)


def _filter_values(value: object) -> set[str]:
    """Docker accepts both ``{"type": ["container"]}`` and the legacy ``{"type": {"container": true}}``."""
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return set(value)
    if isinstance(value, dict) and all(isinstance(k, str) and v is True for k, v in value.items()):
        return set(value)
    raise Denied(403, "malformed filter value")


def check_query(route: Route, query: dict[str, str]) -> None:
    extra = set(query) - route.query
    if extra:
        raise Denied(403, f"query parameter not allowed: {sorted(extra)[0][:32]}")
    if route.name == "stats":
        if query.get("stream") not in ("0", "false"):
            raise Denied(403, "stats must be one-shot (stream=false)")
        if "one-shot" in query and query["one-shot"] not in BOOL:
            raise Denied(403, "malformed one-shot")
    elif route.name == "list":
        if "all" in query and query["all"] not in BOOL:
            raise Denied(403, "malformed all")
        if "limit" in query and not query["limit"].isdigit():
            raise Denied(403, "malformed limit")
        if "filters" in query:
            _check_filters(_filters(query["filters"]), LIST_FILTER_KEYS)
    elif route.name == "events":
        if "filters" not in query:
            raise Denied(403, "events must be filtered on type=container")
        filters = _filters(query["filters"])
        if _filter_values(filters.get("type")) != {"container"}:
            raise Denied(403, "events must be filtered on type=container")
        _check_filters(filters, EVENT_FILTER_KEYS)
        for key in ("since", "until"):
            if key in query and not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,9})?", query[key]):
                raise Denied(403, f"malformed {key}")


def check_request(method: str, target: str, headers: dict[str, str]) -> Allowed:
    """Validate a request; return the route and the canonical upstream target.  Raises Denied."""
    if method != "GET":
        raise Denied(405, "only GET is allowed")
    check_headers(headers)
    if not TARGET.fullmatch(target) or "//" in target or ".." in target:
        raise Denied(403, "path not allowed")
    path, _, raw_query = target.partition("?")
    if "%" in path:
        raise Denied(403, "path not allowed")
    for route in ROUTES:
        m = route.pattern.fullmatch(path)
        if m:
            break
    else:
        raise Denied(403, "path not allowed")
    query: dict[str, str] = {}
    if raw_query:
        try:
            pairs = parse_qsl(raw_query, keep_blank_values=True, strict_parsing=True)
        except ValueError:
            raise Denied(403, "malformed query") from None
        for key, value in pairs:
            if key in query:
                raise Denied(403, "duplicate query parameter")
            if len(value) > MAX_QUERY_VALUE or not value.isprintable():
                raise Denied(403, "query value not allowed")
            query[key] = value
    check_query(route, query)
    upstream = path + ("?" + urlencode(query) if query else "")
    return Allowed(route, upstream, m.groupdict().get("id"))


# --- response projection ------------------------------------------------------------------------------------
# State.Error (daemon error text: mount sources, command paths...) is not needed for monitoring: dropped.
STATE_KEEP = ("Status", "Running", "Paused", "Restarting", "OOMKilled", "Dead", "Pid", "ExitCode",
              "StartedAt", "FinishedAt")
INSPECT_KEEP = ("Id", "Name", "Created", "Image", "RestartCount", "Driver", "Platform")
CONFIG_KEEP = ("Hostname", "Image")
HOSTCONFIG_KEEP = ("NanoCpus", "CpuPeriod", "CpuQuota", "CpuShares")
LIST_KEEP = ("Id", "Names", "Image", "ImageID", "Created", "State", "Status")
EVENT_KEEP = ("Type", "Action", "scope", "time", "timeNano", "status", "id", "from")
EVENT_ATTRIBUTES_KEEP = ("name", "image", "exitCode")


def _pick(doc: object, keys: tuple[str, ...]) -> dict[str, object]:
    return {k: doc[k] for k in keys if k in doc} if isinstance(doc, dict) else {}


def project_inspect(doc: dict[str, object]) -> dict[str, object]:
    out = _pick(doc, INSPECT_KEEP)
    out["State"] = _pick(doc.get("State"), STATE_KEEP)
    out["Config"] = _pick(doc.get("Config"), CONFIG_KEEP)
    out["HostConfig"] = _pick(doc.get("HostConfig"), HOSTCONFIG_KEEP)
    return out


def project_list(doc: object) -> list[dict[str, object]]:
    return [_pick(item, LIST_KEEP) for item in doc] if isinstance(doc, list) else []


def _event_name(value: object) -> object:
    """``exec_start: sh -c 'X_PASSWORD=...'`` -> ``exec_start``: Docker appends the exec command line (and the
    health status) to Action/status; only the event name is kept, so no command line reaches the collector."""
    return value.split(":", 1)[0].strip() if isinstance(value, str) else value


def project_event(doc: dict[str, object]) -> dict[str, object]:
    out = _pick(doc, EVENT_KEEP)
    for key in ("Action", "status"):
        if key in out:
            out[key] = _event_name(out[key])
    actor = doc.get("Actor")
    if isinstance(actor, dict):
        out["Actor"] = {"ID": actor.get("ID", ""), "Attributes": _pick(actor.get("Attributes"), EVENT_ATTRIBUTES_KEEP)}
    return out


def project(route: str, doc: object) -> object:
    if route == "inspect":
        return project_inspect(doc) if isinstance(doc, dict) else {}
    if route == "list":
        return project_list(doc)
    return doc                                                  # stats: resource usage numbers only


# --- HTTP plumbing ------------------------------------------------------------------------------------------
REASONS = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
           409: "Conflict", 417: "Expectation Failed", 500: "Internal Server Error", 502: "Bad Gateway",
           503: "Service Unavailable"}
PASS_HEADERS = ("api-version", "ostype", "docker-experimental", "server")


def response_head(status: int, headers: dict[str, str]) -> bytes:
    lines = [f"HTTP/1.1 {status} {REASONS.get(status, 'Error')}"]
    lines += [f"{k}: {v}" for k, v in headers.items()]
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def json_response(status: int, payload: object, upstream_headers: dict[str, str] | None = None) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode()
    headers = {k.title(): v for k, v in (upstream_headers or {}).items() if k in PASS_HEADERS}
    headers.update({"Content-Type": "application/json", "Content-Length": str(len(body))})
    return response_head(status, headers) + body


def parse_response_head(head: bytes) -> tuple[int, dict[str, str]]:
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ValueError("malformed upstream status line")
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return int(parts[1]), headers


async def iter_body(reader: asyncio.StreamReader, headers: dict[str, str], limit: int):
    """Yield the decoded body of an upstream response (chunked, Content-Length or until EOF)."""
    if headers.get("transfer-encoding", "").lower() == "chunked":
        while True:
            size_line = await reader.readline()
            if not size_line:
                raise ConnectionError("upstream closed inside a chunked body")
            size = int(size_line.split(b";", 1)[0].strip() or b"0", 16)
            if size == 0:
                while (await reader.readline()) not in (b"\r\n", b"\n", b""):
                    pass
                return
            if size > limit:
                raise ValueError("upstream chunk too large")
            data = await reader.readexactly(size)
            await reader.readexactly(2)
            yield data
    elif "content-length" in headers:
        length = int(headers["content-length"])
        if length > limit:
            raise ValueError("upstream body too large")
        if length:
            yield await reader.readexactly(length)
    else:
        total = 0
        while chunk := await reader.read(65536):
            total += len(chunk)
            if total > limit:
                raise ValueError("upstream body too large")
            yield chunk


async def open_upstream(target: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, int, dict[str, str]]:
    reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(SOCKET, limit=65536), UPSTREAM_TIMEOUT_S)
    writer.write((f"GET {target} HTTP/1.1\r\nHost: docker\r\nUser-Agent: sre-docker-socket-proxy/1\r\n"
                  "Accept: application/json\r\nConnection: close\r\n\r\n").encode("ascii"))
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), UPSTREAM_TIMEOUT_S)
    status, headers = parse_response_head(head[:-4])
    return reader, writer, status, headers


def _close(writer: asyncio.StreamWriter | None) -> None:
    if writer is not None and not writer.is_closing():
        writer.close()


# --- server -------------------------------------------------------------------------------------------------
log = logging.getLogger("docker-socket-proxy")


def log_event(event: str, level: int = logging.INFO, **fields: object) -> None:
    record = {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
              "level": logging.getLevelName(level), "service": "docker-socket-proxy", "event": event, **fields}
    log.log(level, json.dumps(record, separators=(",", ":")))


class Proxy:
    def __init__(self) -> None:
        self.connections = asyncio.Semaphore(MAX_CONNECTIONS)
        self.event_streams = asyncio.Semaphore(MAX_EVENT_STREAMS)
        self.upstream = asyncio.Semaphore(MAX_UPSTREAM)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.connections.locked():
            # read the head first (briefly): closing with unread data would reset the connection instead of
            # delivering a readable 503
            try:
                await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
            except (asyncio.LimitOverrunError, asyncio.IncompleteReadError, ValueError, TimeoutError,
                    ConnectionError):
                pass
            writer.write(json_response(503, {"message": "too many connections"}))
            log_event("request", logging.WARNING, decision="denied", status=503, reason="connection limit")
            await self._finish(writer)
            return
        async with self.connections:
            try:
                await self._serve(reader, writer)
            except (ConnectionError, asyncio.IncompleteReadError, TimeoutError):
                pass
            except Exception as exc:                            # never leak a traceback to the client
                log_event("proxy_error", logging.ERROR, error_type=type(exc).__name__)
            finally:
                await self._finish(writer)

    @staticmethod
    async def _finish(writer: asyncio.StreamWriter) -> None:
        try:
            await writer.drain()
        except ConnectionError:
            pass
        _close(writer)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        started = time.monotonic()
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEADER_TIMEOUT_S)
        except (asyncio.LimitOverrunError, ValueError):
            writer.write(json_response(400, {"message": "request head too large"}))
            log_event("request", logging.WARNING, decision="denied", status=400, reason="request head too large")
            return
        try:
            method, target, headers = parse_head(head[:-4])
            if method == "GET" and target == HEALTH_PATH:
                await self._health(writer)
                return
            allowed = check_request(method, target, headers)
        except Denied as denied:
            writer.write(json_response(denied.status, {"message": f"denied by docker-socket-proxy: {denied.reason}"}))
            log_event("request", logging.WARNING, decision="denied", status=denied.status, reason=denied.reason)
            return
        if allowed.route.streaming:
            if self.event_streams.locked():
                writer.write(json_response(503, {"message": "too many event streams"}))
                log_event("request", logging.WARNING, decision="denied", status=503, reason="event stream limit")
                return
            async with self.event_streams:
                await self._stream_events(allowed, reader, writer)
            return
        status = await self._forward(allowed, writer)
        log_event("request", decision="allowed", route=allowed.route.name, status=status,
                  container=(allowed.container or "")[:12] or None,
                  duration_ms=round((time.monotonic() - started) * 1000, 1))

    async def _health(self, writer: asyncio.StreamWriter) -> None:
        up_writer = None
        try:
            up_reader, up_writer, status, headers = await open_upstream("/_ping")
            body = b"".join([c async for c in iter_body(up_reader, headers, 1024)])
            ok = status == 200 and body.strip() == b"OK"
        except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            ok = False
        finally:
            _close(up_writer)
        writer.write(json_response(200 if ok else 503, {"status": "ok" if ok else "docker unreachable"}))

    async def _forward(self, allowed: Allowed, writer: asyncio.StreamWriter) -> int:
        up_writer = None
        async with self.upstream:                               # bounds the answers buffered at once
            try:
                up_reader, up_writer, status, headers = await open_upstream(allowed.upstream_target)
                body = b"".join([c async for c in asyncio_timeout_iter(iter_body(up_reader, headers, MAX_BODY_BYTES))])
                doc = json.loads(body) if body.strip() else None
                del body
            except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
                writer.write(json_response(502, {"message": "docker API unavailable"}))
                log_event("upstream_error", logging.WARNING, route=allowed.route.name, error_type=type(exc).__name__)
                return 502
            finally:
                _close(up_writer)
            if status == 200:
                writer.write(json_response(200, project(allowed.route.name, doc), headers))
            else:
                message = doc.get("message", "") if isinstance(doc, dict) else ""
                writer.write(json_response(status, {"message": str(message)[:200]}, headers))
        return status

    async def _stream_events(self, allowed: Allowed, reader: asyncio.StreamReader,
                             writer: asyncio.StreamWriter) -> None:
        up_writer = None
        sent = 0
        status = 502
        try:
            try:
                up_reader, up_writer, status, headers = await open_upstream(allowed.upstream_target)
            except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                writer.write(json_response(502, {"message": "docker API unavailable"}))
                return
            if status != 200:
                body = b"".join([c async for c in iter_body(up_reader, headers, 65536)])
                writer.write(json_response(status, {"message": "docker refused the events request"}, headers))
                return
            out_headers = {k.title(): v for k, v in headers.items() if k in PASS_HEADERS}
            out_headers.update({"Content-Type": "application/json", "Transfer-Encoding": "chunked"})
            writer.write(response_head(200, out_headers))
            await writer.drain()
            log_event("events_stream", decision="allowed", state="opened")

            async def pump() -> None:
                nonlocal sent
                buffer = b""
                async for data in iter_body(up_reader, headers, MAX_EVENT_BYTES):
                    buffer += data
                    if len(buffer) > MAX_EVENT_BYTES:
                        raise ValueError("event too large")
                    while b"\n" in buffer:
                        line, buffer = buffer.split(b"\n", 1)
                        if not line.strip():
                            continue
                        event = json.loads(line)
                        if not isinstance(event, dict) or event.get("Type") not in (None, "container"):
                            continue
                        out = json.dumps(project_event(event), separators=(",", ":")).encode() + b"\n"
                        writer.write(f"{len(out):x}\r\n".encode() + out + b"\r\n")
                        await writer.drain()
                        sent += 1
                writer.write(b"0\r\n\r\n")

            async def client_gone() -> None:
                await reader.read(1)                            # the client never sends more: data or EOF = done

            tasks = [asyncio.create_task(pump()), asyncio.create_task(client_gone())]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                exc = task.exception()
                if exc is not None and not isinstance(exc, (ConnectionError, asyncio.IncompleteReadError)):
                    log_event("events_stream_error", logging.WARNING, error_type=type(exc).__name__)
        finally:
            _close(up_writer)
            if status == 200:
                log_event("events_stream", decision="allowed", state="closed", events=sent)


async def asyncio_timeout_iter(agen, timeout: float = UPSTREAM_TIMEOUT_S):
    """Re-yield an async iterator, bounding the wait for each item."""
    iterator = agen.__aiter__()
    while True:
        try:
            item = await asyncio.wait_for(iterator.__anext__(), timeout)
        except StopAsyncIteration:
            return
        yield item


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    proxy = Proxy()
    server = await asyncio.start_server(proxy.handle, LISTEN_HOST, LISTEN_PORT, limit=MAX_HEADER_BYTES)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    log_event("service_started", port=LISTEN_PORT, socket=SOCKET,
              routes=[r.name for r in ROUTES], max_connections=MAX_CONNECTIONS)
    async with server:
        await stop.wait()
    log_event("service_stopped")


if __name__ == "__main__":
    asyncio.run(main())
