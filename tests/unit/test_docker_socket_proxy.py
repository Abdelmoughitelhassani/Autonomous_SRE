"""Docker API proxy of the collector (observability/docker-socket-proxy/proxy.py, R1/R2 of docs/cloud-security.md).

Pure checks (allow/deny matrix, projection) plus end-to-end checks against a fake Docker daemon on a unix
socket: the real socket is never used here.  A denied request must never reach the daemon.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("docker_socket_proxy", ROOT / "observability/docker-socket-proxy/proxy.py")
proxy = importlib.util.module_from_spec(_spec)
sys.modules["docker_socket_proxy"] = proxy
_spec.loader.exec_module(proxy)

CID = "a" * 64
EVENTS_FILTER = "%7B%22type%22%3A%5B%22container%22%5D%7D"           # {"type":["container"]}


# --- allow / deny matrix ------------------------------------------------------------------------------------
@pytest.mark.parametrize("target, route", [
    ("/v1.44/containers/json", "list"),
    ("/containers/json?all=0", "list"),
    (f"/v1.44/containers/{CID}/json", "inspect"),
    (f"/v1.44/containers/{CID[:12]}/json", "inspect"),
    (f"/v1.44/containers/{CID}/stats?stream=false", "stats"),
    (f"/v1.44/containers/{CID}/stats?stream=0&one-shot=true", "stats"),
    (f"/v1.44/events?filters={EVENTS_FILTER}", "events"),
    (f"/v1.44/events?since=1795861427.123456789&filters={EVENTS_FILTER}", "events"),
    # {"status":["running"]} and {"type":["container"],"event":["start","die"]}: what discovery may send
    ("/v1.44/containers/json?all=1&filters=%7B%22status%22%3A%5B%22running%22%5D%7D", "list"),
    ("/v1.44/events?filters=%7B%22type%22%3A%5B%22container%22%5D%2C%22event%22%3A%5B%22start%22%2C%22die%22%5D%7D",
     "events"),
])
def test_allowed_requests(target, route):
    allowed = proxy.check_request("GET", target, {"host": "x"})
    assert allowed.route.name == route


@pytest.mark.parametrize("method, target, status", [
    ("POST", "/v1.44/containers/create", 405),
    ("POST", f"/v1.44/containers/{CID}/stop", 405),
    ("DELETE", f"/v1.44/containers/{CID}", 405),
    ("PUT", f"/v1.44/containers/{CID}/archive", 405),
    ("HEAD", "/v1.44/containers/json", 405),
    ("get", "/v1.44/containers/json", 405),
    ("GET", "/v1.44/info", 403),
    ("GET", "/v1.44/version", 403),
    ("GET", "/_ping", 403),
    ("GET", "/v1.44/secrets", 403),
    ("GET", "/v1.44/images/json", 403),
    ("GET", "/v1.44/volumes", 403),
    ("GET", "/v1.44/networks", 403),
    ("GET", "/v1.44/swarm", 403),
    ("GET", f"/v1.44/containers/{CID}/logs?stdout=1", 403),
    ("GET", f"/v1.44/containers/{CID}/archive?path=/etc", 403),
    ("GET", f"/v1.44/containers/{CID}/export", 403),
    ("GET", f"/v1.44/containers/{CID}/attach/ws", 403),
    ("GET", f"/v1.44/containers/{CID}/top", 403),
    ("GET", f"/v1.44/containers/{CID}/changes", 403),
    ("GET", "/v1.44/containers/redis/json", 403),                   # names are not ids
    ("GET", f"/v1.44/containers/{CID}/../../images/json", 403),
    ("GET", "/v1.44/containers/%2e%2e/images/json", 403),
    ("GET", f"/v1.44/containers/{CID}%2Fjson", 403),
    ("GET", "//containers/json", 403),
    ("GET", "/v1.44//containers/json", 403),
    ("GET", "/v1x44/containers/json", 403),
    ("GET", "/v1.44/containers/json/", 403),
    ("GET", "/v1.44/containers/json?size=1", 403),                  # size: expensive, not needed
    ("GET", "/v1.44/containers/json?all=yes", 403),
    ("GET", f"/v1.44/containers/{CID}/stats", 403),                 # streaming stats: one-shot only
    ("GET", f"/v1.44/containers/{CID}/stats?stream=true", 403),
    ("GET", f"/v1.44/containers/{CID}/stats?stream=false&stream=true", 403),
    ("GET", f"/v1.44/containers/{CID}/json?size=1", 403),
    ("GET", "/v1.44/events", 403),                                  # unfiltered: image/network/volume events
    ("GET", "/v1.44/events?filters=%7B%22type%22%3A%5B%22image%22%5D%7D", 403),
    ("GET", "/v1.44/events?filters=%7B%22type%22%3A%5B%22container%22%2C%22image%22%5D%7D", 403),
    ("GET", "/v1.44/events?filters=notjson", 403),
    ("GET", f"/v1.44/events?since=yesterday&filters={EVENTS_FILTER}", 403),
    # filter keys outside the allowlist: {"label":["a=b"]} would be an oracle on the hidden labels
    ("GET", "/v1.44/containers/json?filters=%7B%22label%22%3A%5B%22a%3Db%22%5D%7D", 403),
    ("GET", "/v1.44/containers/json?filters=%7B%22ancestor%22%3A%5B%22redis%22%5D%7D", 403),
    ("GET", "/v1.44/events?filters=%7B%22type%22%3A%5B%22container%22%5D%2C%22label%22%3A%5B%22a%3Db%22%5D%7D", 403),
    ("GET", "http://docker/v1.44/containers/json", 403),            # absolute form
    ("GET", "*", 403),
    ("GET", "/v1.44/containers/json#x", 403),
    ("GET", "/v1.44/containers/json?all=1;x", 403),
])
def test_denied_requests(method, target, status):
    with pytest.raises(proxy.Denied) as err:
        proxy.check_request(method, target, {"host": "x"})
    assert err.value.status == status


@pytest.mark.parametrize("headers, status", [
    ({"content-length": "12"}, 400),
    ({"transfer-encoding": "chunked"}, 400),
    ({"upgrade": "tcp"}, 403),
    ({"connection": "Upgrade"}, 403),
    ({"expect": "100-continue"}, 417),
])
def test_denied_headers(headers, status):
    with pytest.raises(proxy.Denied) as err:
        proxy.check_request("GET", "/v1.44/containers/json", headers)
    assert err.value.status == status


@pytest.mark.parametrize("head", [
    b"GET /v1.44/containers/json HTTP/1.1\r\nHost: x\r\n x-folded: y",     # obs-fold
    b"GET /v1.44/containers/json HTTP/1.1\r\nHost: x\r\nHost: y",           # duplicate header
    b"GET /v1.44/containers/json HTTP/2.0\r\nHost: x",
    b"GET  /v1.44/containers/json HTTP/1.1",
    b"GET /v1.44/containers/json HTTP/1.1\r\nBad Header: x",
    "GET /v1.44/containers/json\u00e9 HTTP/1.1".encode(),
])
def test_malformed_heads_are_rejected(head):
    with pytest.raises(proxy.Denied) as err:
        proxy.parse_head(head)
    assert err.value.status == 400


def test_upstream_target_is_rebuilt_canonically():
    allowed = proxy.check_request("GET", f"/v1.44/containers/{CID}/stats?stream=false", {})
    assert allowed.upstream_target == f"/v1.44/containers/{CID}/stats?stream=false"
    assert allowed.container == CID


# --- projection ---------------------------------------------------------------------------------------------
INSPECT = {
    "Id": CID, "Name": "/payment-service", "Created": "2026-11-28T10:00:00Z", "Image": "sha256:abc",
    "RestartCount": 1, "Path": "python", "Args": ["-m", "app.main", "--token=s3cret"],
    "State": {"Status": "running", "Running": True, "Pid": 42, "StartedAt": "2026-11-28T10:00:01Z",
              "Error": "error mounting /home/s3cret-user/app",
              "Health": {"Status": "healthy", "Log": [{"Output": "PASSWORD=s3cret"}]}},
    "Config": {"Hostname": "abc", "Image": "autonomous-sre/payment-service:1.0.0",
               "Env": ["PAYMENTS_DB_PASSWORD=s3cret", "INTERNAL_ADMIN_TOKEN=s3cret"],
               "Cmd": ["--requirepass", "s3cret"], "Labels": {"com.docker.compose.project.working_dir": "C:/x"}},
    "HostConfig": {"NanoCpus": 0, "Binds": ["/:/host"], "Memory": 1},
    "Mounts": [{"Source": "/var/run/docker.sock"}], "NetworkSettings": {"Networks": {"sre-net": {}}},
}


def test_inspect_projection_drops_env_command_labels_mounts_and_health_output():
    out = proxy.project("inspect", json.loads(json.dumps(INSPECT)))
    text = json.dumps(out)
    assert "s3cret" not in text and "Env" not in text and "Labels" not in text and "Mounts" not in text
    assert "Binds" not in text and "Health" not in text and "Args" not in text and "Cmd" not in text
    assert out["Config"] == {"Hostname": "abc", "Image": "autonomous-sre/payment-service:1.0.0"}
    assert out["State"]["Running"] is True and out["RestartCount"] == 1 and out["Name"] == "/payment-service"
    assert "Error" not in out["State"] and out["State"]["StartedAt"] == "2026-11-28T10:00:01Z"


def test_list_projection_keeps_ids_only():
    doc = [{"Id": CID, "Names": ["/redis"], "Image": "redis", "State": "running", "Status": "Up",
            "Command": "redis-server --requirepass s3cret", "Labels": {"a": "b"}, "Mounts": [{}], "Ports": []}]
    out = proxy.project("list", doc)
    assert out == [{"Id": CID, "Names": ["/redis"], "Image": "redis", "State": "running", "Status": "Up"}]


def test_event_projection():
    event = {"Type": "container", "Action": "start", "Actor": {"ID": CID, "Attributes": {
        "name": "redis", "image": "redis:7", "com.docker.compose.project.config_files": "C:/Users/x"}},
        "scope": "local", "time": 1, "timeNano": 1}
    out = proxy.project_event(event)
    assert out["Actor"] == {"ID": CID, "Attributes": {"name": "redis", "image": "redis:7"}}
    assert out["Action"] == "start"


@pytest.mark.parametrize("action, name", [
    ("exec_start: sh -c 'REDISCLI_AUTH=s3cret redis-cli ping'", "exec_start"),
    ("exec_create: python /app/common/healthcheck.py --token=s3cret", "exec_create"),
    ("health_status: healthy", "health_status"),
    ("die", "die"),
])
def test_event_projection_keeps_only_the_event_name(action, name):
    event = {"Type": "container", "Action": action, "status": action, "id": CID, "Actor": {"ID": CID}}
    out = proxy.project_event(event)
    assert out["Action"] == out["status"] == name
    assert "s3cret" not in json.dumps(out)


# --- end to end against a fake daemon -------------------------------------------------------------------
class FakeDocker:
    """Minimal Docker daemon on a unix socket: records every request it receives."""

    def __init__(self, path: str):
        self.path = path
        self.requests: list[str] = []
        self.events: asyncio.Queue[bytes | None] = asyncio.Queue()
        self.event_conn_closed = asyncio.Event()

    async def start(self):
        self.server = await asyncio.start_unix_server(self.handle, self.path)

    async def handle(self, reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        line = head.split(b"\r\n", 1)[0].decode()
        self.requests.append(line)
        target = line.split(" ")[1]
        if target == "/_ping":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nApi-Version: 1.56\r\n\r\nOK")
        elif "/containers/404" in target:
            body = b'{"message":"No such container: x"}'
            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        elif target.endswith("/json") and "/containers/" in target and not target.endswith("containers/json"):
            body = json.dumps(INSPECT).encode()
            # chunked on purpose: the proxy must decode it before projecting
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n")
            half = len(body) // 2
            for part in (body[:half], body[half:]):
                writer.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
            writer.write(b"0\r\n\r\n")
        elif target.startswith("/v1.44/events"):
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n")
            await writer.drain()
            # the proxy closing its upstream connection = EOF on this side
            closed = asyncio.create_task(reader.read())
            try:
                while True:
                    item = asyncio.create_task(self.events.get())
                    done, _ = await asyncio.wait({item, closed}, return_when=asyncio.FIRST_COMPLETED)
                    if closed in done:
                        item.cancel()
                        break
                    data = item.result()
                    if data is None:
                        writer.write(b"0\r\n\r\n")
                        break
                    writer.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
                    await writer.drain()
            except ConnectionError:
                pass
            finally:
                self.event_conn_closed.set()
        else:
            body = b'[{"Id":"' + CID.encode() + b'","Names":["/x"],"Command":"secret-cmd"}]'
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        await writer.drain()
        writer.close()


async def _request(port: int, raw: bytes, read_until_close: bool = True) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(raw)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 5) if read_until_close else b""
    writer.close()
    return data


def _split(resp: bytes) -> tuple[int, bytes]:
    head, _, body = resp.partition(b"\r\n\r\n")
    return int(head.split(b" ")[1]), body


@pytest.fixture
def env(tmp_path, monkeypatch):
    sock = str(tmp_path / "docker.sock")
    monkeypatch.setattr(proxy, "SOCKET", sock)

    async def setup():
        fake = FakeDocker(sock)
        await fake.start()
        p = proxy.Proxy()
        server = await asyncio.start_server(p.handle, "127.0.0.1", 0, limit=proxy.MAX_HEADER_BYTES)
        return fake, server, server.sockets[0].getsockname()[1]

    return setup


def test_e2e_inspect_is_projected_and_denials_never_reach_docker(env):
    async def scenario():
        fake, server, port = await env()
        status, body = _split(await _request(port, f"GET /v1.44/containers/{CID}/json HTTP/1.1\r\nHost: x\r\n\r\n".encode()))
        assert status == 200
        doc = json.loads(body)
        assert doc["Name"] == "/payment-service" and "s3cret" not in body.decode() and "Env" not in doc["Config"]
        status, body = _split(await _request(port, b"GET /v1.44/containers/json HTTP/1.1\r\nHost: x\r\n\r\n"))
        assert status == 200 and b"secret-cmd" not in body
        seen = len(fake.requests)
        for raw in (b"POST /v1.44/containers/create HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}",
                    b"GET /v1.44/info HTTP/1.1\r\nHost: x\r\n\r\n",
                    b"GET /v1.44/containers/json HTTP/1.1\r\nHost: x\r\nUpgrade: tcp\r\nConnection: Upgrade\r\n\r\n",
                    b"GET /v1.44/containers/json HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                    b"GET /v1.44/containers/json HTTP/1.1\r\n" + b"X-Long: " + b"a" * 9000 + b"\r\n\r\n"):
            status, _ = _split(await _request(port, raw))
            assert status in (400, 403, 405)
        assert len(fake.requests) == seen                       # nothing denied reached the daemon
        # the daemon only ever saw rebuilt GETs
        assert all(r.startswith("GET ") and r.endswith(" HTTP/1.1") for r in fake.requests)
        server.close()

    asyncio.run(scenario())


def test_e2e_upstream_error_is_passed_without_details(env):
    async def scenario():
        fake, server, port = await env()
        status, body = _split(await _request(port, b"GET /v1.44/containers/404404404404/json HTTP/1.1\r\nHost: x\r\n\r\n"))
        assert status == 404 and json.loads(body) == {"message": "No such container: x"}
        server.close()

    # "404404404404" is a valid 12-hex id
    asyncio.run(scenario())


def test_e2e_health(env):
    async def scenario():
        fake, server, port = await env()
        status, body = _split(await _request(port, b"GET /_proxy/healthz HTTP/1.1\r\nHost: x\r\n\r\n"))
        assert status == 200 and json.loads(body) == {"status": "ok"}
        server.close()

    asyncio.run(scenario())


def test_e2e_health_without_docker(tmp_path, monkeypatch):
    monkeypatch.setattr(proxy, "SOCKET", str(tmp_path / "missing.sock"))

    async def scenario():
        server = await asyncio.start_server(proxy.Proxy().handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        status, _ = _split(await _request(port, b"GET /_proxy/healthz HTTP/1.1\r\nHost: x\r\n\r\n"))
        assert status == 503
        status, _ = _split(await _request(port, b"GET /v1.44/containers/json HTTP/1.1\r\nHost: x\r\n\r\n"))
        assert status == 502
        server.close()

    asyncio.run(scenario())


def test_e2e_events_are_projected_streamed_and_closed_with_the_client(env):
    async def scenario():
        fake, server, port = await env()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"GET /v1.44/events?filters={EVENTS_FILTER} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        await writer.drain()
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        assert b" 200 " in head and b"chunked" in head.lower()
        secret_event = {"Type": "container", "Action": "start",
                        "Actor": {"ID": CID, "Attributes": {"name": "w", "secret.label": "s3cret"}}}
        image_event = {"Type": "image", "Action": "pull", "Actor": {"ID": "img", "Attributes": {}}}
        # two events in one upstream chunk, one split across chunks
        a = json.dumps(secret_event).encode() + b"\n"
        b = json.dumps(image_event).encode() + b"\n"
        await fake.events.put(a + b[:10])
        await fake.events.put(b[10:] + a)
        got = []
        while len(got) < 2:
            size = int((await asyncio.wait_for(reader.readline(), 5)).strip(), 16)
            got.append(json.loads(await reader.readexactly(size)))
            await reader.readexactly(2)
        assert all(e["Actor"]["Attributes"] == {"name": "w"} for e in got)   # label dropped, image event dropped
        writer.close()                                                       # client goes away...
        await fake.events.put(a)                                             # ...upstream must be closed too
        await asyncio.wait_for(fake.event_conn_closed.wait(), 5)
        server.close()

    asyncio.run(scenario())


def test_e2e_connection_limit(env, monkeypatch):
    monkeypatch.setattr(proxy, "MAX_CONNECTIONS", 1)

    async def scenario():
        fake, server, port = await env()
        idle_reader, idle_writer = await asyncio.open_connection("127.0.0.1", port)     # holds the only slot
        await asyncio.sleep(0.1)
        status, _ = _split(await _request(port, b"GET /v1.44/containers/json HTTP/1.1\r\nHost: x\r\n\r\n"))
        assert status == 503
        idle_writer.close()
        server.close()

    asyncio.run(scenario())


def test_e2e_upstream_bound_queues_instead_of_refusing(env, monkeypatch):
    """Answers buffered at once are bounded (memory), extra requests wait: none is refused."""
    monkeypatch.setattr(proxy, "MAX_UPSTREAM", 1)

    async def scenario():
        fake, server, port = await env()
        raw = b"GET /v1.44/containers/json HTTP/1.1\r\nHost: x\r\n\r\n"
        answers = await asyncio.gather(*(_request(port, raw) for _ in range(6)))
        assert [_split(a)[0] for a in answers] == [200] * 6
        assert len(fake.requests) == 6
        server.close()

    asyncio.run(scenario())


def test_dockerfile_runs_unprivileged():
    text = (ROOT / "observability/docker-socket-proxy/Dockerfile").read_text(encoding="utf-8")
    assert "USER 10002:10002" in text
    src = (ROOT / "observability/docker-socket-proxy/proxy.py").read_text(encoding="utf-8")
    assert "import requests" not in src and "subprocess" not in src
