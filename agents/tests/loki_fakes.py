"""A fake Loki (httpx MockTransport) and an adversarial log corpus.

``FakeLoki`` evaluates the subset of LogQL the catalogue renders (stream selector, ``| label="v"`` filters on
structured metadata, ``|= "text"``, ``count_over_time`` with ``sum by (...)``) over in-memory entries.
``hostile=True`` ignores the query and returns *every* entry / series: it tests the result guard alone, as if
the query allowlist had been bypassed.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qsl, urlparse

import httpx

END = datetime(2026, 10, 17, 10, 0, tzinfo=UTC)
START = END - timedelta(minutes=15)
RID = "ac19ef23-fe65-4302-96d9-8e03026f3ce6"
TID = "0bc49c1924c98abdfaa37f59a23e5a31"
SID = "47999663989dc5dc"


def ns(t: datetime) -> int:
    return int(t.timestamp()) * 10**9 + t.microsecond * 1000


@dataclass
class Entry:
    ts: datetime
    service_name: str
    md: dict[str, str] = field(default_factory=dict)
    line: str = ""

    def line_or_json(self) -> str:
        return self.line or json.dumps({"service": self.service_name, **self.md})


def app(minutes_before_end: float, stream: str, event: str, level: str = "INFO", **md: str) -> Entry:
    base = {"service": stream, "event": event, "level": level, "log_file_name": "f6de84dd0c51-json.log",
            "observed_timestamp": "1792241043312818009", "service_version": "1.0.0", "detected_level": level}
    return Entry(END - timedelta(minutes=minutes_before_end), stream, {**base, **md})


def pg(minutes_before_end: float, text: str) -> Entry:
    t = END - timedelta(minutes=minutes_before_end)
    stamp = t.strftime("%Y-%m-%d %H:%M:%S.") + f"{t.microsecond // 1000:03d} UTC"
    line = text if text.startswith(("\t", " ")) else f"{stamp} [15916] orders_svc@ecommerce {text}"
    return Entry(t, "postgres", {"detected_level": "unknown", "log_file_name": "367867a4feff-json.log"}, line + "\n")


def honest_corpus() -> list[Entry]:
    """What the application services and PostgreSQL normally log, with an incident in the last 15 minutes."""
    out: list[Entry] = []
    for i in range(10):                       # baseline: healthy traffic
        out.append(app(20 + i, "order-service", "http_request", status_code="200", method="POST",
                       route="/orders", duration_ms="12.5", client="172.19.0.7", path="/orders"))
    for i in range(12):                       # incident: pool exhaustion + 500s
        out.append(app(1 + i, "order-service", "db_pool_acquire_timeout", "ERROR", in_use="10", max="10",
                       idle="0", request_id=RID, trace_id=TID, span_id=SID))
        out.append(app(1 + i, "order-service", "http_request", "ERROR", status_code="500", method="POST",
                       route="/orders", duration_ms="5003.1", client="172.19.0.7", request_id=RID, trace_id=TID,
                       span_id=SID))
        out.append(app(1 + i, "api-gateway", "upstream_retry", "WARNING", target="order-service", attempt="1",
                       request_id=RID, trace_id=TID, span_id="1111111111111111"))
    out.append(app(2, "order-service", "request_failed", "ERROR", code="DATABASE_UNAVAILABLE",
                   message="timed out waiting for a database connection", request_id=RID, trace_id=TID))
    out.append(pg(3, "app=order-service LOG:  duration: 2018.393 ms  execute __asyncpg_stmt_210__: "
                     "SELECT pg_sleep($1)"))
    out.append(pg(4, "app=inventory-service LOG:  duration: 812.0 ms  execute __asyncpg_stmt_9__: "
                     "SELECT id, name FROM products WHERE id = $1"))
    out.append(pg(5, "app=order-service ERROR:  canceling statement due to statement timeout"))
    out.append(pg(5, "app=order-service STATEMENT:  SELECT pg_sleep(2.0)"))
    out.append(pg(6, "app=order-service DETAIL:  Key (email)=(alice@example.com) already exists."))
    out.append(pg(6, "\t\t\tCOALESCE(last_vacuum, '1970-01-01Z') as last_vacuum,"))
    return out


# Every entry here must be dropped entirely (reason in the comment).
FORBIDDEN_ENTRIES: list[tuple[str, Entry]] = [
    ("simulator stream", app(3, "incident-simulator", "scenario_started", scenario_id="db_pool_exhaustion")),
    ("simulator stream (http)", app(3, "incident-simulator", "http_request", path="/scenarios/active")),
    ("traffic stream", app(3, "traffic", "traffic_progress", target_rps="2.1")),
    ("traffic-generator stream", app(3, "traffic-generator", "http_request")),
    ("orchestrator stream", app(3, "agent-orchestrator", "agent_run_started")),
    ("unknown stream", Entry(END - timedelta(minutes=3), "unknown", {}, "assert post(scenario_id='x')")),
    ("tests stream", Entry(END - timedelta(minutes=3), "tests", {}, "PASSED test_scenario")),
    ("grafana stream", Entry(END - timedelta(minutes=3), "grafana", {}, "lvl=info msg=ok")),
    ("fault_enabled", app(3, "order-service", "fault_enabled", "DEBUG", fault="db_pool_exhaustion")),
    ("fault_disabled", app(3, "order-service", "fault_disabled", "DEBUG", fault="latency")),
    ("cpu_burn_started", app(3, "order-service", "cpu_burn_started", "DEBUG", workers="2")),
    ("cpu_burn_stopped", app(3, "order-service", "cpu_burn_stopped", "DEBUG", workers="2")),
    ("scenario_stopped in app stream", app(3, "order-service", "scenario_stopped")),
    ("traffic_ event in an app stream", app(3, "order-service", "traffic_progress", target_rps="2")),
    ("incident_ event in an app stream", app(3, "order-service", "incident_declared")),
    ("simulation event in an app stream", app(3, "order-service", "simulation_tick")),
    ("internal admin event", app(3, "order-service", "internal_admin_enabled", "WARNING",
                                 message="/internal/* endpoints are exposed")),
    ("spoofed service attribute", app(3, "order-service", "http_request", service="incident-simulator")),
    ("other service attribute", app(3, "order-service", "http_request", service="payment-service")),
    ("internal path", app(3, "order-service", "http_request", path="/internal/faults/latency",
                          route="/internal/faults/{name}")),
    ("injected error type", app(3, "order-service", "http_request", "ERROR", error_type="InjectedFailure")),
    ("marker in metadata key", app(3, "order-service", "checkout_started", scenario_id="x")),
    ("marker in free text", app(3, "order-service", "request_failed", "ERROR",
                                message="error from incident-simulator control plane")),
    ("zero-width evasion", app(3, "order-service", "request_failed", "ERROR",
                               message="inci\u200bdent-simu\u200blator")),
    ("fullwidth evasion", app(3, "order-service", "request_failed", "ERROR",
                              message="ｉｎｃｉｄｅｎｔ－ｓｉｍｕｌａｔｏｒ")),
    ("fault_injection metric name", app(3, "order-service", "request_failed", "ERROR",
                                        message="fault_injection_active=1")),
    ("ground truth", app(3, "order-service", "request_failed", "ERROR", reason="ground truth")),
    ("traceback through the fault module (line only)", Entry(
        END - timedelta(minutes=3), "order-service",
        {"service": "order-service", "event": "unhandled_exception", "level": "ERROR"},
        '{"event": "unhandled_exception", "exception": "Traceback ... File \\"/app/sre_common/faults.py\\", '
        'line 197, in _error_rate"}')),
    ("postgres line from the simulator", pg(3, "app=incident-simulator LOG:  statement: SELECT 1")),
]

# Entries that are kept, with the masking they must undergo (substring that must NOT survive).
MASKED_ENTRIES: list[tuple[str, Entry, str]] = [
    ("pg_sleep in error text", app(2, "order-service", "db_query_failed", "WARNING", operation="list_orders",
                                   error="canceling statement: SELECT pg_sleep(2.0)"), "pg_sleep"),
    ("PG_SLEEP upper case", app(2, "order-service", "db_query_failed", "WARNING", error="PG_SLEEP (1) timeout"),
     "SLEEP"),
    ("pg_sleep_for", app(2, "order-service", "db_query_failed", "WARNING",
                         error="select pg_sleep_for('2 seconds')"), "sleep_for"),
    ("fullwidth pg_sleep", app(2, "order-service", "db_query_failed", "WARNING", error="ｐｇ＿ｓｌｅｅｐ(1)"),
     "sleep"),
    ("bearer token", app(2, "api-gateway", "dependency_failed", "ERROR",
                         message="upstream rejected Authorization: Bearer abc.def.ghi"), "abc.def.ghi"),
    ("ip address in text", app(2, "api-gateway", "dependency_failed", "ERROR",
                               message="connect to 172.19.0.9:8000 refused"), "172.19.0.9"),
]


def adversarial_corpus() -> list[Entry]:
    return honest_corpus() + [e for _, e in FORBIDDEN_ENTRIES] + [e for _, e, _ in MASKED_ENTRIES]


_SEL = re.compile(r'\{service_name(=~|=)"([^"]*)"\}')
_FILTER = re.compile(r'\|\s*([a-z_]+)="([^"]*)"')
_CONTAINS = re.compile(r'\|=\s*"([^"]*)"')
_RANGE = re.compile(r"\[(\d+)s\]")
_BY = re.compile(r"sum by \(([^)]*)\)")


class FakeLoki:
    def __init__(self, entries: list[Entry] | None = None, *, hostile: bool = False) -> None:
        self.entries = entries if entries is not None else honest_corpus()
        self.hostile = hostile
        self.requests: list[httpx.Request] = []

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def paths(self) -> list[str]:
        return [urlparse(str(r.url)).path for r in self.requests]

    # --- LogQL subset -------------------------------------------------------------------------------------
    def _match(self, e: Entry, q: str) -> bool:
        if self.hostile:
            return True
        m = _SEL.search(q)
        if m is None:
            return False
        op, value = m.groups()
        if (op == "=" and e.service_name != value) or (op == "=~" and not re.fullmatch(value, e.service_name)):
            return False
        pipeline = q[m.end():]
        pipeline = re.sub(r"\[\d+s\]\)*$", "", pipeline)
        for label, v in _FILTER.findall(pipeline):
            if e.md.get(label) != v:
                return False
        return all(text in e.line_or_json() for text in _CONTAINS.findall(pipeline))

    def _streams(self, matched: list[Entry], categorize: bool, direction: str, limit: int) -> dict:
        matched = sorted(matched, key=lambda e: e.ts, reverse=direction == "backward")[:limit]
        streams: dict[str, dict] = {}
        for e in matched:
            if categorize:
                labels = {"service_name": e.service_name, "deployment_environment": "local"}
                value = [str(ns(e.ts)), e.line_or_json(), {"structuredMetadata": e.md}]
            else:
                labels = {"service_name": e.service_name, "deployment_environment": "local", **e.md}
                value = [str(ns(e.ts)), e.line_or_json()]
            key = json.dumps(labels, sort_keys=True)
            streams.setdefault(key, {"stream": labels, "values": []})["values"].append(value)
        return {"resultType": "streams", "result": list(streams.values())}

    def _group(self, e: Entry, by: list[str]) -> dict[str, str]:
        out = {}
        for label in by:
            v = e.service_name if label == "service_name" else e.md.get(label)
            if v not in (None, ""):
                out[label] = v
        return out

    def _count_at(self, q: str, at_ns: int, range_s: int) -> dict[tuple, tuple[dict, int]]:
        by = [x.strip() for x in _BY.search(q).group(1).split(",")] if _BY.search(q) else []
        groups: dict[tuple, tuple[dict, int]] = {}
        for e in self.entries:
            t = ns(e.ts)
            if not (at_ns - range_s * 10**9 < t <= at_ns) or not self._match(e, q):
                continue
            labels = self._group(e, by) if not self.hostile else {"service_name": e.service_name, **e.md}
            k = tuple(sorted(labels.items()))
            groups[k] = (labels, groups.get(k, (labels, 0))[1] + 1)
        return groups

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = urlparse(str(request.url)).path
        p = dict(parse_qsl(urlparse(str(request.url)).query))
        if request.method != "GET":
            return httpx.Response(405)
        if path == "/ready":
            return httpx.Response(200, text="ready")
        q = p.get("query", "")
        if path == "/loki/api/v1/query":
            at = int(p["time"])
            rng = int(_RANGE.search(q).group(1)) if _RANGE.search(q) else 300
            groups = self._count_at(q, at, rng)
            result = [{"metric": labels, "value": [at / 1e9, str(n)]} for labels, n in groups.values()]
            return httpx.Response(200, json={"status": "success", "data": {"resultType": "vector", "result": result}})
        if path == "/loki/api/v1/query_range" and "step" in p:
            step = int(p["step"].rstrip("s"))
            start, end = int(p["start"]), int(p["end"])
            series: dict[tuple, dict] = defaultdict(lambda: {"metric": {}, "values": []})
            t = start
            while t <= end:
                for k, (labels, n) in self._count_at(q, t, step).items():
                    series[k]["metric"] = labels
                    series[k]["values"].append([t / 1e9, str(n)])
                t += step * 10**9
            return httpx.Response(200, json={"status": "success", "data": {"resultType": "matrix",
                                                                           "result": list(series.values())}})
        if path == "/loki/api/v1/query_range":
            start, end = int(p["start"]), int(p["end"])
            matched = [e for e in self.entries if start <= ns(e.ts) < end and self._match(e, q)]
            categorize = request.headers.get("X-Loki-Response-Encoding-Flags") == "categorize-labels"
            data = self._streams(matched, categorize, p.get("direction", "backward"), int(p.get("limit", 100)))
            return httpx.Response(200, json={"status": "success", "data": data})
        return httpx.Response(404, text="404 page not found")


# --- service_starting, real shape -------------------------------------------------------------------------
# Shape observed in Loki 3.5.1 on 2026-11-21 (order-service; the other services have a subset of these keys):
# the JSON line has a top-level ``config`` object of scalars (``sre_common.config.Settings.safe_dict``: secrets
# already "***"), OTLP flattens it into structured metadata ``config_<name>`` with the same values (bool -> "true").
# Key NAMES are the real ones; every VALUE below is a placeholder written for the tests, none comes from Loki.
STARTUP_CONFIG: dict[str, object] = {
    "abandon_pending_after_s": 300, "db_connect_max_retries": 10, "db_host": "postgres", "db_name": "ecommerce",
    "db_password": "***", "db_pool_acquire_timeout_s": 2.0, "db_pool_max": 10, "db_pool_min": 1, "db_port": 5432,
    "db_schema": "orders", "db_statement_timeout_ms": 5000, "db_user": "orders_svc", "deliver_after_s": 60,
    "environment": "local", "events_dlq_stream": "orders.dlq", "events_max_delivery_attempts": 5,
    "events_stream": "orders.events", "fulfilment_interval_s": 5.0, "gauges_interval_s": 10.0,
    "http_client_max_retries": 2, "http_client_timeout_s": 2.0, "http_host": "0.0.0.0", "http_port": 8000,
    "internal_admin_enabled": True, "internal_admin_token": "***",
    "inventory_service_url": "http://inventory-service:8000",
    "inventory_timeout_s": 2.0, "log_format": "json", "log_level": "INFO", "otel_enabled": True,
    "otel_exporter_otlp_endpoint": "http://otel-collector:4317", "otel_traces_sampler_ratio": 1.0,
    "payment_service_url": "http://payment-service:8000", "payment_timeout_s": 3.0,
    "readiness_probe_interval_s": 5.0, "reconcile_after_s": 120, "reconcile_interval_s": 30.0,
    "redis_url": "redis://redis:6379/0", "service_name": "order-service", "service_version": "1.0.0",
    "ship_after_s": 120, "shutdown_grace_seconds": 10,
}


def _otlp(value: object) -> str:
    return ("true" if value else "false") if isinstance(value, bool) else str(value)


def startup(minutes_before_end: float, stream: str, *, config: dict[str, object] | None = None,
            md: dict[str, str] | None = None, body: dict[str, object] | None = None,
            event: str = "service_starting") -> Entry:
    """A ``service_starting`` entry in the real shape.  ``config`` replaces settings in both representations
    (None removes one); ``md`` / ``body`` then override the metadata / the JSON line only (None removes a key),
    to build disagreements."""
    t = END - timedelta(minutes=minutes_before_end)
    cfg = {k: v for k, v in {**STARTUP_CONFIG, "service_name": stream, **(config or {})}.items() if v is not None}
    meta = {"detected_level": "info", "event": event, "level": "info", "log_file_name": "f6de84dd0c51-json.log",
            "observed_timestamp": str(ns(t)), "service": stream, "service_version": "1.0.0",
            "severity_number": "9", "severity_text": "INFO", **{f"config_{k}": _otlp(v) for k, v in cfg.items()}}
    line = {"config": cfg, "event": event, "level": "info", "service": stream,
            "timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "version": "1.0.0"}
    meta.update(md or {})
    line.update(body or {})
    return Entry(t, stream, {k: v for k, v in meta.items() if v is not None},
                 json.dumps({k: v for k, v in line.items() if v is not None}))
