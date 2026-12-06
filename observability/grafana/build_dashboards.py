"""Generate the provisioned Grafana dashboards (JSON) from a compact Python spec.

    python observability/grafana/build_dashboards.py      # writes dashboards/*.json

Dashboards are committed *and* generated: edit this file, re-run, commit both.
Keeping the spec in Python (instead of 4000 lines of JSON) makes the panels
reviewable and keeps queries consistent with the recording rules in
observability/prometheus/rules/platform.yml.
"""

from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).parent / "dashboards"
PROM = {"type": "prometheus", "uid": "prometheus"}
LOKI = {"type": "loki", "uid": "loki"}
TEMPO = {"type": "tempo", "uid": "tempo"}
APP_SERVICES = "api-gateway|order-service|payment-service|inventory-service"

# ----------------------------------------------------------------------------- builder


class Grid:
    """Left-to-right, top-to-bottom auto layout on Grafana's 24-column grid."""

    def __init__(self) -> None:
        self.x = 0
        self.y = 0
        self.row_h = 0
        self.panels: list[dict] = []
        self._id = 0

    def add(self, panel: dict, w: int, h: int) -> None:
        if self.x + w > 24:
            self.newline()
        self._id += 1
        panel["id"] = self._id
        panel["gridPos"] = {"x": self.x, "y": self.y, "w": w, "h": h}
        self.panels.append(panel)
        self.x += w
        self.row_h = max(self.row_h, h)

    def newline(self) -> None:
        if self.x:
            self.y += self.row_h
        self.x, self.row_h = 0, 0

    def row(self, title: str) -> None:
        self.newline()
        self._id += 1
        self.panels.append({"id": self._id, "type": "row", "title": title, "collapsed": False,
                            "gridPos": {"x": 0, "y": self.y, "w": 24, "h": 1}, "panels": []})
        self.y += 1


def q(expr: str, legend: str = "", ds: dict = PROM, ref: str = "A", **extra) -> dict:
    t = {"datasource": ds, "refId": ref, "expr": expr, "legendFormat": legend or "__auto", "range": True}
    t.update(extra)
    return t


def _targets(targets) -> list[dict]:
    out = []
    for i, t in enumerate(targets):
        t = dict(t)
        t["refId"] = chr(ord("A") + i)
        out.append(t)
    return out


def _thresholds(steps: list[tuple[str, float | None]]) -> dict:
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for c, v in steps]}


def timeseries(title: str, targets, unit: str = "short", *, stack: bool = False, fill: int = 10,
               thresholds: list | None = None, legend: str = "bottom", min_: float | None = 0,
               max_: float | None = None, description: str = "", bars: bool = False, lines: bool = True,
               overrides: list | None = None, decimals: int | None = None) -> dict:
    defaults = {
        "unit": unit, "min": min_, "max": max_, "decimals": decimals,
        "color": {"mode": "palette-classic"},
        "custom": {"drawStyle": "bars" if bars else "line", "lineWidth": 1, "fillOpacity": fill,
                   "showPoints": "never", "spanNulls": True, "lineInterpolation": "smooth",
                   "stacking": {"mode": "normal" if stack else "none", "group": "A"},
                   "thresholdsStyle": {"mode": "line+area" if thresholds else "off"}},
    }
    if thresholds:
        defaults["thresholds"] = _thresholds(thresholds)
    return {"type": "timeseries", "title": title, "description": description, "datasource": targets[0]["datasource"],
            "targets": _targets(targets),
            "fieldConfig": {"defaults": defaults, "overrides": overrides or []},
            "options": {"legend": {"displayMode": "list", "placement": legend, "showLegend": legend != "hidden",
                                   "calcs": ["mean", "max", "lastNotNull"] if legend == "right" else []},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


def stat(title: str, expr: str, unit: str = "short", thresholds: list | None = None, decimals: int | None = None,
         description: str = "", color_mode: str = "value", graph: bool = True, instant: bool = False) -> dict:
    return {"type": "stat", "title": title, "description": description, "datasource": PROM,
            "targets": [q(expr, instant=instant, range=not instant)],
            "fieldConfig": {"defaults": {"unit": unit, "decimals": decimals,
                                         "thresholds": _thresholds(thresholds or [("green", None)]),
                                         "color": {"mode": "thresholds"}}, "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": color_mode, "graphMode": "area" if graph else "none",
                        "textMode": "value", "justifyMode": "center", "orientation": "auto"}}


def gauge(title: str, expr: str, unit: str = "percentunit", thresholds: list | None = None, max_: float = 1) -> dict:
    return {"type": "gauge", "title": title, "datasource": PROM, "targets": [q(expr)],
            "fieldConfig": {"defaults": {"unit": unit, "min": 0, "max": max_,
                                         "thresholds": _thresholds(thresholds or [("green", None), ("orange", 0.7), ("red", 0.9)]),
                                         "color": {"mode": "thresholds"}}, "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "showThresholdMarkers": True}}


def bargauge(title: str, expr: str, legend: str, unit: str = "short", instant: bool = True) -> dict:
    return {"type": "bargauge", "title": title, "datasource": PROM, "targets": [q(expr, legend, instant=instant, range=not instant)],
            "fieldConfig": {"defaults": {"unit": unit, "color": {"mode": "continuous-BlPu"}, "min": 0}, "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "orientation": "horizontal",
                        "displayMode": "gradient", "showUnfilled": True, "namePlacement": "left"}}


def table(title: str, targets, transformations: list | None = None, overrides: list | None = None,
          description: str = "", sort_by: str | None = None) -> dict:
    return {"type": "table", "title": title, "description": description, "datasource": targets[0]["datasource"],
            "targets": _targets(targets), "transformations": transformations or [],
            "fieldConfig": {"defaults": {"custom": {"filterable": True}}, "overrides": overrides or []},
            "options": {"showHeader": True, "cellHeight": "sm",
                        "sortBy": [{"displayName": sort_by, "desc": True}] if sort_by else []}}


def heatmap(title: str, expr: str, unit: str = "s") -> dict:
    return {"type": "heatmap", "title": title, "datasource": PROM,
            "targets": [q(expr, "{{le}}", format="heatmap")],
            "options": {"calculate": False, "yAxis": {"unit": unit, "decimals": 2}, "color": {"scheme": "Turbo", "mode": "scheme"},
                        "cellGap": 1, "legend": {"show": False}, "tooltip": {"mode": "single", "yHistogram": True}},
            "fieldConfig": {"defaults": {}, "overrides": []}}


def logs(title: str, expr: str, description: str = "") -> dict:
    return {"type": "logs", "title": title, "description": description, "datasource": LOKI,
            "targets": [q(expr, ds=LOKI)],
            "options": {"showTime": True, "wrapLogMessage": True, "prettifyLogMessage": False, "enableLogDetails": True,
                        "dedupStrategy": "none", "sortOrder": "Descending", "showLabels": False, "showCommonLabels": False}}


def nodegraph(title: str) -> dict:
    return {"type": "nodeGraph", "title": title, "datasource": TEMPO,
            "targets": [{"datasource": TEMPO, "refId": "A", "queryType": "serviceMap"}],
            "options": {"nodes": {"mainStatUnit": "ms"}}}


def traces_table(title: str, traceql: str, limit: int = 20) -> dict:
    return {"type": "table", "title": title, "datasource": TEMPO,
            "targets": [{"datasource": TEMPO, "refId": "A", "queryType": "traceql", "query": traceql,
                         "limit": limit, "tableType": "traces"}],
            "fieldConfig": {"defaults": {}, "overrides": []},
            "options": {"showHeader": True, "cellHeight": "sm"}}


def text(title: str, markdown: str) -> dict:
    return {"type": "text", "title": title, "options": {"mode": "markdown", "content": markdown}}


def var_query(name: str, label: str, query: str, ds: dict = PROM, multi: bool = True, include_all: bool = True,
              all_value: str | None = None) -> dict:
    return {"name": name, "label": label, "type": "query", "datasource": ds,
            "query": {"query": query, "refId": "var"} if ds is PROM else query,
            "definition": query, "refresh": 2, "multi": multi, "includeAll": include_all,
            "allValue": all_value, "sort": 1,
            "current": {"selected": True, "text": "All", "value": "$__all"} if include_all else {}}


def var_text(name: str, label: str, default: str = "") -> dict:
    return {"name": name, "label": label, "type": "textbox", "query": default,
            "current": {"text": default, "value": default}}


def dashboard(uid: str, title: str, grid: Grid, tags: list[str], *, variables: list | None = None,
              time_from: str = "now-30m", refresh: str = "10s", description: str = "") -> dict:
    return {"uid": uid, "title": title, "description": description, "tags": ["autonomous-sre", *tags],
            "timezone": "browser", "editable": True, "graphTooltip": 1, "schemaVersion": 39, "version": 1,
            "refresh": refresh, "time": {"from": time_from, "to": "now"},
            "templating": {"list": variables or []},
            "links": [{"title": "Dashboards", "type": "dashboards", "tags": ["autonomous-sre"], "asDropdown": True,
                       "includeVars": True, "keepTime": True}],
            "panels": grid.panels}


# ----------------------------------------------------------------------------- helpers
ERR_T = [("green", None), ("orange", 0.01), ("red", 0.05)]
LAT_T = [("green", None), ("orange", 0.5), ("red", 1.5)]
UTIL_T = [("green", None), ("orange", 0.7), ("red", 0.9)]
SVC = f'service=~"{APP_SERVICES}"'


def p_quantile(qtl: float, bucket: str, by: str = "service", window: str = "1m") -> str:
    return f'histogram_quantile({qtl}, sum by ({by}, le) (rate({bucket}[{window}])))'


# ----------------------------------------------------------------------------- 1. platform overview
def platform_overview() -> dict:
    g = Grid()
    g.row("Golden signals - edge (api-gateway) and business")
    g.add(stat("Requests / s", 'sum(rate(http_requests_total{service="api-gateway"}[1m]))', "reqps", decimals=1), 3, 4)
    g.add(stat("Error rate (5xx)", 'service:http_error_ratio:rate1m{service="api-gateway"}', "percentunit", ERR_T, decimals=2), 3, 4)
    g.add(stat("p95 latency", 'service:http_latency_p95:rate1m{service="api-gateway"}', "s", LAT_T, decimals=3), 3, 4)
    g.add(stat("p99 latency", 'service:http_latency_p99:rate1m{service="api-gateway"}', "s", LAT_T, decimals=3), 3, 4)
    g.add(stat("Orders / min", "business:orders_per_minute", "short", decimals=1), 3, 4)
    g.add(stat("Payment success", "business:payment_success_ratio:rate5m", "percentunit",
               [("red", None), ("orange", 0.85), ("green", 0.93)], decimals=1), 3, 4)
    g.add(stat("Revenue / min", "business:revenue_per_minute", "currencyEUR", decimals=0), 3, 4)
    g.add(stat("Services ready", f'sum(service_ready{{{SVC}}})', "short",
               [("red", None), ("orange", 3), ("green", 4)], graph=False), 2, 4)
    g.add(stat("Firing alerts", 'count(ALERTS{alertstate="firing"}) or vector(0)', "short",
               [("green", None), ("red", 1)], graph=False), 1, 4)

    g.row("Traffic, errors and latency per service")
    g.add(timeseries("Requests / s by service", [q(f'service:http_requests:rate1m{{{SVC}}}', "{{service}}")], "reqps"), 8, 8)
    g.add(timeseries("5xx error ratio by service", [q(f'service:http_error_ratio:rate1m{{{SVC}}}', "{{service}}")],
                     "percentunit", thresholds=ERR_T, max_=None), 8, 8)
    g.add(timeseries("p95 latency by service", [q(f'service:http_latency_p95:rate1m{{{SVC}}}', "{{service}}")],
                     "s", thresholds=LAT_T), 8, 8)
    g.add(timeseries("api-gateway latency percentiles", [
        q('service:http_latency_p50:rate1m{service="api-gateway"}', "p50"),
        q('service:http_latency_p95:rate1m{service="api-gateway"}', "p95"),
        q('service:http_latency_p99:rate1m{service="api-gateway"}', "p99")], "s"), 8, 8)
    g.add(timeseries("Responses by status code (api-gateway)",
                     [q('sum by (status_code) (rate(http_requests_total{service="api-gateway"}[1m]))', "{{status_code}}")],
                     "reqps", stack=True, fill=40), 8, 8)
    g.add(timeseries("In-flight requests", [q(f'http_requests_in_progress{{{SVC}}}', "{{service}}")], "short"), 8, 8)

    g.row("Service dependencies (outbound calls)")
    g.add(timeseries("Dependency p95 latency (caller -> target)",
                     [q('service_target:http_client_latency_p95:rate1m', "{{service}} -> {{target}}")], "s", thresholds=LAT_T), 8, 8)
    g.add(timeseries("Dependency error ratio (timeouts, 5xx, connection errors)",
                     [q('service_target:http_client_error_ratio:rate1m', "{{service}} -> {{target}}")], "percentunit",
                     thresholds=ERR_T), 8, 8)
    g.add(timeseries("Retries / s", [q('sum by (service, target) (rate(http_client_retries_total[1m]))', "{{service}} -> {{target}}")],
                     "short"), 8, 8)

    g.row("Database and events")
    g.add(timeseries("App pool utilisation (in_use / max)", [q('service:db_pool_utilization', "{{service}}")],
                     "percentunit", thresholds=UTIL_T, max_=1), 6, 8)
    g.add(timeseries("PostgreSQL connections", [q('sum(pg_stat_activity_count)', "used"),
                                                q('pg_settings_max_connections', "max_connections")], "short"), 6, 8)
    g.add(timeseries("DB query p95 by service", [q(f'service:db_query_latency_p95:rate1m{{{SVC}}}', "{{service}}")], "s"), 6, 8)
    g.add(timeseries("Event stream lag / pending (inventory consumer)",
                     [q('event_consumer_lag', "lag {{group}}"), q('event_consumer_pending', "pending {{group}}")], "short"), 6, 8)

    g.row("Recent warnings and errors (Loki)")
    g.add(logs("Application errors & warnings", f'{{service_name=~"{APP_SERVICES}"}} | level=~"ERROR|WARNING" | json'), 24, 10)
    return dashboard("sre-platform-overview", "Platform Overview", g, ["overview"],
                     description="Golden signals of the e-commerce platform: traffic, errors, latency, business KPIs.")


# ----------------------------------------------------------------------------- 2. service detail
def service_detail() -> dict:
    g = Grid()
    s = 'service=~"$service"'
    g.row("RED - requests, errors, duration")
    g.add(stat("Requests / s", f'sum(rate(http_requests_total{{{s}}}[1m]))', "reqps", decimals=1), 4, 4)
    g.add(stat("5xx ratio", f'(sum(rate(http_requests_total{{{s},status_code=~"5.."}}[1m])) or vector(0)) / clamp_min(sum(rate(http_requests_total{{{s}}}[1m])), 1e-9)',
               "percentunit", ERR_T, decimals=2), 4, 4)
    g.add(stat("p95", p_quantile(0.95, f'http_request_duration_seconds_bucket{{{s}}}', by="service"), "s", LAT_T, decimals=3), 4, 4)
    g.add(stat("In flight", f'sum(http_requests_in_progress{{{s}}})', "short"), 4, 4)
    g.add(stat("Ready", f'min(service_ready{{{s}}})', "short", [("red", None), ("green", 1)], graph=False), 4, 4)
    g.add(stat("Version", f'service_info{{{s}}}', "short", graph=False, instant=True), 4, 4)
    g.add(timeseries("Requests / s by route", [q(f'service_route:http_requests:rate1m{{{s}}}', "{{method}} {{route}}")], "reqps"), 8, 8)
    g.add(timeseries("Responses by status code", [q(f'sum by (status_code) (rate(http_requests_total{{{s}}}[1m]))', "{{status_code}}")],
                     "reqps", stack=True, fill=40), 8, 8)
    g.add(timeseries("Latency percentiles", [
        q(p_quantile(0.50, f'http_request_duration_seconds_bucket{{{s}}}'), "p50"),
        q(p_quantile(0.95, f'http_request_duration_seconds_bucket{{{s}}}'), "p95"),
        q(p_quantile(0.99, f'http_request_duration_seconds_bucket{{{s}}}'), "p99")], "s", thresholds=LAT_T), 8, 8)
    g.add(timeseries("p95 latency by route", [q(p_quantile(0.95, f'http_request_duration_seconds_bucket{{{s}}}', by="route"), "{{route}}")], "s"), 8, 8)
    g.add(heatmap("Latency distribution", f'sum by (le) (rate(http_request_duration_seconds_bucket{{{s}}}[1m]))'), 8, 8)
    g.add(timeseries("Errors / s by type", [q(f'sum by (error_type, route) (rate(http_request_errors_total{{{s}}}[1m]))', "{{route}} {{error_type}}")],
                     "short", stack=True), 8, 8)

    g.row("Outbound dependencies")
    g.add(timeseries("Outbound requests / s", [q(f'sum by (target, status_code) (rate(http_client_requests_total{{{s}}}[1m]))', "{{target}} {{status_code}}")],
                     "reqps", stack=True), 8, 8)
    g.add(timeseries("Outbound p95 latency by target", [q(f'service_target:http_client_latency_p95:rate1m{{{s}}}', "{{target}}")], "s", thresholds=LAT_T), 8, 8)
    g.add(timeseries("Outbound errors & retries", [
        q(f'sum by (target, error_type) (rate(http_client_errors_total{{{s}}}[1m]))', "error {{target}} {{error_type}}"),
        q(f'sum by (target) (rate(http_client_retries_total{{{s}}}[1m]))', "retry {{target}}")], "short"), 8, 8)

    g.row("Database (application side)")
    g.add(timeseries("Connection pool", [
        q(f'db_pool_connections{{{s},state="in_use"}}', "in use"), q(f'db_pool_connections{{{s},state="idle"}}', "idle"),
        q(f'db_pool_connections{{{s},state="max"}}', "max")], "short", overrides=[
        {"matcher": {"id": "byName", "options": "max"}, "properties": [{"id": "custom.lineStyle", "value": {"fill": "dash", "dash": [10, 10]}},
                                                                        {"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}}]}]), 6, 8)
    g.add(timeseries("Pool acquire wait p95 / timeouts", [
        q(p_quantile(0.95, f'db_pool_acquire_duration_seconds_bucket{{{s}}}'), "acquire p95"),
        q(f'sum(rate(db_pool_acquire_timeouts_total{{{s}}}[1m]))', "timeouts/s")], "s"), 6, 8)
    g.add(timeseries("Query p95 by operation (top 10)", [q(f'topk(10, {p_quantile(0.95, f"db_query_duration_seconds_bucket{{{s}}}", by="operation")})', "{{operation}}")], "s"), 6, 8)
    g.add(timeseries("Queries / s and errors", [
        q(f'sum(rate(db_queries_total{{{s},status="ok"}}[1m]))', "ok"),
        q(f'sum(rate(db_queries_total{{{s},status="error"}}[1m]))', "error")], "short"), 6, 8)

    g.row("Events (Redis Streams)")
    g.add(timeseries("Published / consumed per second", [
        q(f'sum by (event_type) (rate(events_published_total{{{s}}}[1m]))', "published {{event_type}}"),
        q(f'sum by (event_type, status) (rate(events_consumed_total{{{s}}}[1m]))', "consumed {{event_type}} {{status}}")], "short"), 8, 7)
    g.add(timeseries("Consumer lag / pending", [q(f'event_consumer_lag{{{s}}}', "lag"), q(f'event_consumer_pending{{{s}}}', "pending")], "short"), 8, 7)
    g.add(timeseries("Event processing p95", [q(p_quantile(0.95, f'event_processing_duration_seconds_bucket{{{s}}}', by="event_type"), "{{event_type}}")], "s"), 8, 7)

    g.row("Runtime (process and container)")
    g.add(timeseries("Process memory (RSS)", [q(f'process_resident_memory_bytes{{job=~"$service"}}', "{{job}}")], "bytes"), 6, 7)
    g.add(timeseries("Process CPU", [q(f'rate(process_cpu_seconds_total{{job=~"$service"}}[1m])', "{{job}}")], "percentunit"), 6, 7)
    g.add(timeseries("Container CPU %", [q('container_cpu_utilization_ratio{container_name=~"$service"}', "{{container_name}}")], "percent"), 6, 7)
    g.add(timeseries("Container memory", [q('container_memory_usage_total_bytes{container_name=~"$service"}', "{{container_name}}")], "bytes"), 6, 7)

    g.row("Logs")
    g.add(logs("Service logs", '{service_name=~"$service"} | json'), 24, 10)
    return dashboard("sre-service-detail", "Service Detail", g, ["service"],
                     variables=[var_query("service", "Service", "label_values(http_requests_total, service)", all_value=APP_SERVICES)],
                     description="Deep dive into one service: RED, dependencies, DB pool, events, runtime, logs.")


# ----------------------------------------------------------------------------- 3. business KPIs
def business_kpis() -> dict:
    g = Grid()
    g.row("Key business indicators")
    g.add(stat("Checkouts / min", "business:orders_per_minute", "short", decimals=1), 3, 4)
    g.add(stat("Confirmed orders / min", "business:orders_confirmed_per_minute", "short", decimals=1), 3, 4)
    g.add(stat("Payment success", "business:payment_success_ratio:rate5m", "percentunit",
               [("red", None), ("orange", 0.85), ("green", 0.93)], decimals=1), 3, 4)
    g.add(stat("Revenue / min", "business:revenue_per_minute", "currencyEUR", decimals=0), 3, 4)
    g.add(stat("Cancellations / min", 'sum(rate(order_cancellations_total[5m])) * 60', "short", decimals=2), 3, 4)
    g.add(stat("Orders pending payment", "sum(orders_pending_payment)", "short", [("green", None), ("orange", 5), ("red", 20)]), 3, 4)
    g.add(stat("Low-stock products", "sum(inventory_low_stock_products)", "short", [("green", None), ("orange", 200), ("red", 400)]), 3, 4)
    g.add(stat("Out-of-stock products", "sum(inventory_out_of_stock_products)", "short", [("green", None), ("orange", 100), ("red", 200)]), 3, 4)

    g.row("Orders")
    g.add(timeseries("Order transitions / min", [q('sum by (status) (rate(orders_total[5m])) * 60', "{{status}}")], "short", stack=True, fill=30), 8, 8)
    g.add(timeseries("Checkout outcomes / min", [q('sum by (outcome) (rate(checkout_duration_seconds_count[5m])) * 60', "{{outcome}}"),
                                                 q('sum by (reason) (rate(orders_rejected_total[5m])) * 60', "rejected: {{reason}}")], "short", stack=True, fill=30), 8, 8)
    g.add(timeseries("Checkout duration p95 by outcome", [q(p_quantile(0.95, "checkout_duration_seconds_bucket", by="outcome", window="5m"), "{{outcome}}")], "s"), 8, 8)
    g.add(bargauge("Orders created in the last 24h by status", "sum by (status) (orders_by_status_24h)", "{{status}}"), 8, 8)
    g.add(timeseries("Order value p50 / p95", [q(p_quantile(0.50, "order_amount_bucket", by="service", window="10m"), "p50"),
                                               q(p_quantile(0.95, "order_amount_bucket", by="service", window="10m"), "p95")], "currencyEUR"), 8, 8)
    g.add(timeseries("Items per order (avg)", [q('sum(rate(order_items_per_order_sum[10m])) / clamp_min(sum(rate(order_items_per_order_count[10m])), 1e-9)', "avg items")],
                     "short", decimals=2), 8, 8)

    g.row("Payments")
    g.add(timeseries("Payments / min by status", [q('sum by (status) (rate(payments_total[5m])) * 60', "{{status}}")], "short", stack=True, fill=30,
                     overrides=[{"matcher": {"id": "byName", "options": "CAPTURED"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "green"}}]},
                                {"matcher": {"id": "byName", "options": "DECLINED"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "orange"}}]},
                                {"matcher": {"id": "byName", "options": "FAILED"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}}]}]), 8, 8)
    g.add(timeseries("Payment failures / min by reason", [q('sum by (reason) (rate(payment_failures_total[5m])) * 60', "{{reason}}")], "short", stack=True, fill=30), 8, 8)
    g.add(timeseries("Payments by method (share)", [q('sum by (payment_method) (rate(payments_total[10m]))', "{{payment_method}}")], "short", stack=True, fill=50), 8, 8)
    g.add(timeseries("Revenue / min (captured) and refunds", [q('business:revenue_per_minute', "revenue"),
                                                              q('sum(rate(payment_amount_total{status="REFUNDED"}[5m])) * 60', "refunded")], "currencyEUR"), 8, 8)
    g.add(timeseries("Payment provider outcomes / s", [q('sum by (outcome) (rate(payment_provider_requests_total[1m]))', "{{outcome}}")], "short", stack=True), 8, 8)
    g.add(timeseries("Payment provider latency p50 / p95", [q(p_quantile(0.50, "payment_provider_request_duration_seconds_bucket", by="provider"), "p50"),
                                                            q(p_quantile(0.95, "payment_provider_request_duration_seconds_bucket", by="provider"), "p95")], "s"), 8, 8)

    g.row("Inventory")
    g.add(timeseries("Reservations / min by outcome", [q('sum by (outcome) (rate(inventory_reservations_total[5m])) * 60', "{{outcome}}")], "short", stack=True, fill=30), 8, 8)
    g.add(timeseries("Reserved units (open reservations)", [q('inventory_reserved_units', "reserved units")], "short"), 8, 8)
    g.add(timeseries("Low / out-of-stock products", [q('inventory_low_stock_products', "low stock"), q('inventory_out_of_stock_products', "out of stock")], "short"), 8, 8)
    return dashboard("sre-business", "Business KPIs", g, ["business"], time_from="now-1h",
                     description="Orders, payments, revenue and inventory as the business sees them.")


# ----------------------------------------------------------------------------- 4. database
def database() -> dict:
    g = Grid()
    db = 'datname="ecommerce"'
    g.row("PostgreSQL at a glance")
    g.add(stat("Connections used", "sum(pg_stat_activity_count)", "short"), 3, 4)
    g.add(gauge("Connections / max_connections", "postgres:connections_utilization", thresholds=[("green", None), ("orange", 0.6), ("red", 0.85)]), 3, 4)
    g.add(stat("Transactions / s", f'sum(rate(pg_stat_database_xact_commit{{{db}}}[1m])) + sum(rate(pg_stat_database_xact_rollback{{{db}}}[1m]))', "short", decimals=1), 3, 4)
    g.add(stat("Rollbacks / s", f'sum(rate(pg_stat_database_xact_rollback{{{db}}}[1m]))', "short", [("green", None), ("orange", 1), ("red", 5)], decimals=2), 3, 4)
    g.add(stat("Cache hit ratio", f'sum(rate(pg_stat_database_blks_hit{{{db}}}[5m])) / clamp_min(sum(rate(pg_stat_database_blks_hit{{{db}}}[5m])) + sum(rate(pg_stat_database_blks_read{{{db}}}[5m])), 1e-9)',
               "percentunit", [("red", None), ("orange", 0.9), ("green", 0.98)], decimals=2), 3, 4)
    g.add(stat("Deadlocks (1h)", f'sum(increase(pg_stat_database_deadlocks{{{db}}}[1h]))', "short", [("green", None), ("red", 1)], graph=False), 3, 4)
    g.add(stat("Database size", f'pg_database_size_bytes{{{db}}}', "bytes", graph=False), 3, 4)
    g.add(stat("Long-running transactions", "max(pg_long_running_transactions) or vector(0)", "short", [("green", None), ("orange", 1), ("red", 5)], graph=False), 3, 4)

    g.row("Connections")
    g.add(timeseries("Server connections by state", [q(f'sum by (state) (pg_stat_activity_count{{{db}}})', "{{state}}")], "short", stack=True, fill=30), 8, 8)
    g.add(timeseries("Application pools (in use) vs max", [q('db_pool_connections{state="in_use"}', "{{service}} in use"),
                                                           q('db_pool_connections{state="max"}', "{{service}} max")], "short"), 8, 8)
    g.add(timeseries("Pool acquire wait p95 / acquire timeouts", [q(p_quantile(0.95, "db_pool_acquire_duration_seconds_bucket"), "{{service}} wait p95"),
                                                                 q('sum by (service) (rate(db_pool_acquire_timeouts_total[1m]))', "{{service}} timeouts/s")], "s"), 8, 8)

    g.row("Throughput and latency")
    g.add(timeseries("Commits / rollbacks per second", [q(f'rate(pg_stat_database_xact_commit{{{db}}}[1m])', "commit"),
                                                        q(f'rate(pg_stat_database_xact_rollback{{{db}}}[1m])', "rollback")], "short"), 8, 8)
    g.add(timeseries("Rows / s", [q(f'rate(pg_stat_database_tup_fetched{{{db}}}[1m])', "fetched"), q(f'rate(pg_stat_database_tup_inserted{{{db}}}[1m])', "inserted"),
                                  q(f'rate(pg_stat_database_tup_updated{{{db}}}[1m])', "updated"), q(f'rate(pg_stat_database_tup_deleted{{{db}}}[1m])', "deleted")], "short"), 8, 8)
    g.add(timeseries("App query p95 by service", [q('service:db_query_latency_p95:rate1m', "{{service}}")], "s", thresholds=[("green", None), ("orange", 0.1), ("red", 0.5)]), 8, 8)
    g.add(timeseries("Slowest operations p95 (top 10)", [q(f'topk(10, {p_quantile(0.95, "db_query_duration_seconds_bucket", by="service, operation")})', "{{service}} {{operation}}")], "s"), 12, 8)
    g.add(timeseries("Query errors / s by service", [q('sum by (service, operation) (rate(db_queries_total{status="error"}[1m]))', "{{service}} {{operation}}")], "short"), 12, 8)

    g.row("Slow queries (pg_stat_statements) and locks")
    g.add(table("Top statements by mean time (last 5m)", [
        q('topk(15, rate(pg_stat_statements_seconds_total[5m]) / clamp_min(rate(pg_stat_statements_calls_total[5m]), 1e-9))', instant=True, range=False, format="table")],
        transformations=[{"id": "organize", "options": {"excludeByName": {"Time": True, "__name__": True, "instance": True, "job": True, "server": True},
                                                        "renameByName": {"Value": "mean seconds"}}}], sort_by="mean seconds"), 12, 9)
    g.add(table("Top statements by calls / s", [
        q('topk(15, rate(pg_stat_statements_calls_total[5m]))', instant=True, range=False, format="table")],
        transformations=[{"id": "organize", "options": {"excludeByName": {"Time": True, "__name__": True, "instance": True, "job": True, "server": True},
                                                        "renameByName": {"Value": "calls/s"}}}], sort_by="calls/s"), 12, 9)
    g.add(timeseries("Locks by mode", [q(f'sum by (mode) (pg_locks_count{{{db}}})', "{{mode}}")], "short", stack=True), 8, 8)
    g.add(timeseries("Deadlocks & conflicts / s", [q(f'rate(pg_stat_database_deadlocks{{{db}}}[1m])', "deadlocks"), q(f'rate(pg_stat_database_conflicts{{{db}}}[1m])', "conflicts")], "short"), 8, 8)
    g.add(timeseries("Temp files bytes / s", [q(f'rate(pg_stat_database_temp_bytes{{{db}}}[1m])', "temp bytes")], "Bps"), 8, 8)
    g.add(logs("PostgreSQL slow-query and lock logs (> 500 ms)", '{service_name="postgres"} |~ "duration:|deadlock|still waiting|canceling statement"'), 24, 9)
    return dashboard("sre-database", "Database", g, ["database"],
                     description="PostgreSQL health: connections, pools, throughput, slow statements, locks.")


# ----------------------------------------------------------------------------- 5. infrastructure
def infrastructure() -> dict:
    g = Grid()
    g.row("Containers")
    g.add(stat("Running containers", "count(container_uptime_seconds)", "short", graph=False), 3, 4)
    g.add(stat("Restarts (1h)", "sum(increase(container_restarts_total[1h])) or vector(0)", "short", [("green", None), ("orange", 1), ("red", 3)], graph=False), 3, 4)
    g.add(stat("Total memory", "sum(container_memory_usage_total_bytes)", "bytes"), 3, 4)
    g.add(stat("Total CPU", "sum(container_cpu_utilization_ratio)", "percent", decimals=1), 3, 4)
    g.add(stat("Network in", "sum(rate(container_network_io_usage_rx_bytes_total[1m]))", "Bps"), 3, 4)
    g.add(stat("Network out", "sum(rate(container_network_io_usage_tx_bytes_total[1m]))", "Bps"), 3, 4)
    g.add(stat("Prometheus series", 'prometheus_tsdb_head_series', "short", graph=False), 3, 4)
    g.add(stat("Collector dropped (spans+logs)", "sum(otelcol_exporter_send_failed_spans_total) + sum(otelcol_exporter_send_failed_log_records_total) or vector(0)", "short",
               [("green", None), ("red", 1)], graph=False), 3, 4)

    g.row("CPU / memory per container")
    g.add(timeseries("CPU utilisation", [q('container_cpu_utilization_ratio', "{{container_name}}")], "percent"), 12, 9)
    g.add(timeseries("Memory usage", [q('container_memory_usage_total_bytes', "{{container_name}}")], "bytes"), 12, 9)
    g.add(timeseries("Memory % of limit", [q('container_memory_percent_ratio', "{{container_name}}")], "percent", thresholds=[("green", None), ("orange", 70), ("red", 90)]), 12, 8)
    g.add(timeseries("CPU throttled periods / s", [q('rate(container_cpu_throttling_data_throttled_periods_total[1m])', "{{container_name}}")], "short"), 12, 8)

    g.row("Network / IO / processes")
    g.add(timeseries("Network receive", [q('rate(container_network_io_usage_rx_bytes_total[1m])', "{{container_name}}")], "Bps"), 8, 8)
    g.add(timeseries("Network transmit", [q('rate(container_network_io_usage_tx_bytes_total[1m])', "{{container_name}}")], "Bps"), 8, 8)
    g.add(timeseries("Processes (PIDs) per container", [q('container_pids_count', "{{container_name}}")], "short"), 8, 8)
    g.add(table("Containers: uptime, restarts, PIDs", [
        q('container_uptime_seconds', "{{container_name}}", instant=True, range=False, format="table"),
        q('container_restarts_total', "{{container_name}}", instant=True, range=False, format="table"),
        q('container_pids_count', "{{container_name}}", instant=True, range=False, format="table")],
        transformations=[{"id": "joinByField", "options": {"byField": "container_name", "mode": "outer"}},
                         {"id": "organize", "options": {"excludeByName": {"Time": True, "Time 1": True, "Time 2": True, "Time 3": True, "__name__": True, "__name__ 1": True,
                                                                          "__name__ 2": True, "__name__ 3": True, "instance": True, "instance 1": True, "instance 2": True,
                                                                          "instance 3": True, "job": True, "job 1": True, "job 2": True, "job 3": True,
                                                                          "container_id": True, "container_id 1": True, "container_id 2": True, "container_id 3": True,
                                                                          "container_hostname": True, "container_hostname 1": True, "container_hostname 2": True, "container_hostname 3": True,
                                                                          "container_runtime": True, "container_runtime 1": True, "container_runtime 2": True, "container_runtime 3": True},
                                                        "renameByName": {"Value #A": "uptime (s)", "Value #B": "restarts", "Value #C": "pids",
                                                                         "container_image_name": "image", "container_image_name 1": "image"}}}]), 24, 9)

    g.row("Telemetry pipeline (OpenTelemetry Collector)")
    g.add(timeseries("Spans received / exported per second", [q('sum(rate(otelcol_receiver_accepted_spans_total[1m]))', "received"), q('sum(rate(otelcol_exporter_sent_spans_total[1m]))', "exported")], "short"), 8, 7)
    g.add(timeseries("Log records received / exported per second", [q('sum(rate(otelcol_receiver_accepted_log_records_total[1m]))', "received"), q('sum(rate(otelcol_exporter_sent_log_records_total[1m]))', "exported")], "short"), 8, 7)
    g.add(timeseries("Collector failures", [q('sum(rate(otelcol_exporter_send_failed_spans_total[1m]))', "failed spans"), q('sum(rate(otelcol_exporter_send_failed_log_records_total[1m]))', "failed logs"),
                                            q('sum(rate(otelcol_receiver_refused_spans_total[1m]))', "refused spans")], "short"), 8, 7)
    return dashboard("sre-infrastructure", "Infrastructure", g, ["infrastructure"],
                     description="Container resources (docker stats), restarts and the health of the telemetry pipeline.")


# ----------------------------------------------------------------------------- 6. distributed system
def distributed() -> dict:
    g = Grid()
    g.row("Service map (from traces)")
    g.add(nodegraph("Service graph - request rate, error rate, latency per edge"), 24, 12)

    g.row("Service-to-service calls (Tempo metrics-generator)")
    g.add(timeseries("Requests / s per edge", [q('sum by (client, server) (rate(traces_service_graph_request_total[1m]))', "{{client}} -> {{server}}")], "reqps"), 8, 8)
    g.add(timeseries("Failed requests / s per edge", [q('sum by (client, server) (rate(traces_service_graph_request_failed_total[1m]))', "{{client}} -> {{server}}")], "reqps"), 8, 8)
    g.add(timeseries("p95 server latency per edge", [q(p_quantile(0.95, "traces_service_graph_request_server_seconds_bucket", by="client, server"), "{{client}} -> {{server}}")], "s", thresholds=LAT_T), 8, 8)

    g.row("Span metrics - where errors and latency live")
    g.add(timeseries("Error spans / s by service", [q('sum by (service) (rate(traces_spanmetrics_calls_total{status_code="STATUS_CODE_ERROR"}[1m]))', "{{service}}")], "short", stack=True), 8, 8)
    g.add(timeseries("p95 span latency by service", [q(p_quantile(0.95, 'traces_spanmetrics_latency_bucket{span_kind="SPAN_KIND_SERVER"}', by="service"), "{{service}}")], "s", thresholds=LAT_T), 8, 8)
    g.add(timeseries("Slowest operations p95 (top 10)", [q(f'topk(10, {p_quantile(0.95, 'traces_spanmetrics_latency_bucket{span_kind!="SPAN_KIND_INTERNAL"}', by="service, span_name")})', "{{service}} {{span_name}}")], "s"), 8, 8)
    g.add(timeseries("Database spans p95 by service", [q(p_quantile(0.95, 'traces_spanmetrics_latency_bucket{db_system!=""}', by="service"), "{{service}}")], "s"), 8, 8)
    g.add(timeseries("Messaging spans / s (Redis Streams)", [q('sum by (service, span_name) (rate(traces_spanmetrics_calls_total{messaging_system!=""}[1m]))', "{{service}} {{span_name}}")], "short"), 8, 8)
    g.add(timeseries("Error propagation: error spans by service and status", [q('sum by (service, http_response_status_code) (rate(traces_spanmetrics_calls_total{http_response_status_code=~"5.."}[1m]))', "{{service}} {{http_response_status_code}}")], "short"), 8, 8)

    g.row("Traces")
    g.add(traces_table("Recent error traces", '{ status = error }'), 12, 10)
    g.add(traces_table("Slow traces (> 1s)", '{ duration > 1s }'), 12, 10)
    g.add(traces_table("Checkout traces (api-gateway POST /api/v1/orders)", '{ resource.service.name = "api-gateway" && name = "POST /api/v1/orders" }'), 12, 10)
    g.add(logs("Error logs with trace ids (click trace_id to open the trace)", f'{{service_name=~"{APP_SERVICES}"}} | level="ERROR" | json'), 12, 10)
    return dashboard("sre-distributed", "Distributed System", g, ["tracing"],
                     description="Service dependency graph, inter-service latency, error propagation and trace search.")


# ----------------------------------------------------------------------------- 7. logs
def logs_dashboard() -> dict:
    g = Grid()
    sel = '{service_name=~"$service"}'
    g.row("Volume")
    g.add(timeseries("Log lines / s by service", [q(f'sum by (service_name) (rate({sel}[1m]))', "{{service_name}}", ds=LOKI)], "short", stack=True, fill=30), 8, 8)
    g.add(timeseries("Log lines / s by level", [q(f'sum by (level) (rate({sel} | level != "" [1m]))', "{{level}}", ds=LOKI)], "short", stack=True, fill=30,
                     overrides=[{"matcher": {"id": "byName", "options": "ERROR"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}}]},
                                {"matcher": {"id": "byName", "options": "WARNING"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "orange"}}]},
                                {"matcher": {"id": "byName", "options": "INFO"}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "green"}}]}]), 8, 8)
    g.add(timeseries("Errors / s by service", [q(f'sum by (service_name) (rate({sel} | level="ERROR" [1m]))', "{{service_name}}", ds=LOKI)], "short"), 8, 8)
    g.add(table("Top events (last 15 min)", [q(f'topk(20, sum by (service_name, event) (count_over_time({sel} | event != "" [15m])))', ds=LOKI, instant=True, range=False)],
                transformations=[{"id": "reduce", "options": {"reducers": ["lastNotNull"], "labelsToFields": True}},
                                 {"id": "organize", "options": {"excludeByName": {"Field": True}, "renameByName": {"Last *": "count"}}}]), 24, 8)

    g.row("Search")
    g.add(logs("Matching logs", f'{sel} |~ "$search" | json'), 24, 12)
    g.add(logs("Errors and warnings", f'{sel} | level=~"ERROR|WARNING" | json'), 24, 10)
    g.add(logs("Slow HTTP requests (> 1 s, from access logs)", f'{sel} | json | event="http_request" | duration_ms > 1000'), 12, 10)
    g.add(logs("PostgreSQL slow queries / locks", '{service_name="postgres"} |~ "duration:|deadlock|still waiting"'), 12, 10)
    return dashboard("sre-logs", "Logs Explorer", g, ["logs"], time_from="now-15m",
                     variables=[var_query("service", "Service", 'label_values(service_name)', ds=LOKI, all_value=".+"),
                                var_text("search", "Search (regex)", "")],
                     description="Structured log search across services (Loki).")


# ----------------------------------------------------------------------------- 8. incident simulator
def incident_simulator() -> dict:
    """Ground-truth plane (what is injected, where) next to the symptoms the platform itself
    produces.  For humans validating scenarios - the future agents must NOT read the
    incident_scenario_* / fault_injection_active series."""
    g = Grid()
    g.row("Ground truth (incident simulator) - hidden from the agents")
    g.add(stat("Active scenarios", "sum(incident_scenario_active) or vector(0)", "short",
               [("green", None), ("orange", 1)], graph=False), 3, 4)
    g.add(stat("Faults enabled (all services)", "sum(fault_injection_active) or vector(0)", "short",
               [("green", None), ("orange", 1)], graph=False), 3, 4)
    g.add(stat("Firing alerts", 'count(ALERTS{alertstate="firing"}) or vector(0)', "short",
               [("green", None), ("red", 1)], graph=False), 3, 4)
    g.add(timeseries("Scenario timeline", [q("incident_scenario_active == 1", "{{scenario_id}}")], "short", fill=60, stack=True,
                     max_=None, legend="right"), 15, 4)
    g.add(timeseries("Enabled faults by service", [q("fault_injection_active == 1", "{{service}} / {{fault}}")], "short",
                     fill=60, stack=True, max_=None, legend="right"), 12, 6)
    g.add(timeseries("Traffic generator: target rps and load multiplier",
                     [q("traffic_target_rps", "target rps"), q("traffic_load_multiplier", "multiplier")], "short"), 12, 6)

    g.row("Symptoms - what an observer sees")
    g.add(timeseries("5xx error ratio by service", [q(f'service:http_error_ratio:rate1m{{{SVC}}}', "{{service}}")],
                     "percentunit", thresholds=ERR_T, max_=None), 8, 7)
    g.add(timeseries("p95 latency by service", [q(f'service:http_latency_p95:rate1m{{{SVC}}}', "{{service}}")],
                     "s", thresholds=LAT_T), 8, 7)
    g.add(timeseries("Requests / s by service", [q(f'service:http_requests:rate1m{{{SVC}}}', "{{service}}")], "reqps"), 8, 7)
    g.add(timeseries("Dependency p95 (caller -> target)",
                     [q('service_target:http_client_latency_p95:rate1m', "{{service}} -> {{target}}")], "s", thresholds=LAT_T), 8, 7)
    g.add(timeseries("Dependency errors / s (timeouts, connection errors, 5xx)",
                     [q('sum by (service, target, error_type) (rate(http_client_errors_total[1m]))',
                        "{{service}} -> {{target}} {{error_type}}")], "short"), 8, 7)
    g.add(timeseries("Readiness and dependency checks",
                     [q(f'service_ready{{{SVC}}}', "ready {{service}}"),
                      q('service_dependency_up', "{{service}} -> {{dependency}}")], "short", max_=1), 8, 7)

    g.row("Database, CPU, process")
    g.add(timeseries("App pool in_use vs max", [q('db_pool_connections{state="in_use"}', "{{service}} in_use"),
                                                q('db_pool_connections{state="max"}', "{{service}} max")], "short"), 6, 7)
    g.add(timeseries("Pool acquire timeouts / s", [q('sum by (service) (rate(db_pool_acquire_timeouts_total[1m]))', "{{service}}")],
                     "short"), 6, 7)
    g.add(timeseries("DB query p95 by service / operation (top 8)",
                     [q('topk(8, histogram_quantile(0.95, sum by (service, operation, le) (rate(db_query_duration_seconds_bucket[1m]))))',
                        "{{service}} {{operation}}")], "s"), 6, 7)
    g.add(timeseries("Container CPU", [q('container_cpu_utilization_ratio{container_name=~"' + APP_SERVICES + '|postgres"}',
                                         "{{container_name}}")], "percentunit", max_=None), 6, 7)
    g.add(timeseries("Container restarts (10 min)", [q('increase(container_restarts_total{container_name=~"' + APP_SERVICES + '"}[10m])',
                                                       "{{container_name}}")], "short"), 6, 7)
    g.add(timeseries("Scrape targets up", [q('up{job=~"' + APP_SERVICES + '"}', "{{job}}")], "short", max_=1), 6, 7)
    g.add(timeseries("Payment provider outcomes / s", [q('sum by (outcome) (rate(payment_provider_requests_total[1m]))', "{{outcome}}")],
                     "short", stack=True, fill=40), 6, 7)
    g.add(timeseries("Business: orders / min and payment success",
                     [q("business:orders_per_minute", "orders/min"), q("business:payment_success_ratio:rate5m", "payment success")],
                     "short"), 6, 7)

    g.row("Evidence in logs and traces")
    g.add(logs("Errors and warnings (application services)", f'{{service_name=~"{APP_SERVICES}"}} | level=~"ERROR|WARNING" | json'), 12, 10)
    g.add(logs("Incident simulator audit trail (scenario_* events)", '{service_name="incident-simulator"} | json | event=~"scenario_.*"'), 12, 10)
    g.add(traces_table("Slow or failed traces (> 2 s or error)",
                       '{ resource.service.name =~ "' + APP_SERVICES + '" && (duration > 2s || status = error) }'), 24, 8)
    return dashboard("sre-incident-simulator", "Incident Simulator", g, ["incidents"], time_from="now-30m",
                     description="Injected scenarios (ground truth) side by side with the symptoms they cause.")


def main() -> None:
    OUT.mkdir(exist_ok=True)
    for name, build in [("platform-overview", platform_overview), ("service-detail", service_detail),
                        ("business-kpis", business_kpis), ("database", database), ("infrastructure", infrastructure),
                        ("distributed-system", distributed), ("logs", logs_dashboard),
                        ("incident-simulator", incident_simulator)]:
        path = OUT / f"{name}.json"
        path.write_text(json.dumps(build(), indent=2) + "\n", encoding="utf-8")
        print(f"wrote {path.relative_to(Path.cwd()) if path.is_relative_to(Path.cwd()) else path}")


if __name__ == "__main__":
    main()
