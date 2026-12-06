"""Loki guard: query allowlist, entry filter, projection, masking, fail-closed output check (adversarial)."""

from __future__ import annotations

import json

import pytest

from sre_agents.tools.loki import catalog
from sre_agents.tools.loki.client import LogLine, Sample
from sre_agents.tools.loki.guard import (
    LogQueryDenied, assert_clean, check_logql, filter_counts, filter_lines, project_postgres, scrub,
)
from sre_agents.tools.prometheus.guard import QueryDenied
from tests.loki_fakes import FORBIDDEN_ENTRIES, MASKED_ENTRIES, RID, TID, Entry, honest_corpus, ns, pg

LEAK = ("incident-simulator", "incident_simulator", "simulator", "traffic-generator", "agent-orchestrator",
        "scenario", "fault", "inject", "cpu_burn", "/internal/", "ground", "pg_sleep", "sleep", "172.19.",
        "log_file_name", "observed_timestamp", "client")


def line(e: Entry) -> LogLine:
    return LogLine(ts_ns=ns(e.ts), stream={"service_name": e.service_name, "deployment_environment": "local"},
                   metadata=e.md, line=e.line_or_json())


def views(entries: list[Entry]) -> tuple[list[dict], int]:
    kept, dropped = filter_lines([line(e) for e in entries])
    return [v for _, v in kept], dropped


# --- query allowlist ------------------------------------------------------------------------------------
def test_every_catalogue_query_passes_the_guard():
    f = catalog.signature_filters("http_request", "ERROR", {"status": "500"})
    for q in (catalog.render(catalog.SIGNATURE_COUNTS, service="order-service", range_s=900),
              catalog.render(catalog.SIGNATURE_TIMELINE, service="api-gateway", step_s=30, filters=f),
              catalog.render(catalog.SIGNATURE_SAMPLES, service="payment-service", filters=f),
              catalog.render(catalog.REQUEST_LOGS, request_id=RID), catalog.render(catalog.TRACE_LOGS, trace_id=TID),
              catalog.render(catalog.DATABASE_LOGS)):
        check_logql(q)


@pytest.mark.parametrize("q", [
    '{service_name="incident-simulator"}',                                  # denied stream
    '{service_name="traffic"}',                                             # traffic generator's compose name
    '{service_name="agent-orchestrator"}', '{service_name="unknown"}', '{service_name="tests"}',
    '{service_name="grafana"}', '{service_name="loki"}', '{service_name="otel-collector"}',
    '{service_name=~".+"}', '{service_name=~"order-service|incident-simulator"}', '{service_name=~"order.*"}',
    '{service_name!="api-gateway"}', '{service_name!~"x"}', '{job="order-service"}',
    '{service_name="order-service", deployment_environment="local"}', '{}', 'sum(rate([5m]))',
    '{service_name="order-service"} | line_format "{{.event}}"',
    '{service_name="order-service"} | label_format event=path',
    '{service_name="order-service"} | json', '{service_name="order-service"} | logfmt',
    '{service_name="order-service"} | pattern "<_> <x>"', '{service_name="order-service"} | regexp "(?P<a>.*)"',
    '{service_name="order-service"} | unpack', '{service_name="order-service"} | keep event',
    '{service_name="order-service"} | path="/internal/faults"',             # filter on a non-allowlisted label
    '{service_name="order-service"} | client="172.19.0.5"',
    '{service_name="order-service"} | event=~"fault.*"',                    # regex filter
    '{service_name="order-service"} |~ "pg_sleep"',
    '{service_name="order-service"} |= "scenario"',                        # marker in a literal
    '{service_name="order-service"} | event="fault_enabled"',
    '{service_name="order-service"} | status_code>=500',                    # numeric comparisons
    '{service_name="order-service"} | event="a\\" or x"',                   # escaped quote
    '{service_name="order-service"} | event=`x`',
    '{service_name="order​-service"}',                                 # zero-width character
    '{service_name="ｏrder-service"}',                                      # fullwidth homoglyph
    'sum by (log_file_name) (count_over_time({service_name="order-service"}[5m]))',
    'sum by (client) (count_over_time({service_name="order-service"}[5m]))',
    'sum without (event) (count_over_time({service_name="order-service"}[5m]))',
    'count_over_time({service_name="order-service"}[5m] offset 1h)',
    'count_over_time({service_name="order-service"}[5m] @ 0)',
    'sum by (event) (count_over_time({service_name="order-service"} | unwrap duration_ms [5m]))',
    '{service_name="order-service"}\n{service_name="incident-simulator"}',
    '{service_name="order-service"} or {service_name="traffic"}',
])
def test_queries_outside_the_allowlist_are_refused(q):
    with pytest.raises(LogQueryDenied):
        check_logql(q)


@pytest.mark.parametrize("kwargs", [
    {"service": "incident-simulator"}, {"service": "postgres"}, {"service": 'order-service"} or {x="'},
    {"service": "order-service", "range_s": 0}, {"service": "order-service", "range_s": 10**6},
])
def test_render_refuses_bad_parameters(kwargs):
    with pytest.raises(LogQueryDenied):
        catalog.render(catalog.SIGNATURE_COUNTS, **{"range_s": 900, **kwargs})


@pytest.mark.parametrize("event,level,quals", [
    ('http_request" | line_format "x', None, {}), ("Http_request", None, {}), ("a" * 70, None, {}),
    ("http_request", "error", {}), ("http_request", "ERROR|", {}), ("http_request", None, {"path": "/x"}),
    ("http_request", None, {"status": '500" | json'}), ("http_request", None, {"status": "_other"}),
])
def test_signature_filters_refuse_injection(event, level, quals):
    with pytest.raises(LogQueryDenied):
        catalog.signature_filters(event, level, quals)


@pytest.mark.parametrize("rid,tid", [("not-a-uuid", None), (RID + '"', None), (None, "XYZ"), (None, TID[:31])])
def test_correlation_ids_are_format_checked(rid, tid):
    t = catalog.REQUEST_LOGS if rid is not None else catalog.TRACE_LOGS
    with pytest.raises(LogQueryDenied):
        catalog.render(t, request_id=rid, trace_id=tid)


def test_the_guard_exception_is_a_policy_violation_for_the_runtime():
    assert issubclass(LogQueryDenied, QueryDenied)       # runtime records QueryDenied as ``denied_query``


# --- entry filter ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("why,entry", FORBIDDEN_ENTRIES, ids=[w for w, _ in FORBIDDEN_ENTRIES])
def test_forbidden_entries_are_dropped(why, entry):
    kept, dropped = views([entry])
    assert kept == [] and dropped == 1, why


@pytest.mark.parametrize("why,entry,gone", MASKED_ENTRIES, ids=[w for w, _, _ in MASKED_ENTRIES])
def test_kept_entries_are_masked(why, entry, gone):
    kept, dropped = views([entry])
    assert dropped == 0 and len(kept) == 1, why
    blob = json.dumps(kept)
    assert gone.lower() not in blob.lower(), (why, blob)
    assert "[redacted]" in blob or "[ip]" in blob, (why, blob)
    assert_clean(kept)


def test_projection_is_an_allowlist_of_structured_fields():
    e = honest_corpus()[10]                                    # db_pool_acquire_timeout with ids
    kept, _ = views([e])
    assert kept == [{"service": "order-service", "event": "db_pool_acquire_timeout", "level": "ERROR",
                     "in_use": "10", "max": "10", "idle": "0", "request_id": RID, "trace_id": TID,
                     "span_id": "47999663989dc5dc"}]
    http = [v for v in views(honest_corpus())[0] if v.get("event") == "http_request"][0]
    assert "client" not in http and "path" not in http and "log_file_name" not in http
    assert "observed_timestamp" not in http and "service_version" not in http and http["route"] == "/orders"


def test_malformed_ids_and_free_text_events_are_not_shown():
    e = Entry(honest_corpus()[0].ts, "order-service",
              {"service": "order-service", "event": "Uvicorn running on http://0.0.0.0:8000", "level": "INFO",
               "message": "Uvicorn running", "trace_id": "zz", "request_id": "1"})
    (v,), _ = views([e])
    assert v == {"service": "order-service", "event": "_stdlib_text", "level": "INFO"}


def test_the_raw_line_is_never_projected():
    e = Entry(honest_corpus()[0].ts, "order-service", {"service": "order-service", "event": "checkout_started"},
              '{"event": "checkout_started", "customer_id": "c-42", "card": "4111 1111 1111 1111"}')
    (v,), _ = views([e])
    assert v == {"service": "order-service", "event": "checkout_started"}


# --- PostgreSQL -----------------------------------------------------------------------------------------
def test_postgres_slow_pg_sleep_statement_is_masked_and_never_shown_as_sql():
    kept, dropped = views([e for e in honest_corpus() if e.service_name == "postgres"])
    blob = json.dumps(kept)
    assert "pg_sleep" not in blob.lower() and "sleep" not in blob.lower() and "SELECT id" not in blob
    assert "alice@example.com" not in blob                    # DETAIL lines are never shown
    slow = [v for v in kept if v["kind"] == "slow_statement"]
    assert {(v["app"], v["statement_kind"], v["duration_ms"]) for v in slow} == {
        ("order-service", "SELECT", 2018.393), ("inventory-service", "SELECT", 812.0)}
    assert [v["tables"] for v in slow if v["app"] == "inventory-service"] == [["products"]]
    assert {v["kind"] for v in kept} == {"slow_statement", "error", "failed_statement"}
    assert dropped == 2                                       # DETAIL + continuation line
    assert_clean(kept)


def test_pg_sleep_statements_share_a_fingerprint_of_the_masked_text():
    a = project_postgres(line(pg(1, "app=order-service LOG:  duration: 2001.0 ms  execute s1: SELECT pg_sleep($1)")))
    b = project_postgres(line(pg(1, "app=order-service LOG:  duration: 900.0 ms  statement: select PG_SLEEP(0.8)")))
    assert a["statement_fingerprint"] == b["statement_fingerprint"]
    assert "sleep" not in json.dumps([a, b]).lower()


def test_postgres_unknown_applications_are_not_named():
    v = project_postgres(line(pg(1, "app=psql LOG:  duration: 600.0 ms  statement: SELECT 1")))
    assert v["app"] == "other"


# --- counts ---------------------------------------------------------------------------------------------
def test_count_series_of_denied_events_streams_or_labels_are_dropped():
    def s(**labels):
        return Sample(labels, ((0.0, 3.0),))
    sigs, dropped = filter_counts([
        s(service_name="order-service", event="http_request", level="error", status_code="500"),
        s(service_name="order-service", event="fault_enabled", level="DEBUG"),
        s(service_name="order-service", event="cpu_burn_started", level="DEBUG"),
        s(service_name="order-service", event="scenario_started", level="INFO"),
        s(service_name="order-service", event="internal_admin_enabled", level="WARNING"),
        s(service_name="order-service", event="traffic_progress", level="INFO"),
        s(service_name="order-service", event="incident_declared", level="INFO"),
        s(service_name="incident-simulator", event="http_request", level="INFO"),
        s(service_name="traffic", event="traffic_progress", level="INFO"),
        s(service_name="postgres", level="unknown"),
        s(service_name="order-service", event="http_request", level="INFO", error_type="InjectedFailure"),
        s(service_name="order-service", event="Started server process [1]", level="INFO"),
        s(service_name="order-service", event="Finished server process [1]", level="INFO"),
    ])
    assert dropped == 10
    assert {k: v[1] for k, v in sigs.items()} == {
        "service=order-service|event=http_request|level=ERROR|status=500": 3.0,
        "service=order-service|event=_stdlib_text|level=INFO": 6.0}          # free-text lines merged, unnamed


# --- masking primitives and the last line of defence ----------------------------------------------------
@pytest.mark.parametrize("text", ["SELECT pg_sleep($1)", "pg_sleep (2.0)", "PG_SLEEP(1)", "pg_sleep_until(now())",
                                  "ｐｇ＿ｓｌｅｅｐ(1)", "pg​_sleep(1)", "call pg_sleep"])
def test_scrub_masks_every_pg_sleep_form(text):
    assert "sleep" not in scrub(text).lower()


@pytest.mark.parametrize("content", [
    {"a": "incident-simulator"}, {"a": ["x", {"b": "pg_sleep(1)"}]}, {"fault_enabled": 1}, {"a": "10.0.0.1"},
    {"a": "inci​dent-simulator"}, {"a": "SCENARIO"}, {"a": "/internal/faults"},
])
def test_assert_clean_withholds_any_residual_marker(content):
    with pytest.raises(LogQueryDenied):
        assert_clean(content)


def test_nothing_forbidden_survives_the_whole_adversarial_corpus():
    from tests.loki_fakes import adversarial_corpus
    kept, dropped = views(adversarial_corpus())
    blob = json.dumps(kept).lower()
    for marker in LEAK:
        assert marker not in blob, marker
    assert dropped == len(FORBIDDEN_ENTRIES) + 2
    assert_clean(kept)


def test_a_bare_internal_admin_key_gets_no_exemption():
    # The step-1 synthetic shape (an unprefixed ``internal_admin`` key) is not the real one: no exemption,
    # the marker check drops it (real shape: tests/unit/test_loki_startup_flags.py).
    flag = {"service": "order-service", "event": "service_starting", "level": "INFO", "internal_admin": "true"}
    e = Entry(honest_corpus()[0].ts, "order-service", flag, json.dumps({**flag, "internal_admin": True}))
    assert views([e]) == ([], 1)
