"""The only exemption of the Loki guard: two start-up configuration flags of a recognised ``service_starting``
entry, in the real shape (``tests.loki_fakes.startup``).  Everything else about such an entry - and every other
entry carrying those names - stays under the usual marker check."""

from __future__ import annotations

import json

import pytest

from sre_agents.tools.base import LokiSource, ObservabilitySources, ToolContext
from sre_agents.tools.ledger import EvidenceLedger
from sre_agents.tools.loki.client import LogLine, LokiReadClient, Sample
from sre_agents.tools.loki.evidence import LokiEvidenceCollector
from sre_agents.tools.loki.guard import (
    assert_clean,
    denied_reason,
    filter_counts,
    filter_lines,
    startup_flags,
)
from sre_agents.tools.loki.tools import LogSamplesTool, LogSignaturesTool, SignatureArgs, SignaturesArgs
from sre_agents.topology import APP_SERVICES
from tests.loki_fakes import STARTUP_CONFIG, Entry, FakeLoki, honest_corpus, ns, startup
from tests.unit.test_loki_guard import LEAK
from tests.unit.test_loki_tools import CALLS, W

FLAG_KEYS = ("config_internal_admin_enabled", "config_internal_admin_token")
NEVER_SHOWN = ("internal_admin", "config_", "db_password", "redis_url", "otel_exporter")


def line_of(e: Entry) -> LogLine:
    return LogLine(ts_ns=ns(e.ts), stream={"service_name": e.service_name}, metadata=dict(e.md),
                   line=e.line_or_json())


def outcome(e: Entry) -> tuple[str | None, dict | None]:
    entry = line_of(e)
    kept, _ = filter_lines([entry])
    return denied_reason(entry), (kept[0][1] if kept else None)


def assert_dropped(e: Entry) -> None:
    reason, view = outcome(e)
    assert reason is not None and view is None, reason


# --- the real shape --------------------------------------------------------------------------------------
@pytest.mark.parametrize("service", APP_SERVICES)
def test_the_real_start_up_entry_is_kept_and_shows_no_configuration(service):
    e = startup(3, service)
    assert set(FLAG_KEYS) <= set(e.md) and json.loads(e.line)["config"]["internal_admin_enabled"] is True
    assert startup_flags(line_of(e)) == {"internal_admin_enabled", "internal_admin_token"}
    reason, view = outcome(e)
    assert reason is None
    assert view == {"service": service, "event": "service_starting", "level": "INFO"}
    assert_clean([view])


@pytest.mark.parametrize("enabled,token", [(True, "***"), (False, ""), (False, "***"), (True, None)])
def test_flag_values_true_false_and_redacted_are_accepted(enabled, token):
    cfg = {"internal_admin_enabled": enabled, "internal_admin_token": token}
    e = startup(3, "order-service", config=cfg)
    if token in ("", None):
        # "" (safe_dict when no token is set) is not in the closed list; None = the setting is absent
        if token == "":
            assert_dropped(e)
        else:
            assert outcome(e)[0] is None and startup_flags(line_of(e)) == {"internal_admin_enabled"}
        return
    assert outcome(e)[0] is None


def test_normalisation_is_nfkc_and_zero_width_only():
    zw = startup(3, "order-service", md={"config_internal_admin_token": "*​**"})
    assert outcome(zw)[0] is None                       # zero-width removed: "***"
    for bad in ("TRUE", "True", " true", "true ", "***\n", "1", "yes", "on", "**", "****"):
        assert_dropped(startup(3, "order-service", md={"config_internal_admin_enabled": bad}))


@pytest.mark.parametrize("value", ["s3cr3t-value", "/internal/faults", "scenario_started", "pg_sleep(5)",
                                   "incident-simulator", "10.0.0.7", "{}", "[]", "null"])
def test_any_other_flag_value_drops_the_entry(value):
    assert_dropped(startup(3, "order-service", config={"internal_admin_token": value}))
    assert_dropped(startup(3, "order-service", md={"config_internal_admin_token": value}))


@pytest.mark.parametrize("body_value", [1, 0, "true", None, [True], {"v": True}])
def test_the_line_and_the_metadata_must_carry_the_same_flag_value_and_type(body_value):
    cfg = {**STARTUP_CONFIG, "internal_admin_enabled": body_value}
    if body_value is None:
        cfg.pop("internal_admin_enabled")
    e = startup(3, "order-service", body={"config": cfg})
    # metadata still says "true": a line value 1 / "true" / list... is a disagreement, or not a flag at all
    if body_value == "true":
        assert outcome(e)[0] is None                    # same normalised value as the metadata
        return
    assert_dropped(e)


def test_disagreeing_flag_values_drop_the_entry():
    assert_dropped(startup(3, "order-service", body={"config": {**STARTUP_CONFIG, "internal_admin_enabled": False}}))
    assert_dropped(startup(3, "order-service", md={"config_internal_admin_enabled": "false"}))


# --- other events ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("event", ["order_created", "service_ready", "service_stopping", "internal_admin_enabled",
                                   "Service_starting", "service_starting ", "service_startin",
                                   "ｓervice_starting", "service​_starting"])
def test_the_exemption_is_for_service_starting_only(event):
    assert startup_flags(line_of(startup(3, "order-service", event=event))) == frozenset()
    assert_dropped(startup(3, "order-service", event=event))


def test_the_event_must_be_service_starting_in_the_metadata_and_in_the_line():
    assert_dropped(startup(3, "order-service", md={"event": "order_created"}))
    assert_dropped(startup(3, "order-service", body={"event": "order_created"}))
    assert_dropped(startup(3, "order-service", body={"event": None}))


def test_the_database_stream_gets_no_exemption():
    e = startup(3, "order-service")
    assert_dropped(Entry(e.ts, "postgres", e.md, e.line))


# --- markers elsewhere in the same entry -------------------------------------------------------------------
@pytest.mark.parametrize("where,override", [
    ("metadata message", {"md": {"message": "fault_injection armed"}}),
    ("metadata extra key", {"md": {"scenario": "db_pool_exhaustion"}}),
    ("metadata other config value", {"md": {"config_db_host": "incident-simulator"}}),
    ("metadata log_file_name", {"md": {"log_file_name": "/internal/faults"}}),
    ("line other config value", {"config": {"redis_url": "redis://incident-simulator:6379/0"}}),
    ("line other config key", {"config": {"scenario_id": "db_slow_query"}}),
    ("line top-level key", {"body": {"exception": "File \"/app/sre_common/faults.py\", line 12"}}),
    ("line top-level value", {"body": {"version": "cpu_burn"}}),
    ("line nested config", {"config": {"extra": {"note": "chaos"}}}),
])
def test_a_marker_anywhere_else_drops_the_entry(where, override):
    assert_dropped(startup(3, "order-service", **override))


def test_a_duplicate_key_in_the_line_cannot_hide_content():
    e = startup(3, "order-service")
    hidden = '{"config": {"note": "/internal/faults scenario_started"}, ' + e.line[1:]
    assert hidden.count('"config"') == 2 and json.loads(hidden)["config"]["internal_admin_enabled"] is True
    assert startup_flags(line_of(Entry(e.ts, e.service_name, e.md, hidden))) == frozenset()
    assert_dropped(Entry(e.ts, e.service_name, e.md, hidden))


def test_a_non_json_line_gets_no_exemption():
    e = startup(3, "order-service")
    assert_dropped(Entry(e.ts, e.service_name, e.md, "service_starting internal_admin_enabled=true"))


# --- key variants, extra and nested keys ------------------------------------------------------------------
@pytest.mark.parametrize("key", ["Config_internal_admin_enabled", "config_Internal_admin_enabled",
                                 "config_internal_admin_enabled ", "config-internal-admin-enabled",
                                 "ｃonfig_internal_admin_enabled", "config_internal​_admin_enabled",
                                 "config_internal_admin", "config_internal_admin_debug", "internal_admin_enabled",
                                 "config_config_internal_admin_enabled", "config.internal_admin_enabled"])
def test_key_variants_and_extra_keys_are_not_exempted(key):
    assert_dropped(startup(3, "order-service", md={key: "true"}))


def test_a_flag_outside_the_top_level_config_object_is_not_exempted():
    assert_dropped(startup(3, "order-service", body={"internal_admin_enabled": True}))
    nested = {**STARTUP_CONFIG, "sub": {"internal_admin_enabled": True}}
    assert_dropped(startup(3, "order-service", body={"config": nested}))
    assert_dropped(startup(3, "order-service", body={"settings": {"internal_admin_enabled": True}}))


def test_a_flag_on_one_side_only_is_ambiguous_and_dropped():
    assert_dropped(startup(3, "order-service", md={"config_internal_admin_enabled": None}))
    cfg = {k: v for k, v in STARTUP_CONFIG.items() if k != "internal_admin_enabled"}
    assert_dropped(startup(3, "order-service", body={"config": cfg}))
    no_config = startup(3, "order-service", body={"config": None})
    assert startup_flags(line_of(no_config)) == frozenset()
    assert_dropped(no_config)


def test_a_count_series_labelled_with_a_flag_is_dropped():
    series = Sample({"service_name": "order-service", "event": "service_starting", "level": "info",
                     "config_internal_admin_enabled": "true"}, ((1.0, 1.0),))
    assert filter_counts([series]) == ({}, 1)


# --- end to end: tools, samples, signatures, LogEvidence, ledger.raw -----------------------------------
def _ctx(fake: FakeLoki) -> ToolContext:
    client = LokiReadClient("http://loki:3100", transport=fake.transport())
    return ToolContext(window=W, ledger=EvidenceLedger(),
                       sources=ObservabilitySources(loki=LokiSource(client, LokiEvidenceCollector(client))))


def _blob(ctx: ToolContext, outs: list) -> str:
    return (json.dumps([o.content for o in outs]) + json.dumps([e.model_dump(mode="json") for e in ctx.ledger.all()])
            + "".join(r.decode() for r in ctx.ledger.raw.values())).lower()


async def test_the_restart_signal_reaches_the_tools_and_no_configuration_field_does():
    restarts = [startup(m, s) for s in APP_SERVICES for m in (2, 25)]
    ctx = _ctx(FakeLoki(honest_corpus() + restarts))
    outs = [await t.run(a, ctx) for t, a in CALLS]
    outs.append(await LogSignaturesTool().run(SignaturesArgs(service="payment-service"), ctx))
    outs.append(await LogSamplesTool().run(SignatureArgs(service="order-service", event="service_starting"), ctx))
    starting = {c.labels["service"]: (c.incident_count, c.baseline_count) for e in ctx.ledger.all()
                for c in (e.counts or []) if c.labels.get("event") == "service_starting"}
    assert starting == {s: (1, 1) for s in APP_SERVICES}
    samples = ctx.ledger.get(outs[-1].evidence_ids[0])
    assert samples.status == "ok" and samples.filtered_entries == 0 and samples.samples
    assert all(s.fields == {"event": "service_starting", "level": "INFO"} for s in samples.samples)
    blob = _blob(ctx, outs)
    for marker in (*LEAK, *NEVER_SHOWN):
        assert marker not in blob, marker


async def test_a_hostile_loki_returning_every_variant_leaks_nothing():
    variants = [startup(3, "order-service", event="order_created"),
                startup(3, "order-service", md={"config_internal_admin_token": "/internal/faults"}),
                startup(3, "order-service", md={"Config_internal_admin_enabled": "true"}),
                startup(3, "order-service", body={"exception": "faults.py"}),
                startup(3, "order-service", config={"internal_admin_token": "s3cr3t-value"})]
    ctx = _ctx(FakeLoki(honest_corpus() + variants, hostile=True))
    outs = []
    for tool, args in [*CALLS, (LogSamplesTool(), SignatureArgs(service="order-service", event="service_starting"))]:
        outs.append(await tool.run(args, ctx))
    blob = _blob(ctx, outs)
    for marker in (*LEAK, *NEVER_SHOWN, "s3cr3t"):
        assert marker not in blob, marker
