"""Domain pieces that can be tested without infrastructure: the synthetic
payment provider, the traffic load shapes and the SQL migration files."""

from __future__ import annotations

import asyncio
import collections
import random
import re
from decimal import Decimal
from pathlib import Path

import pytest

from sandbox.payment_service.app.provider import ProviderError, ProviderTimeout, SyntheticProvider
from sandbox.payment_service.app.settings import Settings as PaymentSettings
from sandbox.traffic.traffic_generator import JOURNEY_MIX, JOURNEYS_FN, shape

ROOT = Path(__file__).resolve().parents[2]


# --- payment provider -----------------------------------------------------------------------
def _provider(**overrides) -> SyntheticProvider:
    settings = PaymentSettings(provider_latency_median_ms=1, provider_timeout_ms=5, **overrides)
    return SyntheticProvider(settings, rng=random.Random(123))


def test_provider_outcome_distribution():
    prov = _provider(provider_timeout_rate=0.0, provider_error_rate=0.0, provider_decline_rate_card=0.05)
    outcomes = collections.Counter()

    async def run():
        for _ in range(600):
            r = await prov.authorize(amount=Decimal("40.00"), currency="EUR", method="card", reference="x")
            outcomes[r.outcome] += 1

    asyncio.run(run())
    assert outcomes["approved"] > 500
    assert 10 < outcomes["declined"] < 60
    assert set(outcomes) <= {"approved", "declined"}


def test_provider_high_amounts_decline_more():
    async def run():
        low = _provider(provider_timeout_rate=0, provider_error_rate=0)
        high = _provider(provider_timeout_rate=0, provider_error_rate=0)
        declines = {"low": 0, "high": 0}
        for _ in range(400):
            if (await low.authorize(amount=Decimal("20"), currency="EUR", method="paypal", reference="a")).outcome == "declined":
                declines["low"] += 1
            if (await high.authorize(amount=Decimal("900"), currency="EUR", method="paypal", reference="b")).outcome == "declined":
                declines["high"] += 1
        return declines

    d = asyncio.run(run())
    assert d["high"] > d["low"]


def test_provider_timeouts_and_errors_raise():
    async def run():
        with pytest.raises(ProviderTimeout):
            await _provider(provider_timeout_rate=1.0).authorize(amount=Decimal("1"), currency="EUR", method="card", reference="t")
        with pytest.raises(ProviderError):
            await _provider(provider_timeout_rate=0.0, provider_error_rate=1.0).authorize(
                amount=Decimal("1"), currency="EUR", method="card", reference="e")

    asyncio.run(run())


# --- traffic shapes --------------------------------------------------------------------------
def test_shapes_cover_expected_phases():
    rng = random.Random(1)
    assert shape("steady", 10, 100, rng, 3600) == 1.0
    # ramp-spike: normal, ramping, peak, back to normal
    assert shape("ramp-spike", 10, 100, rng, 3600) == 1.0
    assert 1.0 < shape("ramp-spike", 40, 100, rng, 3600) < 3.5
    assert shape("ramp-spike", 55, 100, rng, 3600) == 3.5
    assert shape("ramp-spike", 90, 100, rng, 3600) == 1.0
    daily = [shape("daily", t, 0, rng, 3600) for t in range(0, 3600, 60)]
    assert 0.2 < min(daily) < 0.6 and 0.9 < max(daily) < 1.5
    assert shape("burst", 5, 0, rng, 3600) > shape("burst", 25, 0, rng, 3600)
    with pytest.raises(ValueError):
        shape("nope", 0, 0, rng, 3600)


def test_journey_mix_is_consistent():
    assert {name for name, _ in JOURNEY_MIX} == set(JOURNEYS_FN)
    assert sum(w for _, w in JOURNEY_MIX) == 100


# --- migrations --------------------------------------------------------------------------------
def test_migration_files_are_versioned_and_ordered():
    files = sorted((ROOT / "sandbox" / "db" / "migrations").glob("*.sql"))
    assert len(files) >= 4
    versions = [f.stem.split("_", 1)[0] for f in files]
    assert all(re.fullmatch(r"\d{4}", v) for v in versions)
    assert versions == sorted(versions) and len(set(versions)) == len(versions)
    for f in files:
        sql = f.read_text(encoding="utf-8")
        assert "CREATE" in sql.upper()
        assert "IF NOT EXISTS" in sql.upper(), f"{f.name} must be idempotent"


def test_dashboards_are_generated_from_spec(tmp_path, monkeypatch):
    """The committed dashboard JSON must match the builder output (no manual drift)."""
    import importlib.util
    import json

    spec_path = ROOT / "observability" / "grafana" / "build_dashboards.py"
    spec = importlib.util.spec_from_file_location("build_dashboards", spec_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for name, build in [("platform-overview", mod.platform_overview), ("service-detail", mod.service_detail),
                        ("business-kpis", mod.business_kpis), ("database", mod.database),
                        ("infrastructure", mod.infrastructure), ("distributed-system", mod.distributed),
                        ("logs", mod.logs_dashboard)]:
        committed = json.loads((ROOT / "observability" / "grafana" / "dashboards" / f"{name}.json").read_text(encoding="utf-8"))
        assert committed == build(), f"{name}.json is stale - run build_dashboards.py"
        ids = [p["id"] for p in committed["panels"]]
        assert len(ids) == len(set(ids))
