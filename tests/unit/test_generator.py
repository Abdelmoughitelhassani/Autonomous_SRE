"""Synthetic dataset generator: determinism, volumes and business invariants."""

from __future__ import annotations

import collections
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from sandbox.seed.generator import Dataset, SeedConfig, generate

ANCHOR = datetime(2026, 9, 14, 12, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def small() -> Dataset:
    return generate(SeedConfig(seed=42, customers=300, products=200, orders=1500, history_days=30, anchor=ANCHOR))


def test_same_seed_same_dataset():
    cfg = SeedConfig(seed=7, customers=100, products=80, orders=300, history_days=10, anchor=ANCHOR)
    assert generate(cfg).fingerprint() == generate(cfg).fingerprint()


def test_different_seed_different_dataset():
    a = SeedConfig(seed=1, customers=100, products=80, orders=300, history_days=10, anchor=ANCHOR)
    b = SeedConfig(seed=2, customers=100, products=80, orders=300, history_days=10, anchor=ANCHOR)
    assert generate(a).fingerprint() != generate(b).fingerprint()


def test_volumes(small: Dataset):
    c = small.counts()
    assert c["customers"] == 300 and c["products"] == 200 and c["orders"] == 1500
    assert c["order_items"] >= c["orders"]
    assert c["reservations"] == c["orders"]
    assert c["payments"] <= c["orders"]


def test_no_personal_data(small: Dataset):
    for cust in small.customers:
        assert cust[1].startswith("CUST-")
        assert len(cust[2]) == 2  # ISO country only
        assert cust[3] in {"new", "regular", "vip", "business"}


def test_order_totals_match_items(small: Dataset):
    totals = collections.defaultdict(Decimal)
    for oid, _line, _pid, qty, unit, line_total in small.order_items:
        assert line_total == (unit * qty).quantize(Decimal("0.01"))
        totals[oid] += line_total
    for o in small.orders:
        assert totals[o[0]] == o[5], f"order {o[0]} total mismatch"
        assert o[6] == sum(1 for it in small.order_items if it[0] == o[0])


def test_status_and_payment_coherence(small: Dataset):
    payments = {p[1]: p for p in small.payments}
    reservations = {r[1]: r for r in small.reservations}
    for o in small.orders:
        status, pay_status = o[2], o[3]
        if status in ("CONFIRMED", "SHIPPED", "DELIVERED"):
            assert pay_status == "PAID" and payments[o[0]][6] == "CAPTURED"
            assert reservations[o[0]][2] == "COMMITTED"
        elif status == "PAYMENT_FAILED":
            assert pay_status in ("DECLINED", "FAILED") and payments[o[0]][6] == pay_status
            assert reservations[o[0]][2] == "RELEASED"
        elif status == "FAILED":
            assert o[0] not in payments
        elif status == "CANCELLED":
            assert pay_status in ("REFUNDED", "DECLINED")
        assert o[13] >= o[12], "updated_at before created_at"


def test_timestamps_within_window(small: Dataset):
    created = [o[12] for o in small.orders]
    assert min(created) >= ANCHOR - timedelta(days=30)
    assert max(created) <= ANCHOR
    assert created == sorted(created)


def test_realistic_distributions(small: Dataset):
    statuses = collections.Counter(o[2] for o in small.orders)
    assert 0.6 < statuses["DELIVERED"] / len(small.orders) < 0.95
    assert 0.03 < statuses["PAYMENT_FAILED"] / len(small.orders) < 0.12
    cats = collections.Counter(p[3] for p in small.products)
    assert len(cats) >= 10
    methods = collections.Counter(p[5] for p in small.payments)
    assert methods["card"] > methods["paypal"] > methods["bank_transfer"] * 0.5
    items = collections.Counter(o[6] for o in small.orders)
    assert items[1] > items[2] > items[3]
    amounts = sorted(float(o[5]) for o in small.orders)
    assert 30 < amounts[len(amounts) // 2] < 400  # median order value


def test_stock_ledger_consistent(small: Dataset):
    """seed + reserve + commit/release movements must reconcile with stock_on_hand and stock_reserved."""
    on_hand = collections.Counter()
    reserved = collections.Counter()
    for pid, delta, reason, _oid, _ts in small.stock_movements:
        if reason == "seed":
            on_hand[pid] += delta
        elif reason == "reserve":
            reserved[pid] -= delta
        elif reason == "commit":
            on_hand[pid] += delta
            reserved[pid] += delta
        elif reason == "release":
            reserved[pid] -= delta
    for p in small.products:
        assert on_hand[p[0]] == p[6], f"on_hand mismatch for {p[1]}"
        assert reserved[p[0]] == p[7] == 0
