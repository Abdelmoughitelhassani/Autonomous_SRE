"""Deterministic synthetic e-commerce dataset generator.

Pure function ``generate(SeedConfig) -> Dataset``: same config (seed + sizes +
anchor time) => byte-identical dataset (see ``Dataset.fingerprint``).  No real
personal data is used or produced: customers are opaque codes + country +
segment.

Realism knobs (all deterministic):
* customer countries / segments with skewed weights;
* 12 product categories with category-specific log-normal prices and name
  templates; product popularity follows a Zipf-like curve;
* order timestamps follow a weekly x hourly seasonality with a small growth
  trend and a few promotion days;
* items per order and quantities follow geometric-like distributions;
* order / payment statuses depend on order age and are mutually coherent;
* payment methods depend on customer segment; ~2% of payments needed a retry.
"""

from __future__ import annotations

import hashlib
import json
import math
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import ROUND_HALF_UP, Decimal
from random import Random

from faker import Faker

# --- distributions ----------------------------------------------------------------------
COUNTRIES = [("FR", 35), ("DE", 15), ("ES", 10), ("IT", 8), ("GB", 8), ("BE", 6), ("NL", 6),
             ("US", 4), ("PT", 3), ("CH", 3), ("MA", 1), ("CA", 1)]
SEGMENTS = [("new", 30), ("regular", 50), ("vip", 8), ("business", 12)]
CATEGORIES = {
    # category: (weight, price median, price sigma, name templates)
    "electronics":   (14, 120.0, 0.7, ["{brand} {adj} Wireless Headphones", "{brand} {adj} Bluetooth Speaker",
                                       "{brand} 4K Streaming Stick {model}", "{brand} Smartwatch {model}",
                                       "{brand} {adj} Tablet {model}", "{brand} Noise-Cancelling Earbuds {model}"]),
    "computers":     (8, 450.0, 0.5, ["{brand} Laptop {model} 14\"", "{brand} Gaming Desktop {model}",
                                      "{brand} {adj} Monitor 27\"", "{brand} Mechanical Keyboard {model}",
                                      "{brand} {adj} SSD 1TB", "{brand} Wireless Mouse {model}"]),
    "home":          (12, 45.0, 0.7, ["{brand} {adj} Table Lamp", "{brand} Non-Stick Frying Pan {model}",
                                      "{brand} {adj} Bath Towel Set", "{brand} Espresso Machine {model}",
                                      "{brand} {adj} Storage Box", "{brand} Air Fryer {model}"]),
    "fashion":       (16, 39.0, 0.7, ["{brand} {adj} Cotton T-Shirt", "{brand} Slim Jeans {model}",
                                      "{brand} {adj} Sneakers", "{brand} Wool Sweater {model}",
                                      "{brand} {adj} Rain Jacket", "{brand} Leather Belt {model}"]),
    "beauty":        (8, 19.0, 0.7, ["{brand} {adj} Face Serum", "{brand} Moisturising Cream {model}",
                                     "{brand} {adj} Shampoo 500ml", "{brand} Eau de Parfum {model}",
                                     "{brand} {adj} Lip Balm", "{brand} Sunscreen SPF50 {model}"]),
    "sports":        (9, 55.0, 0.7, ["{brand} {adj} Yoga Mat", "{brand} Running Shoes {model}",
                                     "{brand} Adjustable Dumbbell {model}", "{brand} {adj} Cycling Helmet",
                                     "{brand} Tennis Racket {model}", "{brand} {adj} Water Bottle"]),
    "toys":          (7, 24.0, 0.8, ["{brand} Building Blocks Set {model}", "{brand} {adj} Plush Bear",
                                     "{brand} Puzzle 1000 pcs {model}", "{brand} Remote Control Car {model}",
                                     "{brand} {adj} Board Game", "{brand} Wooden Train Set {model}"]),
    "books":         (6, 14.0, 0.5, ["{title}: A Novel", "The Art of {noun}", "{noun} for Beginners",
                                     "Understanding {noun}", "{title} (Paperback)", "A History of {noun}"]),
    "grocery":       (6, 6.5, 0.6, ["{brand} Organic Olive Oil 750ml", "{brand} {adj} Ground Coffee 250g",
                                    "{brand} Dark Chocolate 70% {model}", "{brand} {adj} Green Tea 100 bags",
                                    "{brand} Basmati Rice 1kg", "{brand} {adj} Almond Butter"]),
    "garden":        (5, 38.0, 0.7, ["{brand} {adj} Garden Hose 20m", "{brand} Cordless Hedge Trimmer {model}",
                                     "{brand} {adj} Planter Set", "{brand} Solar Path Lights {model}",
                                     "{brand} {adj} Folding Chair", "{brand} Compost Bin {model}"]),
    "automotive":    (4, 32.0, 0.7, ["{brand} {adj} Car Vacuum", "{brand} Dash Cam {model}",
                                     "{brand} {adj} Floor Mats", "{brand} Jump Starter {model}",
                                     "{brand} Phone Mount {model}", "{brand} {adj} Microfibre Cloths"]),
    "pet-supplies":  (5, 21.0, 0.8, ["{brand} {adj} Dog Bed", "{brand} Cat Scratching Post {model}",
                                     "{brand} Dry Dog Food 12kg {model}", "{brand} {adj} Pet Carrier",
                                     "{brand} Automatic Feeder {model}", "{brand} {adj} Chew Toy"]),
}
BRANDS = ["Nordica", "Kestrel", "Ardent", "Lumo", "Vireo", "Sable", "Orrin", "Halden", "Tivoli", "Brisa",
          "Corvid", "Mistral", "Aurel", "Pinnacle", "Zephyr", "Quill", "Ember", "Solace", "Veldt", "Marlow"]
ADJECTIVES = ["Classic", "Premium", "Compact", "Ultra", "Eco", "Pro", "Essential", "Deluxe", "Smart", "Urban"]
NOUNS = ["Silence", "Rivers", "Mountains", "Bread", "Gardens", "Chess", "Stars", "Cooking", "Cities", "Wind"]
PAYMENT_METHODS = {
    "new":      [("card", 60), ("paypal", 28), ("wallet", 9), ("bank_transfer", 3)],
    "regular":  [("card", 64), ("paypal", 21), ("wallet", 11), ("bank_transfer", 4)],
    "vip":      [("card", 72), ("paypal", 12), ("wallet", 14), ("bank_transfer", 2)],
    "business": [("card", 40), ("paypal", 8), ("wallet", 4), ("bank_transfer", 48)],
}
DECLINE_REASONS = [("insufficient_funds", 45), ("card_declined", 25), ("fraud_suspected", 10),
                   ("expired_card", 10), ("3ds_authentication_failed", 10)]
ITEMS_PER_ORDER = [(1, 45), (2, 25), (3, 14), (4, 8), (5, 4), (6, 2), (7, 1), (8, 1)]
QUANTITY = [(1, 80), (2, 14), (3, 4), (4, 1), (5, 1)]
DOW_FACTOR = [0.90, 0.95, 1.00, 1.00, 1.10, 1.15, 1.05]  # Mon..Sun
HOUR_FACTOR = [0.25, 0.15, 0.10, 0.08, 0.08, 0.12, 0.25, 0.45, 0.70, 0.90, 1.00, 1.05,
               1.15, 1.05, 0.95, 0.95, 1.00, 1.10, 1.25, 1.40, 1.50, 1.40, 1.00, 0.55]


@dataclass
class SeedConfig:
    seed: int = 42
    customers: int = 5000
    products: int = 3000
    orders: int = 20000
    history_days: int = 90
    suppliers: int = 60
    anchor: datetime = field(default_factory=lambda: datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0))


@dataclass
class Dataset:
    customers: list[tuple] = field(default_factory=list)
    suppliers: list[tuple] = field(default_factory=list)
    products: list[tuple] = field(default_factory=list)
    orders: list[tuple] = field(default_factory=list)
    order_items: list[tuple] = field(default_factory=list)
    order_events: list[tuple] = field(default_factory=list)
    payments: list[tuple] = field(default_factory=list)
    payment_attempts: list[tuple] = field(default_factory=list)
    reservations: list[tuple] = field(default_factory=list)
    reservation_items: list[tuple] = field(default_factory=list)
    stock_movements: list[tuple] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return {k: len(v) for k, v in self.__dict__.items()}

    def fingerprint(self) -> str:
        h = hashlib.sha256()
        for name, rows in self.__dict__.items():
            h.update(name.encode())
            for row in rows:
                h.update(json.dumps(row, default=str, separators=(",", ":")).encode())
        return h.hexdigest()


def _pick(rng: Random, weighted: list[tuple]) -> object:
    return rng.choices([v for v, _ in weighted], [w for _, w in weighted])[0]


def _uuid(rng: Random) -> uuid.UUID:
    return uuid.UUID(int=rng.getrandbits(128), version=4)


def _money(x: float) -> Decimal:
    return Decimal(str(x)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _price(rng: Random, median: float, sigma: float) -> Decimal:
    raw = rng.lognormvariate(math.log(median), sigma)
    raw = min(max(raw, 2.0), 2499.0)
    # retail-looking prices: x.99 / x.90 / x.50
    ending = _pick(rng, [(0.99, 60), (0.90, 15), (0.50, 15), (0.00, 10)])
    return _money(math.floor(raw) + ending)


def generate(cfg: SeedConfig) -> Dataset:
    rng = Random(cfg.seed)
    fake = Faker()
    fake.seed_instance(cfg.seed)
    ds = Dataset()
    anchor = cfg.anchor
    start = anchor - timedelta(days=cfg.history_days)

    # --- customers -------------------------------------------------------------------
    customers = []
    for i in range(cfg.customers):
        created = start - timedelta(days=rng.random() * 730) + timedelta(days=rng.random() * cfg.history_days * 0.8)
        customers.append((_uuid(rng), f"CUST-{i + 1:06d}", _pick(rng, COUNTRIES), _pick(rng, SEGMENTS), created))
    customers.sort(key=lambda c: c[4])
    ds.customers = customers

    # --- suppliers -----------------------------------------------------------------------
    for _ in range(cfg.suppliers):
        ds.suppliers.append((_uuid(rng), fake.company(), _pick(rng, COUNTRIES[:10] + [("CN", 25), ("VN", 6)]),
                             rng.randint(2, 45)))

    # --- products ------------------------------------------------------------------------
    cat_weights = [(c, v[0]) for c, v in CATEGORIES.items()]
    seen_names: set[str] = set()
    for i in range(cfg.products):
        cat = _pick(rng, cat_weights)
        _, median, sigma, templates = CATEGORIES[cat]
        name = rng.choice(templates).format(brand=rng.choice(BRANDS), adj=rng.choice(ADJECTIVES),
                                            model=f"{rng.choice('ABCDEFGHKMNPRSTX')}{rng.randint(10, 990)}",
                                            title=fake.catch_phrase().title(), noun=rng.choice(NOUNS))
        if name in seen_names:
            name = f"{name} ({rng.randint(2, 9)})"
        seen_names.add(name)
        stock_roll = rng.random()
        stock = 0 if stock_roll < 0.03 else rng.randint(1, 8) if stock_roll < 0.10 else rng.randint(20, 600)
        supplier = rng.choice(ds.suppliers)[0]
        created = start - timedelta(days=rng.random() * 540)
        ds.products.append((_uuid(rng), f"{cat[:3].upper()}-{i + 1:05d}", name, cat, _price(rng, median, sigma),
                            "EUR", stock, 0, supplier, rng.random() > 0.02, created, created))

    # popularity: Zipf-like weights, restricted to active, ever-stocked products
    sellable = [p for p in ds.products if p[9]]
    pop_weights = [1.0 / (k + 1) ** 0.7 for k in range(len(sellable))]
    rng.shuffle(pop_weights)

    # --- order timestamps: seasonal weights per hour over the history window ----------------
    promo_days = set(rng.sample(range(cfg.history_days), k=max(1, cfg.history_days // 30)))
    hours = []
    weights = []
    first_day = start.replace(hour=0, minute=0, second=0, microsecond=0)
    for d in range(cfg.history_days + 1):
        day = first_day + timedelta(days=d)
        trend = 1.0 + 0.25 * d / cfg.history_days
        promo = 1.8 if d in promo_days else 1.0
        for h in range(24):
            bucket = day.replace(hour=h)
            if bucket < start or bucket >= anchor:
                continue  # keep every order inside (anchor - history_days, anchor]
            hours.append(bucket)
            weights.append(DOW_FACTOR[day.weekday()] * HOUR_FACTOR[h] * trend * promo)
    order_times = sorted(hours[i] + timedelta(seconds=rng.random() * 3600)
                         for i in rng.choices(range(len(hours)), weights, k=cfg.orders))

    # --- orders / items / payments / reservations ----------------------------------------------
    sold_units: dict[uuid.UUID, int] = {}
    for n, created in enumerate(order_times):
        cust = rng.choice(customers)
        while cust[4] > created:  # customer must exist before ordering
            cust = rng.choice(customers)
        order_id = _uuid(rng)
        segment = cust[3]
        n_lines = _pick(rng, ITEMS_PER_ORDER)
        if segment == "business":
            n_lines = min(n_lines + rng.randint(0, 3), 12)
        chosen = {}
        for p in rng.choices(sellable, pop_weights, k=n_lines):
            chosen[p[0]] = p
        items = []
        total = Decimal("0")
        for line_no, (pid, p) in enumerate(chosen.items(), start=1):
            qty = _pick(rng, QUANTITY)
            if segment == "business":
                qty = qty * rng.randint(1, 3)
            line_total = _money(float(p[4]) * qty)
            total += line_total
            items.append((order_id, line_no, pid, qty, p[4], line_total))

        age_days = (anchor - created).total_seconds() / 86400
        roll = rng.random()
        if roll < 0.07:
            status = "PAYMENT_FAILED"
        elif roll < 0.075:
            status = "FAILED"
        elif roll < 0.115:
            status = "CANCELLED"
        elif age_days > 7:
            status = "DELIVERED"
        elif age_days > 2:
            status = "SHIPPED" if rng.random() < 0.8 else "DELIVERED"
        elif age_days > 0.1:
            status = "CONFIRMED" if rng.random() < 0.7 else "SHIPPED"
        else:
            status = "CONFIRMED"

        method = _pick(rng, PAYMENT_METHODS[segment])
        paid = status in ("DELIVERED", "SHIPPED", "CONFIRMED") or (status == "CANCELLED" and rng.random() < 0.75)
        if status == "PAYMENT_FAILED":
            pay_status, p_status = ("DECLINED", "DECLINED") if rng.random() < 0.85 else ("FAILED", "FAILED")
        elif status == "FAILED":
            pay_status, p_status = "FAILED", None
        elif status == "CANCELLED":
            pay_status, p_status = ("REFUNDED", "REFUNDED") if paid else ("DECLINED", "DECLINED")
        else:
            pay_status, p_status = "PAID", "CAPTURED"

        payment_id = _uuid(rng) if p_status else None
        reservation_id = _uuid(rng)
        failure = None
        if p_status in ("DECLINED", "FAILED"):
            failure = _pick(rng, DECLINE_REASONS) if p_status == "DECLINED" else rng.choice(["provider_timeout", "provider_error"])
        elif status == "FAILED":
            failure = "payment_never_completed"
        elif status == "CANCELLED":
            failure = "customer_request"

        # timeline
        t_paid = created + timedelta(seconds=rng.uniform(0.6, 4.0))
        t_ship = t_paid + timedelta(hours=rng.uniform(4, 48))
        t_deliver = t_ship + timedelta(days=rng.uniform(1, 5))
        t_cancel = t_paid + timedelta(hours=rng.uniform(0.1, 30))
        updated = {"CONFIRMED": t_paid, "PAYMENT_FAILED": t_paid, "FAILED": created + timedelta(minutes=16),
                   "SHIPPED": t_ship, "DELIVERED": t_deliver, "CANCELLED": t_cancel}[status]

        ds.orders.append((order_id, cust[0], status, pay_status, "EUR", total, len(items), reservation_id, payment_id,
                          failure, None, 1, created, updated))
        ds.order_items.extend(items)

        ev = [(order_id, "order_created", json.dumps({"total_amount": str(total), "items": len(items)}), created)]
        if status in ("CONFIRMED", "SHIPPED", "DELIVERED") or (status == "CANCELLED" and paid):
            ev.append((order_id, "order_confirmed", json.dumps({"payment_status": "PAID", "payment_id": str(payment_id)}), t_paid))
        if status in ("SHIPPED", "DELIVERED"):
            ev.append((order_id, "order_shipped", "{}", t_ship))
        if status == "DELIVERED":
            ev.append((order_id, "order_delivered", "{}", t_deliver))
        if status == "PAYMENT_FAILED":
            ev.append((order_id, "order_payment_failed", json.dumps({"payment_status": pay_status, "reason": failure}), t_paid))
        if status == "CANCELLED":
            ev.append((order_id, "order_cancelled", json.dumps({"reason": failure}), t_cancel))
        if status == "FAILED":
            ev.append((order_id, "order_failed", json.dumps({"reason": failure}), updated))
        ds.order_events.extend(ev)

        if p_status:
            attempts = 2 if rng.random() < 0.02 else 1
            ds.payments.append((payment_id, order_id, f"order:{order_id}", total, "EUR", method, p_status, "synthetic-psp",
                                f"psp_{rng.getrandbits(48):012x}" if p_status in ("CAPTURED", "REFUNDED") else None,
                                failure if p_status in ("DECLINED", "FAILED") else None, created, t_paid if status != "CANCELLED" else t_cancel))
            for a in range(1, attempts + 1):
                last = a == attempts
                outcome = ("approved" if p_status in ("CAPTURED", "REFUNDED") else "declined" if p_status == "DECLINED"
                           else rng.choice(["timeout", "error"])) if last else rng.choice(["timeout", "error"])
                latency = 3000 if outcome == "timeout" else int(rng.lognormvariate(math.log(120), 0.45))
                ds.payment_attempts.append((payment_id, a, outcome, latency, json.dumps({"code": outcome.upper()}),
                                            created + timedelta(seconds=0.5 + a * 0.4)))

        res_status = "COMMITTED" if paid else "RELEASED"
        ds.reservations.append((reservation_id, order_id, res_status, created + timedelta(minutes=15), created, updated))
        for it in items:
            ds.reservation_items.append((reservation_id, it[2], it[3], it[4]))
            ds.stock_movements.append((it[2], -it[3], "reserve", order_id, created))
            if paid:
                ds.stock_movements.append((it[2], -it[3], "commit", order_id, t_paid))
                sold_units[it[2]] = sold_units.get(it[2], 0) + it[3]
            else:
                ds.stock_movements.append((it[2], it[3], "release", order_id, updated))

    # initial replenishment so that the ledger is consistent with current stock_on_hand
    for p in ds.products:
        initial = p[6] + sold_units.get(p[0], 0)
        if initial:
            ds.stock_movements.insert(0, (p[0], initial, "seed", None, p[10]))
    ds.stock_movements.sort(key=lambda m: m[4])
    return ds
