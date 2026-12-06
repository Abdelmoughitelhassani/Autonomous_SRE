SET ROLE inventory_svc;

CREATE TABLE IF NOT EXISTS inventory.suppliers (
    supplier_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name           TEXT NOT NULL,
    country        CHAR(2) NOT NULL,
    lead_time_days SMALLINT NOT NULL CHECK (lead_time_days >= 0)
);

CREATE TABLE IF NOT EXISTS inventory.products (
    product_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    sku            TEXT NOT NULL UNIQUE,
    name           TEXT NOT NULL,
    category       TEXT NOT NULL,
    price          NUMERIC(12, 2) NOT NULL CHECK (price >= 0),
    currency       CHAR(3) NOT NULL DEFAULT 'EUR',
    stock_on_hand  INTEGER NOT NULL DEFAULT 0 CHECK (stock_on_hand >= 0),
    stock_reserved INTEGER NOT NULL DEFAULT 0 CHECK (stock_reserved >= 0),
    supplier_id    UUID NOT NULL REFERENCES inventory.suppliers (supplier_id),
    is_active      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (stock_reserved <= stock_on_hand)
);
CREATE INDEX IF NOT EXISTS products_category_idx  ON inventory.products (category) WHERE is_active;
CREATE INDEX IF NOT EXISTS products_name_lower_idx ON inventory.products (lower(name) text_pattern_ops);

-- A reservation holds stock for an order until payment succeeds (COMMITTED)
-- or fails / times out (RELEASED / EXPIRED).
CREATE TABLE IF NOT EXISTS inventory.reservations (
    reservation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    order_id       UUID NOT NULL UNIQUE,
    status         TEXT NOT NULL CHECK (status IN ('RESERVED', 'COMMITTED', 'RELEASED', 'EXPIRED')),
    expires_at     TIMESTAMPTZ NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS reservations_status_expires_idx ON inventory.reservations (status, expires_at);

CREATE TABLE IF NOT EXISTS inventory.reservation_items (
    reservation_id UUID NOT NULL REFERENCES inventory.reservations (reservation_id) ON DELETE CASCADE,
    product_id     UUID NOT NULL REFERENCES inventory.products (product_id),
    quantity       INTEGER NOT NULL CHECK (quantity > 0),
    unit_price     NUMERIC(12, 2) NOT NULL,
    PRIMARY KEY (reservation_id, product_id)
);

-- Ledger of every stock change (audit + replenishment analytics).
CREATE TABLE IF NOT EXISTS inventory.stock_movements (
    movement_id BIGSERIAL PRIMARY KEY,
    product_id  UUID NOT NULL REFERENCES inventory.products (product_id),
    delta       INTEGER NOT NULL,
    reason      TEXT NOT NULL,   -- reserve | commit | release | expire | replenish | seed
    order_id    UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS stock_movements_product_idx ON inventory.stock_movements (product_id, created_at);

RESET ROLE;
