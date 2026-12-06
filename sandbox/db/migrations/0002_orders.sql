SET ROLE orders_svc;

CREATE TABLE IF NOT EXISTS orders.customers (
    customer_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_code TEXT NOT NULL UNIQUE,            -- synthetic, e.g. CUST-000123 (no PII)
    country       CHAR(2) NOT NULL,
    segment       TEXT NOT NULL CHECK (segment IN ('new', 'regular', 'vip', 'business')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS orders.orders (
    order_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_id    UUID NOT NULL REFERENCES orders.customers (customer_id),
    status         TEXT NOT NULL CHECK (status IN (
                       'PENDING_PAYMENT', 'CONFIRMED', 'PAYMENT_FAILED',
                       'SHIPPED', 'DELIVERED', 'CANCELLED', 'FAILED')),
    payment_status TEXT NOT NULL DEFAULT 'PENDING' CHECK (payment_status IN (
                       'PENDING', 'PAID', 'DECLINED', 'FAILED', 'REFUNDED', 'NOT_REQUIRED')),
    currency       CHAR(3) NOT NULL DEFAULT 'EUR',
    total_amount   NUMERIC(12, 2) NOT NULL CHECK (total_amount >= 0),
    item_count     INTEGER NOT NULL CHECK (item_count > 0),
    reservation_id UUID,
    payment_id     UUID,
    failure_reason TEXT,
    idempotency_key TEXT UNIQUE,                   -- client-supplied Idempotency-Key (optional)
    version        INTEGER NOT NULL DEFAULT 1,     -- optimistic locking
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS orders_customer_created_idx ON orders.orders (customer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS orders_status_updated_idx   ON orders.orders (status, updated_at);
CREATE INDEX IF NOT EXISTS orders_created_idx          ON orders.orders (created_at);

CREATE TABLE IF NOT EXISTS orders.order_items (
    order_id   UUID NOT NULL REFERENCES orders.orders (order_id) ON DELETE CASCADE,
    line_no    SMALLINT NOT NULL,
    product_id UUID NOT NULL,
    quantity   INTEGER NOT NULL CHECK (quantity > 0),
    unit_price NUMERIC(12, 2) NOT NULL CHECK (unit_price >= 0),
    line_total NUMERIC(12, 2) NOT NULL,
    PRIMARY KEY (order_id, line_no)
);
CREATE INDEX IF NOT EXISTS order_items_product_idx ON orders.order_items (product_id);

-- Append-only audit trail of everything that happened to an order.
CREATE TABLE IF NOT EXISTS orders.order_events (
    event_id   BIGSERIAL PRIMARY KEY,
    order_id   UUID NOT NULL REFERENCES orders.orders (order_id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS order_events_order_idx ON orders.order_events (order_id, created_at);

RESET ROLE;
