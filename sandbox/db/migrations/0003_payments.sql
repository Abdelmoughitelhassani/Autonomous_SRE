SET ROLE payments_svc;

CREATE TABLE IF NOT EXISTS payments.payments (
    payment_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    order_id        UUID NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    amount          NUMERIC(12, 2) NOT NULL CHECK (amount >= 0),
    currency        CHAR(3) NOT NULL DEFAULT 'EUR',
    payment_method  TEXT NOT NULL CHECK (payment_method IN ('card', 'paypal', 'bank_transfer', 'wallet')),
    status          TEXT NOT NULL CHECK (status IN ('PENDING', 'CAPTURED', 'DECLINED', 'FAILED', 'REFUNDED')),
    provider        TEXT NOT NULL DEFAULT 'synthetic-psp',
    provider_ref    TEXT,
    failure_reason  TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS payments_order_idx   ON payments.payments (order_id);
CREATE INDEX IF NOT EXISTS payments_created_idx ON payments.payments (created_at);
CREATE INDEX IF NOT EXISTS payments_status_idx  ON payments.payments (status, created_at);

-- Every call to the (simulated) payment provider, including retries.
CREATE TABLE IF NOT EXISTS payments.payment_attempts (
    attempt_id          BIGSERIAL PRIMARY KEY,
    payment_id          UUID NOT NULL REFERENCES payments.payments (payment_id) ON DELETE CASCADE,
    attempt_no          SMALLINT NOT NULL,
    outcome             TEXT NOT NULL,   -- approved | declined | timeout | error
    provider_latency_ms INTEGER NOT NULL,
    provider_response   JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS payment_attempts_payment_idx ON payments.payment_attempts (payment_id);

RESET ROLE;
