# Service topology

Who talks to whom, over what, with which timeouts — the map the future
Trace/Network/Deployment investigation agents will need.

## Runtime map

| Container | Image | Ports (host → container) | Depends on (start order) | Health |
|---|---|---|---|---|
| postgres | postgres:16-alpine | not published (sre-net only) | — | `pg_isready` |
| redis | redis:7-alpine | not published (sre-net only, `requirepass`) | — | `redis-cli ping` → PONG (authenticated) |
| db-migrate | autonomous-sre/db-migrate | — | postgres healthy | one-shot, exit 0 |
| inventory-service | autonomous-sre/inventory-service | 127.0.0.1:8003 → 8000 | db-migrate done, redis | `GET /health` |
| payment-service | autonomous-sre/payment-service | 127.0.0.1:8002 → 8000 | db-migrate done | `GET /health` |
| order-service | autonomous-sre/order-service | 127.0.0.1:8001 → 8000 | inventory + payment healthy, redis | `GET /health` |
| api-gateway | autonomous-sre/api-gateway | 127.0.0.1:8080 → 8000 | order-service healthy | `GET /health` |
| traffic-generator *(profile `traffic`)* | autonomous-sre/traffic | 127.0.0.1:8090 → 8000 (metrics, `/control` when admin enabled) | api-gateway healthy | — |
| incident-simulator *(profile `simulator`)* | autonomous-sre/incident-simulator | 127.0.0.1:8085 → 8000 | api-gateway healthy | order/payment/inventory `/internal/faults`, traffic `/control` (bearer token) |
| seeder *(profile `tools`)* | autonomous-sre/seeder | — | db-migrate done | one-shot |
| tests *(profile `tools`)* | autonomous-sre/tests | — | — | one-shot |
| otel-collector | otel/opentelemetry-collector-contrib:0.128.0 | 127.0.0.1:4317, 127.0.0.1:4318 (8888 internal) | loki, tempo | — |
| prometheus | prom/prometheus:v3.4.1 | 127.0.0.1:9090 → 9090 | — | `/-/healthy` |
| postgres-exporter | prometheuscommunity/postgres-exporter:v0.17.1 | 9187 (internal) | postgres healthy | — |
| loki | grafana/loki:3.5.1 | 127.0.0.1:3100 → 3100 | — | — |
| tempo | grafana/tempo:2.8.1 | 127.0.0.1:3200 → 3200 | prometheus | — |
| grafana | grafana/grafana:12.0.2 | 127.0.0.1:3000 → 3000 | prometheus, loki, tempo | `/api/health` |

All containers share the `sre-net` bridge network and resolve each other by
service name.

## Synchronous dependencies (HTTP)

| Caller → Target | Endpoints used | Timeout | Retries | On failure |
|---|---|---|---|---|
| client → api-gateway | `/api/v1/*` | — | — | — |
| api-gateway → order-service | `/orders*`, `/customers*` | 15 s (checkout) | 2 for GET / keyed POST | 503 `DEPENDENCY_UNAVAILABLE` |
| api-gateway → inventory-service | `/products*` | 5 s | 2 | 503 |
| api-gateway → payment-service | `GET /payments*` | 5 s | 2 | 503 |
| order-service → inventory-service | `POST /reservations` (Idempotency-Key = order id) | 3 s | 2 (connect errors, 502/503/504) | checkout rejected, no order created |
| order-service → payment-service | `POST /payments` (Idempotency-Key = `order:<id>`), `GET /payments?order_id`, `POST /payments/{id}/refund` | 8 s | 2 | order left `PENDING_PAYMENT`, reconciled later |
| payment-service → synthetic-psp | in-process simulation | 3 s | 1 (timeout/error) | payment `FAILED`, reason `provider_timeout` / `provider_error` |
| every service → postgres | asyncpg pool 2–10 | acquire 5 s, statement 15 s | connect retries at start-up only | 503 `DATABASE_UNAVAILABLE` |
| order/inventory → redis | publish / consumer group | 3 s socket | consumer reconnect loop | publish error → 500 (order already committed; reconciler/expiry compensate) |

Readiness (`/ready`) reports each dependency with `critical: true|false`:
downstream services are non-critical for the gateway and order-service (they can
serve reads without them), PostgreSQL and Redis are critical.

## Asynchronous dependencies (Redis Streams)

| Stream | Producer | Event types | Consumer group | Effect |
|---|---|---|---|---|
| `orders.events` | order-service | `order.confirmed` | inventory-service | reservation `COMMITTED`, stock decremented |
| | | `order.payment_failed` | | reservation `RELEASED` |
| | | `order.cancelled` | | reservation `RELEASED` / restocked |
| `orders.events.dlq` | inventory-service consumer | any (after 5 failed deliveries) | — | inspection only |

Message fields: `event_id`, `event_type`, `key` (order id), `producer`,
`occurred_at`, `payload` (JSON), `ctx_traceparent` (W3C context → linked consumer
span).

## Data ownership

| Schema | Owner role | Tables | Read-only access |
|---|---|---|---|
| `orders` | `orders_svc` | customers, orders, order_items, order_events | `sre_readonly` |
| `payments` | `payments_svc` | payments, payment_attempts | `sre_readonly` |
| `inventory` | `inventory_svc` | suppliers, products, reservations, reservation_items, stock_movements | `sre_readonly` |
| `public` | postgres | schema_migrations | `sre_readonly` |

No service reads another service's schema; cross-domain data moves through HTTP
responses (e.g. unit prices come back from the reservation) or events.

## Identity propagation

* `X-Request-ID`: generated by the first hop if absent, echoed in every response,
  forwarded on every outbound call, bound to every log line of the request.
* `traceparent` (W3C): injected by the httpx instrumentation, accepted by the
  FastAPI instrumentation, carried inside Redis messages. `trace_id` / `span_id`
  are added to log lines automatically.
* `Idempotency-Key`: honoured by `POST /orders` and `POST /payments` (replays
  return `200` with the original resource).

## Service graph as seen by Tempo

`traces_service_graph_request_total{client, server}` currently has the edges
`user → api-gateway`, `api-gateway → order-service|inventory-service|payment-service`,
`order-service → inventory-service|payment-service|redis|ecommerce`,
`payment-service → synthetic-psp|ecommerce`, `inventory-service → redis|ecommerce`
(`ecommerce` is the PostgreSQL database as a peer).
