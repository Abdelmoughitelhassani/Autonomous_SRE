# Architecture — System Under Observation (Phase 1)

This document describes the *System Under Observation* (SUO) of the Autonomous SRE
project: a small, production-shaped e-commerce platform whose only job is to be
realistically observable and, later, realistically breakable. It corresponds to
phases 1 and 2 of the project roadmap (sandbox + observability); nothing agentic
lives here.

The specification's separation into three planes is respected:

| Plane | Contents | Status |
|---|---|---|
| System Under Observation | api-gateway, order/payment/inventory services, PostgreSQL, Redis, traffic generator | **this repository, Phase 1** |
| Observability & Evaluation | OTel Collector, Prometheus, Loki, Tempo, Grafana | **this repository, Phase 1** |
| Agentic Control Plane | orchestrator, agents, tools, policies, state store | later phases |

```mermaid
flowchart TB
    subgraph clients["Traffic"]
        TG["traffic-generator<br/>(virtual users, scenarios)"]
        Human["Developer / future agents"]
    end

    subgraph suo["System Under Observation (docker compose)"]
        GW["api-gateway<br/>FastAPI BFF · :8080"]
        subgraph services["Domain services"]
            ORD["order-service<br/>customers · orders · checkout saga"]
            PAY["payment-service<br/>payments · synthetic PSP"]
            INV["inventory-service<br/>catalogue · stock · reservations"]
        end
        PG[("PostgreSQL 16<br/>schemas: orders · payments · inventory")]
        RD[("Redis 7<br/>stream orders.events")]
        PSP{{"synthetic-psp<br/>(simulated external provider)"}}
    end

    subgraph obs["Observability plane"]
        OTEL["OpenTelemetry Collectors<br/>otel-collector: traces · logs<br/>otel-collector-docker: docker stats"]
        PROM["Prometheus<br/>metrics · rules · alerts"]
        LOKI["Loki<br/>logs"]
        TEMPO["Tempo<br/>traces · service graph"]
        PGX["postgres_exporter"]
        GRAF["Grafana<br/>7 dashboards"]
    end

    TG -->|HTTP| GW
    Human -->|HTTP| GW
    GW -->|reserve / orders| ORD
    GW -->|catalogue| INV
    GW -->|read payments| PAY
    ORD -->|POST /reservations| INV
    ORD -->|POST /payments| PAY
    PAY -->|authorize| PSP
    ORD -->|order.confirmed<br/>order.cancelled<br/>order.payment_failed| RD
    RD -->|consumer group| INV
    ORD --- PG
    PAY --- PG
    INV --- PG

    GW & ORD & PAY & INV -.->|OTLP traces| OTEL
    GW & ORD & PAY & INV -.->|/metrics scrape| PROM
    PG -.-> PGX -.-> PROM
    OTEL -.->|docker fluentd driver logs| LOKI
    OTEL -.-> TEMPO
    OTEL -.->|container metrics| PROM
    TEMPO -.->|service graph + span metrics<br/>remote_write| PROM
    PROM & LOKI & TEMPO --> GRAF
```

(Rendered source: [`diagrams/architecture.mmd`](diagrams/architecture.mmd).)

## 1. Design principles

* **Facts, not opinions.** The SUO produces metrics, logs and traces through
  standard, agent-agnostic mechanisms (Prometheus scrape, OTLP, docker logs). The
  future agents consume them through query APIs (PromQL, LogQL, TraceQL, SQL
  read-only); the SUO never depends on them.
* **Production-shaped, laptop-sized.** Every component is configured the way a
  small production deployment would be (least-privilege DB roles, migrations,
  idempotent endpoints, timeouts, retries, graceful shutdown, health checks),
  while the whole stack stays under ~2.7 GB of RAM.
* **Realistic behaviour beats CRUD.** The checkout is a synchronous saga across
  three services plus an external (simulated) payment provider, with asynchronous
  event-driven consistency for stock. Failures that happen in real shops (declines,
  provider timeouts, insufficient stock, cancellations, retries) happen here at
  realistic rates.
* **Breakable by design, unbroken by default.** Every service exposes fault-injection
  *hook points* and a disabled admin surface. Phase 2 puts real, reversible fault
  primitives behind those hooks and an Incident Simulator on top
  ([`incident-simulator.md`](incident-simulator.md)); nothing is injected unless
  `make sim-up` was run and a scenario was started.

## 2. Components

### 2.1 api-gateway (FastAPI, port 8080)

The public edge / backend-for-frontend. Explicit typed routes are forwarded to the
owning service; nothing else is reachable. Responsibilities: request id
generation/propagation (`X-Request-ID`), W3C trace propagation, per-dependency
timeouts, retries for idempotent calls, and one composed endpoint
(`GET /api/v1/orders/{id}/summary`) that fans out to two services in parallel.

Why a FastAPI gateway rather than Nginx/Traefik: it is instrumented exactly like the
other services (same logs, metrics, traces) and is a controllable fault-injection
point. A real reverse proxy would add a heterogeneous component with little
observability value at this scale.

### 2.2 order-service (port 8001)

Owns `orders.customers`, `orders.orders`, `orders.order_items`, `orders.order_events`.
Implements the checkout saga (see §3), cancellations (with refunds), and three
background jobs:

* **reconciler** — orders left `PENDING_PAYMENT` because payment-service was
  unreachable are re-checked against payment-service and settled, or abandoned
  after the reservation TTL (`order.cancelled` → stock released);
* **fulfilment** — `CONFIRMED → SHIPPED → DELIVERED` after configurable delays
  (`SKIP LOCKED` batches: realistic background write load);
* **gauges** — orders by status over 24h, pending orders.

### 2.3 payment-service (port 8002)

Owns `payments.payments` and `payments.payment_attempts`. `POST /payments` is
idempotent (`Idempotency-Key`, unique in DB) and calls a **synthetic PSP**:
log-normal latency (median 120 ms), method-dependent decline rates (~2–4 %),
0.4 % timeouts, 0.3 % provider errors, one retry on timeout/error. Every provider
call is a `psp.authorize` span, so traces show time spent in the "external"
dependency. All provider characteristics are environment variables, which is how
the Incident Simulator will later degrade the dependency without code changes.

### 2.4 inventory-service (port 8003)

Owns `inventory.products`, `suppliers`, `reservations`, `reservation_items`,
`stock_movements` (a ledger). Stock model: `available = stock_on_hand -
stock_reserved`. Reservations are taken with row locks in a stable order (no
deadlocks), are idempotent per `order_id`, expire after 15 minutes (sweeper), and
are committed/released by the **event consumer** (`order.confirmed`,
`order.payment_failed`, `order.cancelled`). Cancelling a confirmed order restocks.

### 2.5 PostgreSQL 16

One instance, one database, **one schema per service** with a dedicated
least-privilege role (`orders_svc`, `payments_svc`, `inventory_svc`) and a
read-only role (`sre_readonly`, `pg_monitor`) used by postgres_exporter today and by
the Database Investigation agent later. `pg_stat_statements` is enabled, slow
queries (> 500 ms) and lock waits are logged, `statement_timeout`,
`lock_timeout` and `idle_in_transaction_session_timeout` are set.
`max_connections = 100` is deliberately modest so pool exhaustion is observable.
Migrations are plain SQL files applied by a one-shot container with checksums.

### 2.6 Redis 7 (Streams)

`orders.events` is a Redis Stream consumed by the `inventory-service` consumer
group (at-least-once, `XACK`, `XAUTOCLAIM` of stale deliveries, dead-letter stream
after 5 attempts). Trace context travels in the message so the consumer span is
linked to the originating request. Redis was chosen over RabbitMQ/Kafka because it
costs ~15 MB, gives real queue metrics (lag, pending), enables a family of future
incidents (consumer stall, broker down, poison message) and will be reused as the
control-plane task queue in Phase 4.

### 2.7 traffic-generator

Virtual users running weighted journeys (browse 45 %, product detail 15 %,
checkout 15 %, order tracking 15 %, customer history 6 %, cancellation 4 %) with
think times, against the gateway only. Scenarios shape the rate: `steady`,
`ramp-spike`, `daily`, `burst`. It discovers ids through the API (never the DB) and
exposes client-side metrics (`traffic_*`) so "what users see" can be compared with
"what services report".

## 3. The checkout saga

```mermaid
sequenceDiagram
    autonumber
    participant U as Client / traffic-generator
    participant GW as api-gateway
    participant ORD as order-service
    participant INV as inventory-service
    participant PAY as payment-service
    participant PSP as synthetic-psp
    participant PG as PostgreSQL
    participant RD as Redis Streams

    U->>GW: POST /api/v1/orders (Idempotency-Key, X-Request-ID)
    GW->>ORD: POST /orders (traceparent, X-Request-ID)
    ORD->>PG: SELECT customer
    ORD->>INV: POST /reservations {order_id, items}
    INV->>PG: SELECT products FOR UPDATE · INSERT reservation · UPDATE stock_reserved
    INV-->>ORD: 201 reservation (unit prices, total)
    ORD->>PG: INSERT order (PENDING_PAYMENT) + items + event
    ORD->>PAY: POST /payments (Idempotency-Key = order:<id>)
    PAY->>PG: INSERT payment (PENDING)
    PAY->>PSP: authorize (log-normal latency, ~4% declines, rare timeouts)
    PSP-->>PAY: approved | declined | timeout
    PAY->>PG: INSERT attempt · UPDATE payment (CAPTURED | DECLINED | FAILED)
    PAY-->>ORD: 201 payment
    alt payment CAPTURED
        ORD->>PG: UPDATE order CONFIRMED / PAID
        ORD->>RD: XADD order.confirmed (trace context)
    else DECLINED / FAILED
        ORD->>PG: UPDATE order PAYMENT_FAILED
        ORD->>RD: XADD order.payment_failed
    end
    ORD-->>GW: 201 order
    GW-->>U: 201 order (X-Request-ID)
    RD-->>INV: XREADGROUP (consumer group inventory-service)
    INV->>PG: reservation COMMITTED (stock_on_hand -= qty) or RELEASED
    INV->>RD: XACK
```

Source: [`diagrams/request-flow.mmd`](diagrams/request-flow.mmd).

Outcomes and their signals:

| Situation | Order status | HTTP | Event | Stock |
|---|---|---|---|---|
| payment captured | `CONFIRMED / PAID` | 201 | `order.confirmed` | committed |
| provider declined / failed | `PAYMENT_FAILED / DECLINED` | 201 | `order.payment_failed` | released |
| insufficient stock | *(no order)* | 409 `INSUFFICIENT_STOCK` | — | — |
| unknown product / customer | *(no order)* | 404 | — | — |
| payment-service unreachable | `PENDING_PAYMENT` (reconciled later) | 503 `DEPENDENCY_UNAVAILABLE` | — | held until settled or TTL |
| inventory unreachable | *(no order)* | 503 | — | — |
| cancellation of a confirmed order | `CANCELLED / REFUNDED` | 200 | `order.cancelled` | restocked |

Consistency choices: the critical path is synchronous (the customer needs an
answer), stock finalisation is asynchronous (eventual consistency), and every
mutation is idempotent (`Idempotency-Key` on orders and payments, `order_id`
uniqueness on reservations, state-machine guards on transitions). Events are
published after commit without an outbox table; a crash between commit and publish
would leave a reservation to expire — an accepted, documented limitation that is
itself a plausible incident scenario.

## 4. Shared runtime library (`sandbox/common/sre_common`)

Every service is assembled by `create_app()`:

| Module | Provides |
|---|---|
| `config` | `BaseServiceSettings` (env-driven; secrets redacted in start-up logs) |
| `logging` | structlog JSON to stdout, stdlib/uvicorn routed through it, trace/span ids injected |
| `metrics` | Prometheus metric definitions with low-cardinality label conventions |
| `tracing` | OTel SDK + FastAPI/httpx/asyncpg/redis instrumentation, OTLP export |
| `middleware` | request id, access log, RED metrics with route *templates*, inbound fault hook |
| `health` | `/health` (liveness) and `/ready` (dependency checks) + background readiness probe |
| `db` | asyncpg pool wrapper: logical operation names, timing, pool gauges, acquire timeouts |
| `http_client` | outbound client: timeouts, bounded retries for safe calls, request id propagation, per-target metrics |
| `events` | Redis Streams publisher/consumer with trace links, redelivery and DLQ |
| `faults` | `FaultRegistry`, hook points, fault primitives with validated parameters and lifecycle, `/internal/faults` admin API (disabled by default) |
| `errors` | `AppError` hierarchy → consistent `{"error": {code, message, details, request_id}}` |

## 5. Observability plane

```mermaid
flowchart LR
    subgraph app["Each service (sre_common)"]
        MW["Request middleware<br/>request_id · RED metrics · access log"]
        OT["OpenTelemetry SDK<br/>FastAPI · httpx · asyncpg · redis"]
        LG["structlog JSON → stdout<br/>timestamp · level · service · event<br/>request_id · trace_id · span_id"]
        PM["prometheus_client /metrics<br/>http_* · db_* · events_* · business"]
    end

    DOCKER["Docker fluentd log driver<br/>(label: compose service)"]
    SOCK["Docker socket"] --> DSP["docker-socket-proxy<br/>GET list · inspect · stats · events<br/>answers without Env / labels / commands"]

    OT -->|OTLP gRPC :4317| COL
    LG --> DOCKER -->|fluentforward receiver| COL
    DSP -->|docker_stats receiver<br/>internal network docker-api| CDOCK

    subgraph COL["otel-collector (logs + traces)"]
        direction TB
        P1["traces pipeline"]
        P2["logs pipeline<br/>JSON merge (insert) · severity · trace_id<br/>service identity from the Docker label only"]
    end

    subgraph CDOCK["otel-collector-docker (container metrics)"]
        P3["metrics pipeline"]
    end

    P1 -->|OTLP| TEMPO["Tempo<br/>TraceQL · metrics-generator"]
    P2 -->|OTLP /otlp| LOKI["Loki<br/>labels: service_name, level<br/>metadata: event, request_id, trace_id"]
    P3 -->|:8889| PROM["Prometheus<br/>scrape 10s · recording rules · alert rules"]
    PM -->|scrape| PROM
    PGX["postgres_exporter<br/>connections · stat_statements · locks"] --> PROM
    TEMPO -->|service graph + span metrics| PROM

    PROM --> GRAF["Grafana"]
    LOKI --> GRAF
    TEMPO --> GRAF
    GRAF -.->|logs ↔ traces ↔ metrics correlation| GRAF
```

Source: [`diagrams/observability.mmd`](diagrams/observability.mmd).

### 5.1 Metrics (Prometheus)

Scraped every 10 s directly from each service's `/metrics` (no collector in the
path), from postgres_exporter, from `otel-collector-docker` (docker stats; job `docker`, whose
`instance` keeps its former value `otel-collector:8889`) and from both collectors' own
telemetry. Retention 7 days / 2 GB.

Application metric families (all carry `service`):

| Family | Metrics |
|---|---|
| Inbound HTTP (RED) | `http_requests_total{method,route,status_code}`, `http_request_duration_seconds`, `http_requests_in_progress`, `http_request_errors_total{error_type}` |
| Outbound HTTP | `http_client_requests_total{target,method,status_code}`, `http_client_request_duration_seconds`, `http_client_retries_total`, `http_client_errors_total` |
| Database | `db_query_duration_seconds{operation}`, `db_queries_total{operation,status}`, `db_pool_connections{state}`, `db_pool_acquire_duration_seconds`, `db_pool_acquire_timeouts_total` |
| Events | `events_published_total`, `events_consumed_total{status}`, `event_processing_duration_seconds`, `event_consumer_lag`, `event_consumer_pending` |
| Health | `service_ready`, `service_dependency_up{dependency}`, `service_info{version}`, `service_start_time_seconds`, `fault_injection_active{fault}` |
| Business (order) | `checkouts_total`, `orders_total{status}`, `orders_rejected_total{reason}`, `order_value_total`, `order_amount`, `order_items_per_order`, `checkout_duration_seconds{outcome}`, `orders_pending_payment`, `orders_by_status_24h`, `order_cancellations_total` |
| Business (payment) | `payments_total{status,payment_method}`, `payment_failures_total{reason}`, `payment_amount_total{status}`, `payment_refunds_total`, `payment_provider_requests_total{outcome}`, `payment_provider_request_duration_seconds` |
| Business (inventory) | `inventory_reservations_total{outcome}`, `inventory_reserved_units`, `inventory_low_stock_products`, `inventory_out_of_stock_products` |

Recording rules pre-compute SLIs (`service:http_error_ratio:rate1m`,
`service:http_latency_p95:rate1m`, `business:orders_per_minute`, ...) and alert
rules define what "abnormal" means (`HighErrorRate`, `HighLatencyP95`,
`DbPoolSaturated`, `PostgresConnectionsHigh`, `PaymentSuccessRateLow`,
`EventConsumerLagging`, `ContainerRestarting`, `ServiceDown`). Nothing fires on a
healthy platform; the Monitoring Agent (A01) will read them from the Prometheus
alerts API.

### 5.2 Logs (Loki)

Services write one JSON object per line to stdout. Docker's `fluentd` log driver
pushes each line, with the compose service name, to the collector's `fluentforward`
receiver (127.0.0.1:24224); the collector parses the application JSON (severity,
timestamp, `trace_id`/`span_id`) and ships to Loki's native OTLP endpoint. The
collector has no access to `/var/lib/docker` nor to the Docker socket: container
metrics are collected by a second collector, `otel-collector-docker` (since 2026-11-28: a
proxy outage at start-up no longer stops logs and traces), through `docker-socket-proxy` (GET list/inspect/stats/events only,
answers without `Env`). Until 2026-11-28 a `filelog` receiver tailed the json-file
logs; the Loki record shape is unchanged (docs/cloud-security.md). Loki index labels: `service_name`, `service_namespace`,
`deployment_environment`; structured metadata: `level`, `event`, `request_id`,
`trace_id`, `span_id`, `service_version`. Non-JSON logs (PostgreSQL, Redis,
Grafana...) are ingested as-is. Retention 7 days.

Typical queries:

```logql
{service_name="order-service"} | level="ERROR"
{service_name=~".+"} | json | request_id="<id>"
{service_name="postgres"} |~ "duration:"
```

### 5.3 Traces (Tempo)

OTLP/gRPC from services → collector → Tempo (local storage, 48 h). One trace per
request across gateway → services → PostgreSQL (statements as `db.statement`) →
PSP (`psp.authorize`) → Redis publish → linked consumer span. Tempo's
metrics-generator derives the **service graph** and **span metrics** and
remote-writes them to Prometheus (`traces_service_graph_*`, `traces_spanmetrics_*`),
which power the Distributed System dashboard and Grafana's service map.

### 5.4 Grafana

Datasources are provisioned with cross-signal links (log line → trace, trace →
logs filtered by service and trace id, trace → request rate/latency metrics,
service map). Seven dashboards are generated from
`observability/grafana/build_dashboards.py` and committed as JSON:

| Dashboard | Answers |
|---|---|
| Platform Overview | Is the platform healthy right now? (golden signals, KPIs, dependencies, recent errors) |
| Service Detail | What is wrong with *this* service? (RED per route, heatmap, dependencies, pool, events, runtime, logs) |
| Business KPIs | Are customers able to buy? (orders, checkout outcomes, payments, failures by reason, revenue, stock) |
| Database | Is PostgreSQL the bottleneck? (connections, pools, throughput, slow statements, locks, slow-query logs) |
| Infrastructure | Are containers starving? (CPU/memory/network/restarts per container, telemetry pipeline health) |
| Distributed System | Where does latency/error propagate? (service map, edge latency, span metrics, trace search) |
| Logs Explorer | What happened? (volume by service/level, top events, search, slow requests) |

## 6. Incident readiness → Incident Simulator (Phase 2)

Phase 2 implements the scenarios below on top of the Phase 1 preparation; see
[`incident-simulator.md`](incident-simulator.md) for the primitives, the scenario
model, each scenario's ground truth and the safety rules.

| Scenario | What Phase 1 already provided | Phase 2 |
|---|---|---|
| DB connection exhaustion | `DB_POOL_MAX` per service, `max_connections=100`, pool gauges + acquire-timeout counter, `DbPoolSaturated` / `PostgresConnectionsHigh` alerts | `db_pool_exhaustion` scenario (`db_pool_exhaustion` primitive holds pooled connections busy) |
| Slow SQL query | logical `operation` labels, `pg_stat_statements`, slow-query logs, `before_db` hook | `db_slow_queries` scenario (`pg_sleep` on the same connection) |
| CPU saturation | container CPU metrics, `process_cpu_seconds_total` | `cpu_saturation` scenario (`cpu_burn` threads) |
| Memory leak | container memory limits (OOM observable), `container_memory_percent_ratio` | not implemented (collapses into a crash inside 256 MB) |
| Network latency / timeouts | per-target outbound latency & error metrics, explicit timeouts, `outbound` hook | `network_latency` scenario (`dependency_timeout` with deadline enforcement) |
| Service crash | Docker healthchecks + `restart: unless-stopped`, `container_restarts_total`, `ServiceDown` alert | `service_crash_loop` scenario (`process_crash`, re-triggered by the simulator) |
| Payment dependency failure | `PROVIDER_*` settings, `psp.authorize` spans | `payment_provider_outage` scenario (`payment_provider_degraded` runtime override) |
| Inventory degradation | reservation TTL, consumer lag/pending gauges, DLQ stream, `consumer` hook | `inventory_latency` scenario (`latency` primitive); `consumer_stall` primitive available |
| Traffic spike | `ramp-spike` / `burst` scenarios, `--rps`, `TRAFFIC_MAX_CONCURRENCY` | `traffic_spike` scenario (traffic generator `/control/load`) |
| Bad deployment, configuration error, broker/DB outage | `SERVICE_VERSION`, redacted config log, docker-level control | not implemented (needs docker-level control the simulator deliberately lacks) |

The original readiness table follows for reference.

| Future scenario | What Phase 1 already provides |
|---|---|
| DB connection exhaustion | `DB_POOL_MAX` per service, `max_connections=100`, pool gauges + acquire-timeout counter, `DbPoolSaturated` / `PostgresConnectionsHigh` alerts, `db_pool_shrink` fault name |
| Slow SQL query | logical `operation` labels, `pg_stat_statements`, slow-query logs, `db_slow_query` fault hook before every query |
| Memory leak / CPU saturation | container memory limits (OOM observable), `container_memory_percent_ratio`, `process_resident_memory_bytes`, `memory_leak` / `cpu_burn` hook names |
| Network latency / timeouts | per-target outbound latency & error metrics, explicit timeouts, `dependency_timeout` hook |
| Service crash | Docker healthchecks + `restart: unless-stopped`, `container_restarts_total`, `ServiceDown` alert |
| Bad deployment | `SERVICE_VERSION` build arg → `service_info{version}` + `service.version` resource attribute in traces/logs |
| Configuration error | every knob is an env var; wrong values are visible in the redacted start-up config log |
| Payment dependency failure | `PAYMENT_PROVIDER_*` env vars (timeout/error/decline rates, latency), `psp.authorize` spans |
| Inventory degradation | reservation TTL, consumer lag/pending gauges, DLQ stream |
| Cascading failure | saga + retries + reconciler make propagation paths real; service graph shows them |
| Traffic spike | `ramp-spike` / `burst` scenarios, `--rps`, `TRAFFIC_MAX_CONCURRENCY` |

The `FaultRegistry` exposes four hook points (`inbound`, `before_db`, `outbound`,
`consumer`) called by the middleware, the DB wrapper, the HTTP client and the
event consumer. Phase 2 registers the handlers (plus stateful faults with a
lifecycle) and the Incident Simulator drives them through `/internal/faults`
(bearer token, `INTERNAL_ADMIN_ENABLED=true`). `/internal/*` is excluded from RED
metrics, access logs and traces so the control plane never shows up in the
signals it perturbs.

## 7. Sizing

Measured on a 4-vCPU / 8 GB Docker Desktop (WSL2) laptop:

| Component | Memory limit | Typical use |
|---|---|---|
| 4 Python services | 256 MB each | 65–80 MB each |
| PostgreSQL | 512 MB | ~120 MB |
| Redis | 192 MB | ~10 MB |
| Prometheus | 512 MB | ~100 MB |
| Loki | 384 MB | ~150 MB |
| Tempo | 768 MB | ~350 MB |
| OTel Collector | 256 MB | ~120 MB |
| Grafana | 384 MB | ~130 MB |
| postgres_exporter | 64 MB | ~7 MB |

At the default 6 requests/s baseline the gateway serves p50 ≈ 60 ms and p95 ≈
0.7 s (checkouts dominate the tail). The `ramp-spike` scenario (3.5×) is enough to
show latency growth and queueing on this hardware; on a faster machine raise
`TRAFFIC_RPS`.
