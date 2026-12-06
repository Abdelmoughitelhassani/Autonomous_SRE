# Project Walkthrough — Phase 1: the System Under Observation

> A learning reference for the Autonomous SRE repository as it exists after the
> Phase 1 commit. Everything below was derived from reading the actual files;
> every claim points at a path so you can verify it yourself. Nothing agentic,
> no incident simulator and no remediation exists in the code base yet — this
> document only describes what is there.

## Table of contents

1. [Global architecture](#1-global-architecture)
2. [Repository structure](#2-repository-structure)
3. [File-by-file explanation](#3-file-by-file-explanation)
4. [Shared library `sre_common`](#4-shared-library-sre_common)
5. [API Gateway](#5-api-gateway)
6. [Order Service](#6-order-service)
7. [Payment Service](#7-payment-service)
8. [Inventory Service](#8-inventory-service)
9. [PostgreSQL](#9-postgresql)
10. [Redis Streams](#10-redis-streams)
11. [Synthetic data](#11-synthetic-data)
12. [Traffic generator](#12-traffic-generator)
13. [Observability](#13-observability)
14. [Docker / Docker Compose](#14-docker--docker-compose)
15. [Configuration](#15-configuration)
16. [FaultRegistry](#16-faultregistry)
17. [Tests](#17-tests)
18. [CI](#18-ci)
19. [Execution walkthrough](#19-execution-walkthrough)
20. [Example incident observation](#20-example-incident-observation)
21. [Current limitations](#21-current-limitations)
22. [Knowledge checklist](#22-knowledge-checklist)

---

## 1. Global architecture

### 1.1 Purpose of the project

The Autonomous SRE project aims to build a multi-agent system that detects,
investigates and remediates production incidents. Agents are useless without a
realistic system to break, so the roadmap starts with a **System Under
Observation (SUO)**: a small but production-shaped e-commerce platform that
produces real metrics, logs and traces through standard mechanisms.

Phase 1 delivers exactly that SUO plus its observability plane. The specification
in `docs/spec/Autonomous_SRE_Incident_Response_Specification.pdf` separates three
planes; only the first two exist in this repository:

| Plane | Contents | Where it lives |
|---|---|---|
| System Under Observation | api-gateway, order/payment/inventory services, PostgreSQL, Redis Streams, seeder, traffic generator | `sandbox/` |
| Observability & Evaluation | OpenTelemetry Collector, Prometheus, Loki, Tempo, Grafana, postgres_exporter | `observability/` |
| Agentic Control Plane | orchestrator, agents, tools, policies | **not in this repository yet** |

### 1.2 What Phase 1 contains

* Four FastAPI services assembled from one shared runtime library (`sandbox/common/sre_common`).
* One PostgreSQL 16 instance with one schema and one least-privilege role per service, plain-SQL migrations and a checksum-verifying migration runner.
* Redis 7 Streams as the asynchronous event bus between order-service and inventory-service (consumer group, `XACK`, `XAUTOCLAIM`, dead-letter stream).
* A deterministic synthetic dataset generator (`sandbox/seed/`) and a scenario-driven traffic generator (`sandbox/traffic/`).
* A full telemetry pipeline: Prometheus scrapes, OTLP traces to Tempo, Docker JSON logs to Loki through the OTel Collector, container stats through the same collector, seven generated Grafana dashboards with cross-signal links.
* Health (`/health`) and readiness (`/ready`) endpoints on every service, wired into Docker health checks and Prometheus gauges.
* Unit, integration and smoke tests, and a GitHub Actions workflow that runs all three.
* A `FaultRegistry` with four hook points already called by the runtime, kept inert (no fault handlers) until the Incident Simulator phase.

### 1.3 Component map

```mermaid
flowchart TB
    subgraph clients["Traffic"]
        TG["traffic-generator<br/>sandbox/traffic/traffic_generator.py"]
        Human["Developer (curl, /docs)"]
    end

    subgraph suo["System Under Observation — docker network sre-net"]
        GW["api-gateway :8080<br/>sandbox/api_gateway"]
        ORD["order-service :8001<br/>sandbox/order_service"]
        PAY["payment-service :8002<br/>sandbox/payment_service"]
        INV["inventory-service :8003<br/>sandbox/inventory_service"]
        PSP{{"synthetic PSP<br/>in-process, payment_service/app/provider.py"}}
        PG[("PostgreSQL 16<br/>schemas orders · payments · inventory")]
        RD[("Redis 7<br/>stream orders.events<br/>group inventory-service")]
    end

    subgraph obs["Observability plane"]
        OTEL["otel-collector (logs + traces)<br/>observability/otel/collector.yaml"]
        OTELD["otel-collector-docker (docker stats)<br/>observability/otel/collector-docker.yaml"]
        DSP["docker-socket-proxy (read-only Docker API)"]
        PROM["Prometheus :9090"]
        LOKI["Loki :3100"]
        TEMPO["Tempo :3200"]
        PGX["postgres-exporter :9187"]
        GRAF["Grafana :3000<br/>7 dashboards"]
    end

    TG -->|HTTP /api/v1| GW
    Human -->|HTTP /api/v1| GW
    GW -->|/orders /customers| ORD
    GW -->|/products| INV
    GW -->|GET /payments| PAY
    ORD -->|POST /reservations| INV
    ORD -->|POST /payments, refund, GET| PAY
    PAY --> PSP
    ORD -->|XADD order.*| RD
    RD -->|XREADGROUP| INV
    ORD --- PG
    PAY --- PG
    INV --- PG

    GW & ORD & PAY & INV -.->|OTLP gRPC :4317| OTEL
    GW & ORD & PAY & INV -.->|scrape /metrics 10s| PROM
    PG -.-> PGX -.-> PROM
    OTEL -.->|fluentd driver logs, fluentforward| LOKI
    OTEL -.->|traces| TEMPO
    DSP -.->|GET list/inspect/stats/events| OTELD
    OTELD -.->|docker_stats :8889| PROM
    TEMPO -.->|remote_write service graph + span metrics| PROM
    PROM & LOKI & TEMPO --> GRAF
```

### 1.4 How the components interact

| Interaction | Protocol | Defined in | Notes |
|---|---|---|---|
| Client → api-gateway | HTTP `/api/v1/*` | `sandbox/api_gateway/app/main.py` | Only explicitly declared routes are forwarded. |
| api-gateway → order-service | HTTP, 15 s timeout | `Settings.order_timeout_s` in the gateway | Checkout is the slowest call (reservation + payment). |
| api-gateway → inventory-service / payment-service | HTTP, 5 s timeout | same file | Catalogue reads and payment reads. |
| order-service → inventory-service | `POST /reservations`, 3 s | `sandbox/order_service/app/settings.py` | Synchronous stock reservation; prices come back from inventory. |
| order-service → payment-service | `POST /payments`, 8 s; `GET /payments`; `POST /payments/{id}/refund` | same | Idempotency key `order:<order_id>`. |
| payment-service → PSP | in-process coroutine | `sandbox/payment_service/app/provider.py` | Simulated latency/declines/timeouts; each call is a `psp.authorize` span. |
| order-service → Redis | `XADD orders.events` | `sre_common/events.py::EventBus.publish` | After the order row is committed. |
| Redis → inventory-service | `XREADGROUP` group `inventory-service` | `sre_common/events.py::EventConsumer` | Commits/releases reservations; at-least-once. |
| every service → PostgreSQL | asyncpg pool 2–10 | `sre_common/db.py` | One schema per service, `search_path` set per connection. |
| services → OTel Collector | OTLP/gRPC | `sre_common/tracing.py` | Traces only; metrics are scraped, logs go through Docker. |
| Prometheus → services | HTTP scrape `/metrics` | `observability/prometheus/prometheus.yml` | Every 10 s. |
| Collector → Loki | OTLP/HTTP `/otlp` | `observability/otel/collector.yaml` | Log lines parsed from `/var/lib/docker/containers/*/*-json.log`. |
| Collector → Tempo | OTLP/gRPC | same | Tempo's metrics-generator remote-writes to Prometheus. |
| Grafana → Prometheus/Loki/Tempo | datasource proxies | `observability/grafana/provisioning/datasources/datasources.yaml` | Logs↔traces↔metrics links provisioned. |

### 1.5 Complete request/data flow for a realistic order

The following sequence is what happens when the traffic generator (or you) posts
an order. Each numbered step maps to code you can read.

```mermaid
sequenceDiagram
    autonumber
    participant U as Client
    participant GW as api-gateway
    participant ORD as order-service
    participant INV as inventory-service
    participant PAY as payment-service
    participant PSP as synthetic PSP
    participant PG as PostgreSQL
    participant RD as Redis Streams

    U->>GW: POST /api/v1/orders (Idempotency-Key, optional X-Request-ID / traceparent)
    Note over GW: RequestContextMiddleware binds request_id; FastAPI OTel creates the root server span
    GW->>ORD: POST /orders (X-Request-ID forwarded, traceparent injected by httpx instrumentation)
    ORD->>PG: SELECT orders WHERE idempotency_key (replay check)
    ORD->>PG: SELECT customers WHERE customer_id
    ORD->>INV: POST /reservations {order_id, items} (Idempotency-Key = order_id, 3 s)
    INV->>PG: BEGIN; SELECT products ... ORDER BY product_id FOR UPDATE
    INV->>PG: INSERT reservations, reservation_items; UPDATE products.stock_reserved; INSERT stock_movements('reserve'); COMMIT
    INV-->>ORD: 201 {reservation_id, items with unit_price, total_amount}
    ORD->>PG: BEGIN; INSERT orders (PENDING_PAYMENT); INSERT order_items; INSERT order_events('order_created'); COMMIT
    ORD->>PAY: POST /payments {order_id, amount, currency, method} (Idempotency-Key = order:<id>, 8 s)
    PAY->>PG: INSERT payments (PENDING) ON CONFLICT (idempotency_key) DO NOTHING
    PAY->>PSP: authorize() — span psp.authorize
    PSP-->>PAY: approved | declined | timeout | error (retry once on timeout/error)
    PAY->>PG: INSERT payment_attempts (per attempt); UPDATE payments SET status
    PAY-->>ORD: 201 {payment_id, status CAPTURED|DECLINED|FAILED}
    ORD->>PG: UPDATE orders SET status=CONFIRMED/PAYMENT_FAILED WHERE status='PENDING_PAYMENT'; INSERT order_events
    ORD->>RD: XADD orders.events {event_type: order.confirmed | order.payment_failed, ctx_traceparent}
    ORD-->>GW: 201 Order
    GW-->>U: 201 Order (+ X-Request-ID header)
    RD-->>INV: XREADGROUP (group inventory-service)
    INV->>PG: BEGIN; SELECT reservations WHERE order_id FOR UPDATE; UPDATE products (commit or release); INSERT stock_movements; UPDATE reservations; COMMIT
    INV->>RD: XACK
```

What each signal records for this one request:

* **Metrics** (`/metrics` on every service): `http_requests_total{route="/api/v1/orders"}` on the gateway, `http_client_request_duration_seconds{target="order-service"}`, `checkouts_total`, `orders_total{status}`, `checkout_duration_seconds{outcome}`, `payments_total{status,payment_method}`, `payment_provider_request_duration_seconds`, `inventory_reservations_total{outcome}`, `events_published_total`, `events_consumed_total`, `db_query_duration_seconds{operation}` on all three domain services.
* **Logs** (stdout → Loki): `http_request` access lines on each hop, `checkout_started`, `reservation_created`, `payment_started`, `payment_captured`/`payment_failed`, `order_confirmed`/`order_payment_failed`, `event_published`, `checkout_completed`, `event_consumed`, `reservation_committed`. Every line carries the same `request_id` and `trace_id`.
* **Trace** (Tempo): one trace containing the gateway server span, the httpx client span, the order-service server span, asyncpg spans with SQL statements, the inventory and payment server spans, `psp.authorize`, the `orders.events publish` producer span, and a separate `orders.events process` consumer span *linked* to it.

---

## 2. Repository structure

### 2.1 Complete tree (tracked files)

```
.
├── .dockerignore
├── .env.example
├── .gitattributes
├── .github/
│   └── workflows/
│       └── ci.yml
├── .gitignore
├── Makefile
├── README.md
├── docker-compose.yml
├── docs/
│   ├── PROJECT_WALKTHROUGH.md            (this document)
│   ├── architecture.md
│   ├── service-topology.md
│   ├── diagrams/
│   │   ├── architecture.mmd
│   │   ├── observability.mmd
│   │   └── request-flow.mmd
│   └── spec/
│       └── Autonomous_SRE_Incident_Response_Specification.pdf
├── make.ps1
├── observability/
│   ├── grafana/
│   │   ├── build_dashboards.py
│   │   ├── dashboards/
│   │   │   ├── business-kpis.json
│   │   │   ├── database.json
│   │   │   ├── distributed-system.json
│   │   │   ├── infrastructure.json
│   │   │   ├── logs.json
│   │   │   ├── platform-overview.json
│   │   │   └── service-detail.json
│   │   └── provisioning/
│   │       ├── alerting/.gitkeep
│   │       ├── dashboards/dashboards.yaml
│   │       ├── datasources/datasources.yaml
│   │       └── plugins/.gitkeep
│   ├── loki/loki.yaml
│   ├── otel/collector.yaml
│   ├── prometheus/
│   │   ├── prometheus.yml
│   │   └── rules/platform.yml
│   └── tempo/tempo.yaml
├── pyproject.toml
├── sandbox/
│   ├── Dockerfile
│   ├── api_gateway/app/main.py
│   ├── common/
│   │   ├── healthcheck.py
│   │   ├── requirements.txt
│   │   └── sre_common/
│   │       ├── __init__.py
│   │       ├── app.py
│   │       ├── config.py
│   │       ├── db.py
│   │       ├── errors.py
│   │       ├── events.py
│   │       ├── faults.py
│   │       ├── health.py
│   │       ├── http_client.py
│   │       ├── logging.py
│   │       ├── metrics.py
│   │       ├── middleware.py
│   │       └── tracing.py
│   ├── db/
│   │   ├── init/01-roles.sh
│   │   ├── migrate.py
│   │   ├── migrations/
│   │   │   ├── 0001_extensions_and_schemas.sql
│   │   │   ├── 0002_orders.sql
│   │   │   ├── 0003_payments.sql
│   │   │   └── 0004_inventory.sql
│   │   └── postgresql.conf
│   ├── inventory_service/app/
│   │   ├── main.py
│   │   ├── repository.py
│   │   ├── routes.py
│   │   ├── schemas.py
│   │   └── settings.py
│   ├── order_service/app/
│   │   ├── main.py
│   │   ├── repository.py
│   │   ├── schemas.py
│   │   ├── service.py
│   │   └── settings.py
│   ├── payment_service/app/
│   │   ├── main.py
│   │   ├── provider.py
│   │   ├── schemas.py
│   │   ├── service.py
│   │   └── settings.py
│   ├── seed/
│   │   ├── generator.py
│   │   ├── requirements.txt
│   │   └── seed.py
│   └── traffic/traffic_generator.py
└── tests/
    ├── __init__.py
    ├── conftest.py
    ├── requirements.txt
    ├── integration/
    │   ├── test_api_flow.py
    │   ├── test_observability.py
    │   └── test_platform.py
    ├── smoke/test_smoke.py
    └── unit/
        ├── test_common.py
        ├── test_domain.py
        └── test_generator.py
```

### 2.2 Directory responsibilities

| Directory | Responsibility | Why it exists | Relations |
|---|---|---|---|
| `sandbox/` | Everything that *is* the System Under Observation: services, shared runtime, DB assets, seeder, traffic. | The spec names the SUO as one plane; keeping it in one tree makes "what agents may act on" explicit. | Built by `sandbox/Dockerfile` into every image referenced in `docker-compose.yml`; imported by `tests/`. |
| `sandbox/common/` | The `sre_common` package plus `healthcheck.py` and the pinned runtime `requirements.txt`. | Four services share ~90 % of their operational code; centralising it guarantees identical logs, metrics, traces, error bodies and hook points. | Copied to `/app/common` in every image and put on `PYTHONPATH`; every `app/main.py` imports from it; `tests/unit/test_common.py` tests it directly. |
| `sandbox/api_gateway/`, `order_service/`, `payment_service/`, `inventory_service/` | One directory per deployable service; each has `app/main.py` as entry point. | Independent images, independent DB roles, independent failure domains. | Talk to each other only over HTTP and Redis (never through the DB); see §1.4. |
| `sandbox/db/` | `postgresql.conf`, the first-boot role script, SQL migrations and `migrate.py`. | The database is infrastructure that must be reproducible from scratch (`make reset`). | `postgres` container mounts `postgresql.conf` and `init/`; `db-migrate` container runs `migrate.py`; every service depends on `db-migrate` having completed. |
| `sandbox/seed/` | Deterministic dataset generator and loader. | Realistic dashboards and traffic need a realistic history (90 days of orders), reproducibly. | Runs as the `seeder` compose service (profile `tools`); `tests/unit/test_generator.py` validates the generator. |
| `sandbox/traffic/` | Virtual-user traffic generator with load scenarios. | The platform must be *doing something* for the observability stack to show anything; scenarios create realistic latency growth. | Runs as the `traffic` compose service (profile `traffic`); Prometheus scrapes its metrics; `tests/unit/test_domain.py` tests its shapes. |
| `observability/` | Configuration of the telemetry plane. | Separate plane in the spec; contains no application code. | Files are bind-mounted read-only into the Prometheus, Loki, Tempo, Collector and Grafana containers. |
| `observability/grafana/` | Provisioning YAML + generated dashboards + the generator script. | Dashboards are ~10 000 lines of JSON; the 530-line Python spec is what humans review. | `tests/unit/test_domain.py::test_dashboards_are_generated_from_spec` and CI fail if JSON drifts from the script. |
| `tests/` | Unit, integration and smoke suites with shared fixtures. | Proves the SUO works end to end and guards determinism. | `pyproject.toml` sets `pythonpath` so tests import `sre_common` and `sandbox.*`; the `tests` compose image copies the whole repo. |
| `docs/` | Architecture, topology, Mermaid sources, the spec PDF, this walkthrough. | Reference material for humans and, later, for agents' knowledge base. | Not mounted anywhere at runtime. |
| `.github/workflows/` | CI definition. | Reproducibility guarantee: a clean Ubuntu runner must be able to build, start, seed and test the platform. | Uses `docker-compose.yml`, `.env.example`, `Makefile`-equivalent commands. |

---

## 3. File-by-file explanation

Legend for the **Category** field: `APP` application logic · `INFRA` infrastructure · `OBS` observability · `TEST` testing · `CONFIG` configuration · `TOOL` tooling/docs.

Each entry follows the same shape: purpose, main symbols, key values, inputs → outputs, dependencies, used by, what breaks without it.

### 3.1 Root files

#### `docker-compose.yml` — `INFRA`
* **Purpose:** the single definition of the whole platform: 16 services, one network, seven volumes, memory limits, health checks, start-up ordering and profiles.
* **Main parts:** YAML anchors `x-logging` (since 2026-11-28: `fluentd` driver to 127.0.0.1:24224, async, dual-logging cache 20 MB × 3; formerly json-file 20 MB × 3 files; label `com.docker.compose.service`), `x-python-service` (restart policy, network, healthcheck calling `/app/common/healthcheck.py`, 256 MB limit) and `x-service-env` (env shared by all four services). Then sections *Data layer*, *Application services*, *Tooling* (profiles `tools`, `traffic`) and *Observability plane*.
* **Key values:** project name `autonomous-sre`; images tagged `autonomous-sre/<name>:${SERVICE_VERSION:-1.0.0}`; `DB_POOL_MIN=2`, `DB_POOL_MAX=10`; `OTEL_SEMCONV_STABILITY_OPT_IN: http`; `INTERNAL_ADMIN_ENABLED` defaults to `false`.
* **Inputs:** variables from `.env` (`${POSTGRES_DB}`, passwords, ports, seed/traffic knobs). **Outputs:** running containers on `sre-net`.
* **Used by:** `Makefile`, `make.ps1`, `.github/workflows/ci.yml`, every developer command.
* **Without it:** nothing can be started; it is the deployment descriptor.

#### `Makefile` and `make.ps1` — `TOOL`
* **Purpose:** identical target sets for Linux/macOS (`make`) and Windows (`.\make.ps1`) that wrap `docker compose` so no local Python is needed.
* **Targets:** `up` (copies `.env.example` to `.env` if missing, `compose up -d --build`, prints URLs), `down`, `restart`, `build`, `ps`, `logs [SERVICE=]`, `seed`, `traffic [RPS DURATION SCENARIO]`, `traffic-bg`, `traffic-stop`, `test`, `integration-test`, `smoke-test`, `clean` (`down -v`), `reset` (`clean up seed`), `urls`.
* **Key detail:** `traffic` runs the `traffic` service with `--service-ports` so its metrics port 8090 is published for the foreground run; `test`/`integration-test`/`smoke-test` use `run --rm --no-deps tests`.
* **Without them:** everything still works with raw `docker compose` commands; they are convenience only.

#### `.env.example` — `CONFIG`
* **Purpose:** the template for the git-ignored `.env`. Holds secrets (all placeholder local values) and machine-specific knobs.
* **Keys:** `POSTGRES_DB/USER/PASSWORD`, `ORDERS_DB_PASSWORD`, `PAYMENTS_DB_PASSWORD`, `INVENTORY_DB_PASSWORD`, `READONLY_DB_PASSWORD`, `GRAFANA_ADMIN_USER/PASSWORD`, `INTERNAL_ADMIN_ENABLED=false`, `INTERNAL_ADMIN_TOKEN`, `SEED*`, `TRAFFIC_*`, `*_PORT`.
* **Used by:** `docker-compose.yml` interpolation; CI does `cp .env.example .env`.
* **Without it:** `make up` cannot bootstrap `.env`; compose interpolation of `${POSTGRES_DB}` etc. would be empty and PostgreSQL would fail to initialise.

#### `.gitignore`, `.gitattributes`, `.dockerignore` — `CONFIG`
* `.gitignore` excludes `.env`, `*.local`, Python caches, virtualenvs, coverage, `data/`, IDE files. This is what keeps secrets and runtime state out of the repository.
* `.gitattributes` normalises everything to LF (`* text=auto eol=lf`) except `*.ps1` (CRLF, so PowerShell on Windows parses it reliably). This is why regenerating dashboards on Windows produces no git diff.
* `.dockerignore` keeps `.git`, `.env*`, `docs`, `data`, caches and `README.md` out of the build context; smaller context = faster builds and no secrets in image layers.

#### `pyproject.toml` — `CONFIG`
* **Purpose:** pytest configuration only (no packaging).
* **Key values:** `pythonpath = ["sandbox/common", "."]` (lets tests import `sre_common` and `sandbox.payment_service...` as namespace packages), `testpaths = ["tests"]`, `asyncio_mode = "auto"`, markers `integration` and `smoke`, `addopts = "-ra -p no:cacheprovider"` (no `.pytest_cache` in read-only containers), ruff line length 120.
* **Without it:** unit tests could not import the code under test.

#### `README.md` — `TOOL`
* Quick start, service table, run/seed/traffic instructions, observability tour, configuration table, technical-choice rationale and known limitations. It is the human entry point; this walkthrough is the deep version.

#### `.github/workflows/ci.yml` — `TOOL`
* See §18. Two jobs: `unit` (pip install, dashboard drift check, `pytest tests/unit`) and `platform` (compose up, seed, integration + smoke).

### 3.2 `sandbox/Dockerfile` — `INFRA`
* **Purpose:** one parameterised image recipe for *every* Python component (4 services, migrations, seeder, traffic, tests).
* **Layers:** `python:3.12-slim` → non-root user `app` (uid 10001) → install `sandbox/common/requirements.txt` → copy `sandbox/common` → install `${REQUIREMENTS_FILE}` (defaults to the common file, so it is a cached no-op for services; seeder passes `sandbox/seed/requirements.txt`, tests pass `tests/requirements.txt`) → copy `${SERVICE_PATH}` to `/app/service`.
* **Key values:** `PYTHONPATH=/app/common:/app/service`, `SERVICE_VERSION` build arg baked into `ENV` (surfaces as `service_info{version}` and the `service.version` trace resource attribute), `WORKDIR /app/service`, no `CMD` (compose sets the command).
* **Why this shape:** the expensive pip layer is shared and cached across all seven images; code changes never invalidate it.
* **Without it:** no application images.

### 3.3 `sandbox/common/`

#### `sandbox/common/requirements.txt` — `CONFIG`
* Pinned runtime dependencies: FastAPI 0.115.12, uvicorn 0.34.2, pydantic 2.11.4 + pydantic-settings 2.9.1, asyncpg 0.30.0, httpx 0.28.1, redis 5.2.1, structlog 25.3.0, prometheus-client 0.21.1, OpenTelemetry API/SDK 1.33.1, OTLP gRPC exporter, instrumentation packages for fastapi/httpx/asyncpg/redis 0.54b1. Pinning is what makes the images reproducible.

#### `sandbox/common/healthcheck.py` — `INFRA`
* **Purpose:** Docker `HEALTHCHECK` command. Opens `http://127.0.0.1:${HTTP_PORT:-8000}/health` (or the path given as argv[1]) with a 3 s timeout; exit 0 on HTTP 200, 1 otherwise.
* **Why a Python script:** the slim image has no `curl`/`wget`; Python's `urllib` is already there.
* **Used by:** `x-python-service.healthcheck` in `docker-compose.yml`.
* **Without it:** compose `depends_on: condition: service_healthy` could never be satisfied and the start-up chain would stall.

#### `sandbox/common/sre_common/__init__.py` — `APP`
* Docstring and `__all__` listing the twelve modules. No logic.

#### `sandbox/common/sre_common/config.py` — `CONFIG`/`APP`
* **Main class:** `BaseServiceSettings(BaseSettings)` — pydantic-settings model read from environment variables (case-insensitive, unknown keys ignored, no `.env` file reading inside containers).
* **Fields (defaults):** identity (`service_name`, `service_version="0.0.0-dev"`, `environment="local"`); HTTP (`http_port=8000`, `shutdown_grace_seconds=10`, `readiness_probe_interval_s=15`); logging (`log_level="INFO"`, `log_format="json"`); database (`db_host="postgres"`, `db_pool_min=2`, `db_pool_max=10`, `db_pool_acquire_timeout_s=5.0`, `db_statement_timeout_ms=15000`, `db_connect_max_retries=30`); Redis/events (`redis_url`, `events_stream="orders.events"`, `events_dlq_stream="orders.events.dlq"`, `events_max_delivery_attempts=5`); tracing (`otel_enabled=True`, `otel_exporter_otlp_endpoint="http://otel-collector:4317"`, `otel_traces_sampler_ratio=1.0`); outbound HTTP (`http_client_timeout_s=5.0`, `http_client_max_retries=2`); admin (`internal_admin_enabled=False`, `internal_admin_token=""`).
* **Helpers:** `db_dsn` property; `safe_dict()` redacts any key containing `password`, `token` or `secret` — this is what the `service_starting` log line prints.
* **Used by:** every `settings.py`, `app.py`, `db.py`, `tracing.py`.
* **Without it:** no service could be configured; every module imports it.

#### `sandbox/common/sre_common/logging.py` — `OBS`
* **Main function:** `configure_logging(service_name, service_version, level, fmt)`; `get_logger(name)`.
* **Processor chain:** merge contextvars (request_id) → add level (upper-cased) → ISO UTC `timestamp` → `service`/`version` → `trace_id`/`span_id` from the current OpenTelemetry span → stack/exception rendering → key ordering (`timestamp, level, service, version, event, message, request_id, trace_id, span_id`, then the rest) → JSON renderer.
* **Stdlib integration:** root logger gets one `StreamHandler(stdout)` with a `ProcessorFormatter`, so uvicorn, asyncpg and httpx logs come out as the same JSON. `uvicorn.access` is disabled (the middleware emits a richer `http_request` event); httpx/httpcore/opentelemetry loggers are set to WARNING.
* **Used by:** everything that logs; `migrate.py`, `seed.py`, `traffic_generator.py` call `configure_logging` directly.
* **Without it:** logs would be unstructured text; Loki parsing (`observability/otel/collector.yaml` `app_json` operator) would find no fields and log↔trace correlation would be impossible.

#### `sandbox/common/sre_common/errors.py` — `APP`
* **Classes:** `AppError` (status 500, code `INTERNAL_ERROR`, carries `message`, `code`, `status_code`, `details`), `NotFound` (404), `Conflict` (409), `ValidationFailed` (422), `DependencyUnavailable` (503), `PaymentDeclined` (402, defined but not raised anywhere in Phase 1), `InsufficientStock` (409, code `INSUFFICIENT_STOCK`).
* **Contract:** `app.py` converts any `AppError` into `{"error": {"code", "message", "details", "request_id"}}`.
* **Used by:** repositories/services raise them (`ORDER_NOT_FOUND`, `CUSTOMER_NOT_FOUND`, `PRODUCT_NOT_FOUND`, `RESERVATION_STATE_CONFLICT`, `PAYMENT_IN_PROGRESS`, …).
* **Without it:** error responses would become uncaught 500s and the gateway's 4xx pass-through would stop working.

#### `sandbox/common/sre_common/metrics.py` — `OBS`
* **Purpose:** all Prometheus metric objects, defined once so label conventions are identical everywhere.
* **Notable:** sets `PROMETHEUS_DISABLE_CREATED_SERIES=True` *before* importing prometheus_client to halve the series count; `LATENCY_BUCKETS` 1 ms–10 s (20 buckets) and `DB_BUCKETS` 0.5 ms–10 s.
* **Families:** inbound RED (`http_requests_total`, `http_request_duration_seconds`, `http_requests_in_progress`, `http_request_errors_total`), outbound (`http_client_requests_total`, `http_client_request_duration_seconds`, `http_client_retries_total`, `http_client_errors_total`), DB (`db_query_duration_seconds`, `db_queries_total`, `db_pool_connections{state}`, `db_pool_acquire_duration_seconds`, `db_pool_acquire_timeouts_total`), events (`events_published_total`, `events_consumed_total{status}`, `event_processing_duration_seconds`, `event_consumer_lag`, `event_consumer_pending`), health (`service` Info, `service_ready`, `service_dependency_up`, `service_start_time_seconds`), `fault_injection_active{fault}`.
* **Helpers:** `business_counter/gauge/histogram` (prepend the `service` label), `render_metrics()`, `register_pool_gauges()` (gauge callbacks reading live pool stats at scrape time).
* **Used by:** middleware, db, http_client, events, health, faults, and each service's business metrics.
* **Without it:** no `/metrics`; every dashboard and rule in `observability/` would be empty.

#### `sandbox/common/sre_common/tracing.py` — `OBS`
* **Functions:** `setup_tracing(settings)` builds a `Resource` (`service.name`, `service.version`, `service.namespace="ecommerce"`, `service.instance.id=hostname`, `deployment.environment`), a `TracerProvider` with `ParentBased(TraceIdRatioBased(ratio))`, an OTLP gRPC `BatchSpanProcessor` (queue 2048, 2 s schedule), and instruments httpx, asyncpg and redis globally. `instrument_app(app)` adds the FastAPI instrumentation excluding `health,ready,metrics`. `shutdown_tracing()` force-flushes (3 s) on exit. `current_trace_id()` helper.
* **Why excluded URLs:** probes every 10 s from Docker and Prometheus would otherwise dominate trace volume.
* **Without it:** no traces, no `trace_id` in logs, no service graph.

#### `sandbox/common/sre_common/app.py` — `APP`
* **Main function:** `create_app(settings, *, title, on_startup, on_shutdown) -> FastAPI`. Order of wiring: `configure_logging` → `setup_tracing` → `ServiceContext` (holds `settings`, `HealthRegistry`, `FaultRegistry`, logger; attached as `app.state.ctx`) → `service_info` and `service_start_time_seconds` → lifespan (logs redacted config, calls `on_startup`, starts the background readiness probe task, on exit cancels it, sets `shutting_down`, runs `on_shutdown`, flushes traces) → `/health` + `/ready` router → `/metrics` → optional `/internal/*` router → four exception handlers → `RequestContextMiddleware` → FastAPI OTel instrumentation.
* **Exception handlers:** `AppError` → typed body (logs `request_failed` only for ≥500); `UpstreamError` → 4xx with an `error` body is passed through unchanged, anything else becomes 503 `DEPENDENCY_UNAVAILABLE` with `target` and `error_type`; `RequestValidationError` → 422 `VALIDATION_FAILED`; bare `Exception` → 500 `INTERNAL_ERROR` with `unhandled_exception` log.
* **Middleware order matters:** Starlette makes the *last* added middleware the outermost; the OTel middleware is added last so the access log emitted by `RequestContextMiddleware` still runs inside the server span and gets `trace_id`.
* **Background readiness probe:** every `readiness_probe_interval_s` (15 s) it runs all dependency checks so `service_ready` / `service_dependency_up` are fresh in Prometheus even if nobody calls `/ready`; logs `readiness_changed` on transitions.
* **`run(app, settings)`:** uvicorn with `log_config=None`, `access_log=False`, `timeout_graceful_shutdown`.
* **Used by:** all four `app/main.py` and `tests/unit/test_common.py`.
* **Without it:** each service would have to re-implement ~150 lines of operational wiring, and would inevitably drift.

#### `sandbox/common/sre_common/middleware.py` — `OBS`/`APP`
* **Class:** `RequestContextMiddleware` (pure ASGI, not `BaseHTTPMiddleware`, to avoid its streaming/latency pitfalls).
* **Per request:** read or generate `X-Request-ID` (uuid4) → bind it into structlog contextvars and `scope["state"]` → increment `http_requests_in_progress` → call the `inbound` fault hook with the *route template* → run the app with a `send` wrapper that appends `x-request-id` to the response → in `finally`, record `http_requests_total`, `http_request_duration_seconds`, `http_request_errors_total` (5xx or exception) and emit the `http_request` log at info/warning/error depending on status.
* **Route template resolution:** `scope["route"].path` after routing, or a manual match against `app.routes` if the request failed before routing; otherwise `unmatched`. This keeps `route` cardinality flat (`/orders/{order_id}`, never the raw path).
* **Quiet paths:** `/health`, `/ready`, `/metrics` produce no metrics, no hook call and no log line.
* **Without it:** no request ids, no RED metrics, no access logs — the Platform Overview dashboard would be blank.

#### `sandbox/common/sre_common/health.py` — `APP`/`OBS`
* **Class:** `HealthRegistry(service, version)` with `add_dependency(name, check, critical=True)` and `run_checks()` (runs all checks concurrently with a 3 s `wait_for` each, sets `service_dependency_up{dependency}` and `service_ready`, returns `(ready, details)` where `details[name] = {status, critical, latency_ms}`). A service is ready when every *critical* dependency is up.
* **Router:** `GET /health` (200 `{status: ok, service, version, uptime_s}`; 503 `shutting_down` during graceful stop) and `GET /ready` (200 `ready` / 503 `not_ready` with the per-dependency breakdown).
* **Used by:** Docker healthcheck (`/health`), tests, the gateway fixture in `tests/conftest.py` (`/ready`), the background probe in `app.py`.
* **Without it:** four-state health (running / healthy / ready / dependency down) collapses to "container is up".

#### `sandbox/common/sre_common/db.py` — `APP`/`INFRA`
* **Classes:** `DatabaseUnavailable(DependencyUnavailable)` (code `DATABASE_UNAVAILABLE`, HTTP 503); `_Executor._timed(operation, fn, ...)` (calls the `before_db` fault hook, times the call, increments `db_queries_total{operation,status}`, observes `db_query_duration_seconds`, logs `db_query_failed` on errors); `Transaction` (bound to one connection inside `conn.transaction()`); `Database` (pool owner).
* **`Database.connect()`:** `asyncpg.create_pool(min, max, max_inactive_connection_lifetime=300, command_timeout=statement_timeout, init=..., reset=..., server_settings={application_name: service_name})`. `init` sets `search_path TO <schema>, public` and `statement_timeout` per connection; `reset` is a no-op to save one round-trip per release. Retries connection up to `db_connect_max_retries` (30) with 1–5 s back-off, logging `db_connect_retry`.
* **`acquire()`:** `pool.acquire(timeout=db_pool_acquire_timeout_s)`; on timeout increments `db_pool_acquire_timeouts_total`, logs `db_pool_acquire_timeout` with live pool stats, raises `DatabaseUnavailable`. Always observes `db_pool_acquire_duration_seconds`.
* **`stats()`:** `size`, `idle`, `in_use`, `min`, `max` — exposed as `db_pool_connections{state}` via gauge callbacks.
* **`ping()`:** `SELECT 1` as operation `health.ping`; used as the `postgres` readiness check.
* **Why logical operation names:** `operation="orders.insert"` is low-cardinality and stable; the full SQL is on the asyncpg span (`db.statement`) for traces.
* **Used by:** all three repositories/services; `app.py` does not touch it (services create their own `Database` in `on_startup`).
* **Without it:** no DB access, no pool metrics, no `before_db` hook.

#### `sandbox/common/sre_common/http_client.py` — `APP`
* **Classes:** `UpstreamError(target, message, status_code, body, error_type)`; `ServiceClient(service, target, base_url, timeout_s, max_retries, faults)` wrapping one `httpx.AsyncClient` (connect timeout `min(2, timeout_s)`, 50 max connections, 20 keep-alive, `user-agent: <service>/httpx`).
* **`request()` semantics:** forwards `X-Request-ID` from contextvars if the caller did not set one; a call is *safe* when the method is in `{GET, HEAD, OPTIONS, PUT, DELETE}` or an `Idempotency-Key` header is present — only safe calls are retried; retries on `httpx.TimeoutException`, `httpx.TransportError` and responses 502/503/504; back-off `min(0.1 × 2^(attempt−1), 1.0) × jitter(0.8–1.2)`; every attempt observes `http_client_request_duration_seconds` and `http_client_requests_total{status_code}` where status is `timeout` / `connection_error` for transport failures; final failures increment `http_client_errors_total{error_type}` and raise `UpstreamError`.
* **Helpers:** `get_json`/`post_json` raise `UpstreamError` for ≥500 (`error_type="http_5xx"`) and ≥400 (`error_type="client_error"`, body kept so the gateway can pass it through); `health()` does `GET /health` with no retries and a 2 s timeout.
* **Trace propagation:** not done here — the httpx OpenTelemetry instrumentation injects `traceparent` automatically.
* **Used by:** gateway (three clients), order-service (inventory and payment clients).
* **Without it:** service-to-service calls would have no timeouts, retries, request-id propagation or per-target metrics.

#### `sandbox/common/sre_common/events.py` — `APP`/`INFRA`
* **`EventBus(service, redis_url, stream, maxlen=100_000)`:** `redis.asyncio` client with 3 s socket/connect timeouts; `publish(event_type, payload, key)` injects the W3C context into `ctx_*` fields, `XADD`s `{event_id, event_type, key, producer, occurred_at, payload(JSON), ctx_traceparent}` with approximate `MAXLEN`, inside a `PRODUCER` span named `orders.events publish`, increments `events_published_total`, logs `event_published`; `ping()` for readiness.
* **`EventConsumer(bus, group, consumer_name, handlers, dlq_stream, max_delivery_attempts=5, batch_size=10, block_ms=2000, faults)`:** `start()` creates the group with `XGROUP CREATE ... 0 MKSTREAM` (tolerates `BUSYGROUP`, retries Redis connection 30×) and spawns `_run()`; the loop every iteration may `_reclaim_stale()` (every 15 s: `XAUTOCLAIM` messages idle > 30 s, redelivering them with their `times_delivered` count from `XPENDING`) and `_probe_lag()` (every 5 s: `XINFO GROUPS` → `event_consumer_lag` / `event_consumer_pending`), then `XREADGROUP ... >` blocking 2 s. `_handle()` acks-and-ignores unknown event types, extracts the parent context from `ctx_*` fields and starts a `CONSUMER` span with a **link** (not a parent) to the producer span, calls the `consumer` fault hook, runs the handler, `XACK`s on success; on failure it either dead-letters (`XADD <dlq>` with `error`, then `XACK`) once `delivery_count >= max_delivery_attempts`, or leaves the message pending for reclaim. Metrics: `events_consumed_total{status=ok|error|ignored|dead_lettered}`, `event_processing_duration_seconds`. `stop()` sets a flag and waits `block_ms + 2 s`.
* **Why a link instead of a parent:** the consumer runs seconds later in another process; a link preserves causality without making the original request's trace "still open".
* **Used by:** order-service (`EventBus` only), inventory-service (`EventBus` + `EventConsumer`).
* **Without it:** stock would never be committed or released after checkout; `reservations` would all expire after 15 minutes.

#### `sandbox/common/sre_common/faults.py` — `APP` (Phase 3 hook surface)
* See §16 for the full treatment. Defines `KNOWN_FAULTS` (8 names with their hook and parameter names), `FaultSpec`, `FaultRegistry` (enable/disable/clear/active, `register_handler`, four async hooks `inbound`, `before_db`, `outbound`, `consumer` that are no-ops unless an enabled fault has a registered handler), and `build_internal_router()` (`GET/PUT/DELETE /internal/faults[/{name}]`, bearer token required).
* **Used by:** `app.py` (registry creation and optional router), `middleware.py`, `db.py`, `http_client.py`, `events.py` (hook calls).
* **Without it:** the four call sites would fail to import; the Phase 3 injection surface would be gone.

### 3.4 `sandbox/api_gateway/app/main.py` — `APP`
* **Purpose:** the public edge. Explicit `/api/v1` routes proxied to the owning service; one composed endpoint.
* **Symbols:** `Settings` (`service_name="api-gateway"`, three `*_service_url`, `order_timeout_s=15`, `inventory_timeout_s=5`, `payment_timeout_s=5`); `_proxy()` (forwards only `Idempotency-Key`, `Accept-Language`, `X-Forwarded-For`; parses JSON bodies, 400 `INVALID_JSON` on garbage; re-raises upstream 5xx as `UpstreamError`; returns the upstream body and status verbatim otherwise); route functions; `order_summary()` (parallel `asyncio.gather` of `GET /orders/{id}?include_events=true` and `GET /payments?order_id=`); `on_startup` builds three `ServiceClient`s and registers them as readiness dependencies (`payment-service` non-critical, the other two critical); `on_shutdown` closes them.
* **Used by:** traffic generator, tests, humans.
* **Without it:** no public entry point; services would only be reachable on their direct ports.

### 3.5 `sandbox/order_service/app/`

#### `settings.py` — `CONFIG`
* `Settings(BaseServiceSettings)`: `service_name="order-service"`, `db_schema="orders"`, `db_user="orders_svc"`, `inventory_timeout_s=3.0`, `payment_timeout_s=8.0`, `reconcile_interval_s=30`, `reconcile_after_s=20`, `abandon_pending_after_s=900`, `fulfilment_interval_s=60`, `ship_after_s=120`, `deliver_after_s=300`, `gauges_interval_s=15`.

#### `schemas.py` — `APP`
* Pydantic contract: `OrderItemIn` (quantity 1–50), `OrderIn` (1–20 items, `payment_method` ∈ card/paypal/bank_transfer/wallet, default card), `OrderItem`, `OrderEvent`, `Order` (full row + `items` + optional `events`), `OrderPage`, `Customer`, `CustomerPage`. Validation failures become 422 `VALIDATION_FAILED`.

#### `repository.py` — `APP`
* `OrderRepository(db)`: all SQL for schema `orders` with logical operation names — `customers.get/count/list/sample` (`sample` uses `TABLESAMPLE BERNOULLI (5) ORDER BY random()`), `orders.get/get_by_key/list`, `_hydrate` (loads `order_items`, optionally `order_events`), `insert_order` (order + items via `executemany` + `order_created` event, inside the caller's transaction), `add_event`, `update_status` (optimistic transition guarded by `expected_status`, bumps `version`, appends an `order_<status>` event, returns whether a row changed), `lock_order` (`FOR UPDATE`, unused by current callers), `stale_pending`, `advance_fulfilment` (CTE with `FOR UPDATE SKIP LOCKED` batch + one `unnest` insert of events), `status_counts` (last 24 h).

#### `service.py` — `APP`
* `OrderService` with the checkout saga (`create_order`), `_settle`, `cancel_order`, and three background jobs (`reconcile_pending`, `advance_fulfilment`, `refresh_gauges`). Business metrics defined at module level: `orders_total{status}`, `checkouts_total`, `orders_rejected_total{reason}`, `order_value_total{currency}`, `order_items_per_order`, `order_amount`, `checkout_duration_seconds{outcome}`, `orders_pending_payment`, `orders_by_status_24h{status}`, `order_cancellations_total{previous_status}`. Full explanation in §6.

#### `main.py` — `APP`
* Routes: `POST /orders`, `GET /orders`, `GET /orders/{id}?include_events`, `POST /orders/{id}/cancel`, `GET /customers`, `GET /customers/sample?n`, `GET /customers/{id}`, `GET /customers/{id}/orders`. `on_startup` connects the pool, builds the two `ServiceClient`s and the `EventBus`, registers readiness checks (postgres and redis critical, inventory/payment non-critical), starts the three periodic tasks (`_periodic` sleeps first, then runs, and logs `background_job_failed` without dying). `on_shutdown` cancels jobs, closes clients, bus and pool.

### 3.6 `sandbox/payment_service/app/`

#### `settings.py` — `CONFIG`
* `service_name="payment-service"`, `db_schema="payments"`, `db_user="payments_svc"`, and the synthetic PSP profile: `provider_name="synthetic-psp"`, `provider_latency_median_ms=120`, `provider_latency_sigma=0.45`, `provider_timeout_ms=3000`, `provider_timeout_rate=0.004`, `provider_error_rate=0.003`, decline rates card 0.035 / paypal 0.02 / bank_transfer 0.01 / wallet 0.025, `provider_high_amount_threshold=500`, `provider_high_amount_decline_boost=0.03`, `provider_max_attempts=2`. All env-overridable — the future Incident Simulator's lever.

#### `schemas.py` — `APP`
* `PaymentIn` (amount > 0, 12 digits / 2 decimals, 3-letter currency, method literal), `PaymentAttempt`, `Payment` (status ∈ PENDING/CAPTURED/DECLINED/FAILED/REFUNDED, `provider_ref`, `failure_reason`, `attempts`).

#### `provider.py` — `APP` (simulation)
* `SyntheticProvider.authorize()` — see §7. Metrics `payment_provider_requests_total{provider,outcome}` and `payment_provider_request_duration_seconds{provider}`; exceptions `ProviderTimeout`, `ProviderError`; `DECLINE_REASONS` weighted list.

#### `service.py` — `APP`
* `PaymentService.create()` (idempotent insert, provider loop with one retry, attempt rows, final status), `refund()` (`FOR UPDATE`, CAPTURED → REFUNDED, idempotent), `get()`, `list_for_order()`. Metrics `payments_total{status,payment_method}`, `payment_failures_total{reason}`, `payment_amount_total{status,currency}`, `payment_refunds_total`.

#### `main.py` — `APP`
* Routes `POST /payments`, `GET /payments?order_id=`, `GET /payments/{id}`, `POST /payments/{id}/refund`; readiness dependency `postgres` only.

### 3.7 `sandbox/inventory_service/app/`

#### `settings.py` — `CONFIG`
* `service_name="inventory-service"`, `db_schema="inventory"`, `db_user="inventory_svc"`, `reservation_ttl_seconds=900`, `expiry_sweep_interval_s=30`, `low_stock_threshold=10`, `stock_gauge_interval_s=30`, `events_group="inventory-service"`.

#### `schemas.py` — `APP`
* `Product` (includes computed `stock_available`), `ProductPage`, `CategorySummary`, `ReservationItemIn`/`ReservationIn` (same bounds as orders), `ReservationItem`, `Reservation`.

#### `routes.py` — `APP`
* `GET /products?category&q&in_stock&limit&offset`, `GET /products/categories`, `GET /products/{id}`, `POST /reservations` (201, or 200 on idempotent replay), `GET /reservations/{id}`, `POST /reservations/{id}/commit`, `POST /reservations/{id}/release` (the last two exist for manual/operator use; the normal path is event-driven).

#### `repository.py` — `APP`
* `InventoryRepository`: catalogue queries, `reserve()`, `_transition()`, `commit_by_order/release_by_order`, `commit/release`, `expire_stale()`, `refresh_stock_gauges()`. Metrics `inventory_reservations_total{outcome}`, `inventory_reserved_units`, `inventory_low_stock_products`, `inventory_out_of_stock_products`. Detailed in §8.

#### `main.py` — `APP`
* `on_startup`: pool, repository, `EventBus`, `EventConsumer` with handlers `order.confirmed → commit_by_order`, `order.payment_failed → release_by_order`, `order.cancelled → release_by_order`, consumer name = container hostname; two periodic jobs (`expire_reservations` every 30 s, `stock_gauges` every 30 s — this `_periodic` runs first then sleeps); readiness `postgres` + `redis`. `on_shutdown` stops the consumer before closing the bus.

### 3.8 `sandbox/db/`

#### `postgresql.conf` — `INFRA`/`CONFIG`
* Explained in §9.9. Key lines: `max_connections=100`, `shared_buffers=128MB`, `synchronous_commit=off`, `shared_preload_libraries='pg_stat_statements'`, `log_min_duration_statement=500`, `log_lock_waits=on`, `idle_in_transaction_session_timeout=60000`, `lock_timeout=10000`, `statement_timeout=30000`, `log_line_prefix='%m [%p] %q%u@%d app=%a '`.

#### `init/01-roles.sh` — `INFRA`
* Runs once from `/docker-entrypoint-initdb.d` on an *empty* data volume. Creates `orders_svc`, `payments_svc`, `inventory_svc`, `sre_readonly` (with `pg_monitor` and `pg_read_all_stats`), sets each service role's default `search_path`. Passwords come from the compose environment (`*_DB_PASSWORD`).
* **Gotcha:** changing a password in `.env` later does not update existing roles — only `make clean` (volume wipe) re-runs this script.

#### `migrate.py` — `INFRA`/`TOOL`
* Dependency-free runner: waits for the DB (60 attempts), creates `public.schema_migrations(version, name, checksum, applied_at)`, grants SELECT on it to `sre_readonly`, applies every `migrations/NNNN_name.sql` not yet recorded inside its own transaction, records a 16-hex-char SHA-256 prefix; if an already-applied file's checksum differs it logs `migration_modified_after_apply` and exits 2 (the compose chain then refuses to start services). Runs as the superuser so `SET ROLE` inside the SQL files works.

#### `migrations/0001_extensions_and_schemas.sql` — `INFRA`
* `pg_stat_statements` and `pgcrypto` extensions; schemas `orders`, `payments`, `inventory` each `AUTHORIZATION` its service role; `USAGE` + default `SELECT` privileges for `sre_readonly`.

#### `migrations/0002_orders.sql` — `INFRA`
* `SET ROLE orders_svc`; tables `customers`, `orders` (status/payment_status CHECK constraints, `idempotency_key UNIQUE`, `version`), `order_items` (PK `(order_id, line_no)`), `order_events` (append-only, JSONB payload); indexes on `(customer_id, created_at DESC)`, `(status, updated_at)`, `(created_at)`, `order_items(product_id)`, `order_events(order_id, created_at)`.

#### `migrations/0003_payments.sql` — `INFRA`
* `payments` (`idempotency_key NOT NULL UNIQUE`, status CHECK), `payment_attempts` (one row per PSP call); indexes on `order_id`, `created_at`, `(status, created_at)`, `payment_attempts(payment_id)`.

#### `migrations/0004_inventory.sql` — `INFRA`
* `suppliers`, `products` (`CHECK (stock_reserved <= stock_on_hand)`, partial index on `category WHERE is_active`, `lower(name) text_pattern_ops` index for prefix search), `reservations` (`order_id UNIQUE`, status CHECK, `expires_at`), `reservation_items`, `stock_movements` ledger.

### 3.9 `sandbox/seed/`

#### `generator.py` — `APP`/`TOOL`
* Pure function `generate(SeedConfig) -> Dataset`; see §11. `Dataset.fingerprint()` is a SHA-256 over every row of every table.

#### `seed.py` — `TOOL`
* Reads `SEED*` env vars into `SeedConfig` (plus optional `SEED_ANCHOR`), generates, logs the fingerprint, then in one transaction `TRUNCATE ... RESTART IDENTITY CASCADE` all eleven tables and `copy_records_to_table` each in FK-safe order, then `ANALYZE`. `SEED_DRY_RUN=1` stops after generation. Registers a binary jsonb codec because `COPY` binary format needs the version byte.

#### `requirements.txt` — `CONFIG`
* `Faker==37.1.0` — only used for supplier company names and book titles (`fake.company()`, `fake.catch_phrase()`), seeded for determinism.

### 3.10 `sandbox/traffic/traffic_generator.py` — `APP`/`TOOL`
* Virtual-user load generator; see §12. Exposes `traffic_*` metrics on `:8000` (host `8090`), journeys, `shape()` for the four scenarios, a credit-based scheduler capped by `--max-concurrency`.

### 3.11 `observability/`

#### `prometheus/prometheus.yml` — `OBS`
* `scrape_interval: 10s`, `evaluation_interval: 15s`, external labels `environment=local`, `platform=autonomous-sre`; `rule_files: rules/*.yml`; static jobs: the four services, `traffic-generator`, `postgres` (exporter), `docker` (collector :8889), `otel-collector` (:8888), `prometheus`, `tempo`, `loki`, `grafana`.

#### `prometheus/rules/platform.yml` — `OBS`
* Recording rules (`sli-http`, `sli-database`, `sli-business`) and alert rules (`slo-alerts`). Listed in §13.1.

#### `otel/collector.yaml` — `OBS`
* **Current (2026-11-28):** receivers `otlp` (4317/4318) and `fluentforward` (24224); `transform/docker_logs` (OTTL: identity pinned before an `insert` JSON merge, severity, timestamp, trace context) + `groupbyattrs` + `resource/docker_logs`; no `docker_stats` (moved to `otel/collector-docker.yaml`, service `otel-collector-docker`, through `docker-socket-proxy`). Former design, kept for history:
* Receivers `otlp` (4317/4318), `filelog` (docker json logs with a two-stage parser), `docker_stats` (20 s); processors `memory_limiter` (180 MiB), `batch`, `resource` (adds `deployment.environment=local`), `resource/logs_fallback`, `attributes/logs`; exporters `otlp/tempo`, `otlphttp/loki`, `prometheus` (:8889); pipelines traces/logs/metrics. Detailed in §13.5.

#### `loki/loki.yaml` — `OBS`
* Single binary, filesystem TSDB v13, 7-day retention with compactor, structured metadata enabled, OTLP attribute mapping (`service.name`, `service.namespace`, `deployment.environment` → index labels; `service.version`, `event`, `request_id`, `trace_id`, `span_id`, `level` → structured metadata), pattern ingester and level discovery on.

#### `tempo/tempo.yaml` — `OBS`
* Monolithic mode, OTLP receivers, local vParquet4 blocks, 48 h retention, metrics-generator with `service-graphs`, `span-metrics` (dimensions `http.route`, `http.request.method`, `http.response.status_code`, `db.system`, `messaging.system`) and `local-blocks`, remote-write to `http://prometheus:9090/api/v1/write` with exemplars.

#### `grafana/provisioning/datasources/datasources.yaml` — `OBS`
* Deletes then recreates `Prometheus` (default, exemplar → Tempo), `Loki` (derived field `trace_id` → Tempo) and `Tempo` (tracesToLogsV2 filtered by `service_name` + trace id, tracesToMetrics with request-rate and p95 queries, serviceMap and nodeGraph on Prometheus, span bar coloured by `http.route`).

#### `grafana/provisioning/dashboards/dashboards.yaml` — `OBS`
* File provider `autonomous-sre`, folder *Autonomous SRE*, path `/var/lib/grafana/dashboards`, 30 s refresh, UI edits allowed.

#### `grafana/provisioning/alerting/.gitkeep`, `plugins/.gitkeep` — `OBS`
* Empty placeholders so the provisioning directories exist inside the container (Grafana logs warnings for missing provisioning folders).

#### `grafana/build_dashboards.py` — `OBS`/`TOOL`
* A tiny dashboard DSL (`Grid`, `timeseries`, `stat`, `gauge`, `bargauge`, `table`, `heatmap`, `logs`, `nodegraph`, `traces_table`, `text`, `var_query`, `var_text`, `dashboard`) and seven builder functions writing `dashboards/*.json`. Panel content is described in §13.2.

#### `grafana/dashboards/*.json` (7 files) — `OBS` (generated)
* Committed output of the builder. Never edit by hand: `tests/unit/test_domain.py` and CI compare them to the builder output.

### 3.12 `tests/`

| File | Category | Verifies |
|---|---|---|
| `tests/__init__.py` | TEST | Makes `tests` importable so `from tests.conftest import wait_until` works. |
| `tests/requirements.txt` | CONFIG | `pytest`, `pytest-asyncio`, `Faker` (needed to import the generator). |
| `tests/conftest.py` | TEST | Session fixtures `urls` (env-overridable), `database_url` (read-only role), `redis_url`, `http`, `gateway` (waits up to 120 s for `/ready`), helpers `wait_until`, `new_traceparent`, per-test `sample_customer`, `in_stock_products`. |
| `tests/unit/test_common.py` | TEST | `sre_common` behaviour with an in-process FastAPI app (see §17). |
| `tests/unit/test_domain.py` | TEST | Synthetic PSP distributions, traffic shapes, migration naming/idempotency, dashboard drift. |
| `tests/unit/test_generator.py` | TEST | Determinism, volumes, no PII, totals, status/payment coherence, timestamps, distributions, stock-ledger reconciliation. |
| `tests/integration/test_api_flow.py` | TEST | Public API behaviour through the gateway. |
| `tests/integration/test_platform.py` | TEST | Health, DB schema/seed/role, cross-service consistency via events, Redis group state, metrics exposure, Prometheus targets and rules, infra/DB metrics. |
| `tests/integration/test_observability.py` | TEST | Trace spans across all services in Tempo, log correlation by request_id/trace_id in Loki, Postgres logs, Grafana datasources/dashboards. |
| `tests/smoke/test_smoke.py` | TEST | One ordered journey `test_01`…`test_07` proving the whole SUO works. |

### 3.13 `docs/`

* `docs/architecture.md` — design document (principles, components, saga, shared library table, observability plane, incident readiness table, sizing).
* `docs/service-topology.md` — who-calls-whom with timeouts/retries, data ownership, identity propagation, service graph edges.
* `docs/diagrams/*.mmd` — Mermaid sources embedded in the two documents above.
* `docs/spec/Autonomous_SRE_Incident_Response_Specification.pdf` — the project specification (105 KB; the only binary tracked).

---

## 4. Shared library `sre_common`

`sandbox/common/sre_common` is the operational skeleton that every service is
built on. A service module (`app/main.py`) supplies only business routers and two
lifecycle hooks; `create_app()` supplies everything else.

### 4.1 Why these utilities are centralised

1. **Uniform telemetry.** Agents (and dashboards) can only correlate signals if every service emits the same metric names, the same log keys and the same span attributes. One implementation guarantees that; four copies would drift.
2. **Uniform failure semantics.** Timeouts, retry policy, error bodies and readiness rules are *policies*; they belong in one place so an incident behaves the same whichever service it hits.
3. **One fault-injection surface.** The Incident Simulator needs hook points in the request path, DB path, outbound path and consumer path of *every* service. Putting the hooks in the shared middleware/wrappers means business code never mentions faults.
4. **Less code to review.** Each service's `main.py` is 70–140 lines; the shared package is ~1 400 lines tested once in `tests/unit/test_common.py`.

### 4.2 Module-by-module

#### Configuration — `config.py`
* `BaseServiceSettings` is a pydantic-settings model: every field is an environment variable (`DB_POOL_MAX=10`, `OTEL_ENABLED=false`, …), matched case-insensitively. There is no `.env` reading inside containers; compose injects the environment.
* Services subclass it to change defaults (`db_schema`, `db_user`, `service_name`) and add their own knobs. Because it is a class hierarchy, a service cannot *forget* a shared setting.
* `safe_dict()` powers the `service_starting` log line. It redacts keys containing `password`, `token`, `secret`. This is the "redacted start-up configuration" a future Deployment/Config agent will diff.

#### Logging — `logging.py`
* structlog with a fixed processor chain; the renderer is JSON (`log_format=json`) or a coloured console renderer for local debugging (`console`).
* **Request/trace ids in every line:** `merge_contextvars` pulls `request_id` bound by the middleware; `_add_trace_context` reads the active span to add `trace_id` (32 hex) and `span_id` (16 hex). Nothing in business code passes these explicitly.
* **Stdlib routing:** the root logger's single handler formats stdlib records through the same processors (`foreign_pre_chain`), so uvicorn lifecycle messages, asyncpg warnings and library errors are JSON too. `uvicorn.access` is disabled to avoid duplicate, less informative access lines.
* **Key order** is fixed so the first five keys are always `timestamp, level, service, version, event` — easy to eyeball in `docker compose logs` and stable for parsers.

#### Metrics — `metrics.py`
* All metric objects live here, created at import time. Label discipline: `service` on everything, `route` is a template, `operation` is a logical DB name, `target` is the peer service name. No ids, no free text — that is what keeps Prometheus cardinality bounded even with 20 000+ orders.
* Histogram buckets are chosen for web latencies (dense between 1 ms and 1 s) and DB latencies (dense between 0.5 ms and 100 ms).
* `business_counter/gauge/histogram` are thin factories; each service defines its own business metrics with them at module level (see `order_service/app/service.py`, `payment_service/app/{provider,service}.py`, `inventory_service/app/repository.py`).
* `register_pool_gauges()` uses `Gauge.set_function` so pool numbers are read *at scrape time* rather than pushed.

#### Tracing — `tracing.py`
* One `TracerProvider` per process with a `Resource` describing the service. `service.namespace="ecommerce"` groups the services in Tempo; `service.instance.id` is the container hostname.
* Sampling is `ParentBased(TraceIdRatioBased(ratio))` with ratio 1.0 by default: everything is sampled, and a downstream service always respects the upstream decision.
* Auto-instrumentation: **FastAPI** (server spans, honours incoming `traceparent`), **httpx** (client spans, injects `traceparent`), **asyncpg** (DB spans with `db.statement`), **redis** (command spans). The compose environment sets `OTEL_SEMCONV_STABILITY_OPT_IN=http` so span attributes use the stable names (`http.route`, `http.response.status_code`) that `tempo.yaml`'s span-metrics dimensions expect.
* Export is batched over gRPC to `otel-collector:4317`; `shutdown_tracing()` flushes on graceful stop so the last spans are not lost.

#### Request/trace ids — `middleware.py`
* `X-Request-ID` is *application-level* correlation: generated at the first hop, echoed in the response, forwarded by `ServiceClient`, bound to every log line. It survives even when tracing is disabled (`OTEL_ENABLED=false`, as the traffic generator does).
* `trace_id` is *OpenTelemetry-level* correlation: created by the FastAPI instrumentation, propagated by httpx, carried inside Redis messages.
* Both appear in logs; Loki indexes `request_id` and `trace_id` as structured metadata so you can pivot on either.

#### HTTP clients, retries, timeouts — `http_client.py`
* One `ServiceClient` per (caller, target) pair with its own connection pool and timeout. The connect timeout is capped at 2 s so a dead host fails fast even when the read timeout is 15 s.
* Retries are deliberately narrow: only idempotent methods or POSTs with an `Idempotency-Key`; only on transport errors or 502/503/504; at most `max_retries` (2) with exponential jittered back-off capped at 1 s. A 500 from a dependency is *not* retried (it is not a transient signal) and surfaces as `UpstreamError(error_type="http_500")`.
* Every attempt is a metric sample; the label `status_code` takes the pseudo-values `timeout` and `connection_error` so dependency failures are visible per target without a separate metric.

#### Database utilities — `db.py`
* `Database` owns an asyncpg pool sized `db_pool_min..db_pool_max` (2..10 in compose). Per-connection `init` sets `search_path` and `statement_timeout`; `application_name` is the service name so `pg_stat_activity` and the Postgres log prefix (`app=%a`) show who holds which connection.
* Two execution styles: one-shot (`db.fetch(op, sql, ...)` acquires and releases) and transactional (`async with db.transaction() as tx:` yields a `Transaction` bound to one connection). All go through `_timed()` for metrics and the `before_db` hook.
* Acquire timeouts are a first-class failure: `DatabaseUnavailable` → HTTP 503 `DATABASE_UNAVAILABLE`, counter `db_pool_acquire_timeouts_total`, log `db_pool_acquire_timeout` with the pool snapshot. This is the observable symptom of a future "pool exhaustion" incident.

#### Health checks — `health.py`
* Liveness and readiness are separated on purpose: Docker restarts a container when `/health` fails (process dead), while `/ready` failing means "up but a dependency is down" — restarting would not help, and agents need to tell the two apart.
* Checks are registered per service in `on_startup` with a `critical` flag. A non-critical dependency (e.g. payment-service for the order-service) can be down without the service reporting not-ready, because it can still serve reads.
* The background probe in `app.py` calls `run_checks()` every 15 s, which is what keeps `service_ready` and `service_dependency_up` accurate in Prometheus.

#### Shared models and middleware
* There are no shared *domain* models on purpose: each service owns its Pydantic contract (`schemas.py`). Cross-service payloads are plain JSON dicts validated on the receiving side.
* `errors.py` is the shared *error* model. `app.py` installs the handlers.
* `RequestContextMiddleware` is the only application middleware; FastAPI's OTel middleware wraps it.

#### Events — `events.py`
* Described in §10. Producer and consumer share the message format and the trace-context convention (`ctx_traceparent`).

#### Faults — `faults.py`
* Described in §16.

### 4.3 How a service is assembled (the same in all four)

```mermaid
flowchart LR
    S["settings = Settings()"] --> C["create_app(settings, title, on_startup, on_shutdown)"]
    C --> L["configure_logging"]
    C --> T["setup_tracing + instrument httpx/asyncpg/redis"]
    C --> H["/health /ready /metrics [/internal/faults]"]
    C --> E["exception handlers"]
    C --> M["RequestContextMiddleware + FastAPI OTel"]
    C --> R["app.include_router(business router)"]
    R --> U["run(app, settings) → uvicorn"]
    U --> ST["lifespan: log config → on_startup (pool, clients, bus, consumer, jobs) → readiness probe"]
```

---

## 5. API Gateway

Source: `sandbox/api_gateway/app/main.py` (162 lines). Container `api-gateway`, host port `8080`.

### 5.1 Role

A backend-for-frontend written in FastAPI rather than a generic reverse proxy so
that it is instrumented exactly like the other services and is itself a
fault-injection point. It exposes a deliberately small, explicit surface: nothing
that is not declared here is reachable from outside.

### 5.2 Endpoints and routing

| Gateway route | Method | Upstream | Upstream path | Client / timeout |
|---|---|---|---|---|
| `/api/v1/products` | GET | inventory-service | `/products` (query string forwarded) | `inventory`, 5 s |
| `/api/v1/products/categories` | GET | inventory-service | `/products/categories` | `inventory`, 5 s |
| `/api/v1/products/{product_id}` | GET | inventory-service | `/products/{id}` | `inventory`, 5 s |
| `/api/v1/orders` | POST | order-service | `/orders` | `orders`, 15 s |
| `/api/v1/orders` | GET | order-service | `/orders` | `orders`, 15 s |
| `/api/v1/orders/{order_id}` | GET | order-service | `/orders/{id}` | `orders`, 15 s |
| `/api/v1/orders/{order_id}/cancel` | POST | order-service | `/orders/{id}/cancel` | `orders`, 15 s |
| `/api/v1/orders/{order_id}/summary` | GET | order-service **and** payment-service in parallel | `/orders/{id}?include_events=true` + `/payments?order_id=` | `orders` 15 s, `payments` 5 s |
| `/api/v1/customers` | GET | order-service | `/customers` | `orders` |
| `/api/v1/customers/sample` | GET | order-service | `/customers/sample` | `orders` |
| `/api/v1/customers/{customer_id}` | GET | order-service | `/customers/{id}` | `orders` |
| `/api/v1/customers/{customer_id}/orders` | GET | order-service | `/customers/{id}/orders` | `orders` |
| `/api/v1/payments/{payment_id}` | GET | payment-service | `/payments/{id}` | `payments`, 5 s |

Path parameters are typed `UUID`, so a malformed id is rejected with 422 at the
gateway without touching a backend. Route ordering matters: `/products/categories`
and `/customers/sample` are declared before the `{id}` routes so FastAPI matches
the literal first.

`/health`, `/ready`, `/metrics` and `/docs` come from `create_app()`.

### 5.3 The `_proxy` helper

1. Copies only three inbound headers: `Idempotency-Key`, `Accept-Language`, `X-Forwarded-For`. `X-Request-ID` is *not* copied here — `ServiceClient` adds it from contextvars, which is the value the middleware generated or accepted.
2. For POST/PUT/PATCH it reads the body and parses it as JSON; invalid JSON is answered locally with 400 `INVALID_JSON`.
3. Calls `client.request(method, path, json=body, params=query, headers=...)`.
4. If the upstream returned ≥ 500 it raises `UpstreamError`, which the shared handler turns into 503 `DEPENDENCY_UNAVAILABLE` (with `target` and `error_type` in `details`). Any other status — including 404/409/422 from the backend — is returned to the client verbatim with the upstream content type. This is why `ORDER_NOT_FOUND` or `INSUFFICIENT_STOCK` bodies arrive unchanged at the client (verified by `tests/integration/test_api_flow.py::test_error_contract`).

### 5.4 Timeout behaviour

Per-client timeouts are set when the clients are built in `on_startup`:
`order_timeout_s=15` (a checkout may legitimately wait for a reservation plus a
PSP call plus one PSP retry), `inventory_timeout_s=5`, `payment_timeout_s=5`.
Connect timeout is always `min(2, timeout)`. A timeout becomes
`UpstreamError(error_type="timeout")` → 503, `http_client_errors_total{target,error_type="timeout"}` increments and `upstream_timeout` is logged.

### 5.5 Retry behaviour

The gateway inherits `ServiceClient` policy with the default `max_retries=2`:

* GETs are retried on transport errors and 502/503/504.
* `POST /api/v1/orders` is retried **only when the client sent an `Idempotency-Key`** (forwarded by `_proxy`); the order-service replays the same order for the same key, so the retry is safe.
* `POST /orders/{id}/cancel` carries no key and is never retried (the operation is idempotent server-side anyway, but the client does not know that).

### 5.6 Request-ID and trace propagation

* Inbound: `RequestContextMiddleware` accepts `X-Request-ID` or generates a uuid4; it is echoed on the response.
* Outbound: `ServiceClient.request()` reads `request_id` from structlog contextvars and adds the header.
* Trace: the FastAPI instrumentation reads an inbound `traceparent` if present (tests use this to pick the trace id), else starts a new trace; the httpx instrumentation injects `traceparent` on every upstream call. No gateway code handles this explicitly.

### 5.7 Error handling summary

| Situation | Response |
|---|---|
| Upstream 4xx with an `error` body | passed through unchanged |
| Upstream 5xx | 503 `DEPENDENCY_UNAVAILABLE`, `details.target`, `details.error_type="http_5xx"` |
| Upstream timeout / connection refused (after retries) | 503 `DEPENDENCY_UNAVAILABLE`, `error_type="timeout"` / `"connection_error"` |
| Bad path parameter type / bad JSON | 422 `VALIDATION_FAILED` / 400 `INVALID_JSON` |
| Unexpected exception | 500 `INTERNAL_ERROR` |

### 5.8 Health and readiness

`/health` is always 200 while the process runs. `/ready` runs `GET /health` on
each of the three upstream clients (2 s timeout, no retries). `order-service` and
`inventory-service` are registered as **critical**, `payment-service` as
**non-critical** (`critical=(c.target != "payment-service")`): the gateway stays
ready when only payments are down because browsing and order tracking still work.
(`docs/service-topology.md` describes downstream services as non-critical for the
gateway; the code makes two of them critical — trust the code.)

### 5.9 Metrics, logs, traces produced by the gateway

* Metrics: `http_requests_total{service="api-gateway",route="/api/v1/orders",…}`, `http_request_duration_seconds`, `http_requests_in_progress`, `http_client_*{target="order-service"|"inventory-service"|"payment-service"}`, `service_ready`, `service_dependency_up{dependency}`, `service_info`. No DB or event metrics (the gateway has neither).
* Logs: `http_request` per request; `upstream_retry`, `upstream_timeout`, `upstream_unreachable`, `dependency_failed` on trouble; `readiness_changed` on transitions.
* Traces: a root `SERVER` span named like `POST /api/v1/orders` plus one `CLIENT` span per upstream call.

### 5.10 One complete example: `GET /api/v1/orders/{id}/summary`

1. Client sends `GET /api/v1/orders/2b1e…/summary` with no headers.
2. Middleware generates `request_id=7f63…`, binds it, increments in-progress. The OTel middleware started span `GET /api/v1/orders/{order_id}/summary` with a new trace id `0e4c…`.
3. `order_summary()` runs `asyncio.gather` on two `get_json` calls. Each sends `X-Request-ID: 7f63…` and `traceparent: 00-0e4c…-<span>-01`.
4. order-service returns the order with its `events` list; payment-service returns the list of payments for the order (each with `attempts`).
5. If the order does not exist, order-service returns 404 `{"error":{"code":"ORDER_NOT_FOUND",…}}`; `get_json` raises `UpstreamError(status_code=404, body=…)`; the shared handler returns that body with status 404. The gateway logs `http_request … status_code=404` at warning level.
6. On success the gateway responds `200 {"order": …, "payments": […]}` with header `x-request-id: 7f63…`; metrics record the route template; the trace shows one server span and two overlapping client spans.

---

## 6. Order Service

Sources: `sandbox/order_service/app/{main,service,repository,schemas,settings}.py`. Container `order-service`, host port `8001`, schema `orders`, role `orders_svc`.

### 6.1 Endpoints

| Route | Behaviour |
|---|---|
| `POST /orders` | Checkout saga. 201 with the `Order`; 200 when an `Idempotency-Key` replay returns the existing order. |
| `GET /orders?customer_id&status&limit&offset` | Paged list (`limit` 1–100). |
| `GET /orders/{id}?include_events` | One order with items, optionally with its `order_events` timeline. |
| `POST /orders/{id}/cancel` | Cancel with refund when needed; 200; 409 `ORDER_STATE_CONFLICT` if not cancellable. |
| `GET /customers`, `GET /customers/sample?n`, `GET /customers/{id}`, `GET /customers/{id}/orders` | Customer reads; `sample` uses `TABLESAMPLE BERNOULLI (5)` so the traffic generator gets a random population cheaply. |

### 6.2 Order creation and the checkout saga (`OrderService.create_order`)

```mermaid
stateDiagram-v2
    [*] --> ReplayCheck: POST /orders
    ReplayCheck --> Return200: idempotency key already used
    ReplayCheck --> ValidateCustomer
    ValidateCustomer --> Reject404: unknown customer
    ValidateCustomer --> ReserveStock: POST inventory /reservations
    ReserveStock --> Reject404_409_503: product unknown / insufficient stock / inventory down
    ReserveStock --> PersistOrder: 201 reservation (prices, total)
    PersistOrder --> Charge: INSERT orders PENDING_PAYMENT + items + event (one tx)
    Charge --> Settle: 201 payment (CAPTURED | DECLINED | FAILED)
    Charge --> Pending503: payment-service unreachable / timeout / 5xx
    Settle --> CONFIRMED: CAPTURED → publish order.confirmed
    Settle --> PAYMENT_FAILED: DECLINED/FAILED → publish order.payment_failed
    Pending503 --> Reconciler: order stays PENDING_PAYMENT
```

Step by step, with the reasoning:

1. **Idempotency first.** If an `Idempotency-Key` header is present and `orders.idempotency_key` already holds it, the stored order is returned with `created=False` (HTTP 200) and `order_replayed` is logged. The key is a `UNIQUE` column, so even a race between two identical requests ends with one order (the second insert fails on the constraint and surfaces as a 500 — acceptable for the sandbox).
2. **Validate the customer** with `customers.get`; a miss is 404 `CUSTOMER_NOT_FOUND` before anything is reserved.
3. **Reserve stock synchronously.** `POST /reservations` with `order_id` (generated client-side by the order-service, so it can be used as the reservation idempotency key) and the items; timeout 3 s; `Idempotency-Key = order_id` makes the call retryable. The inventory service is the price source of truth: unit prices, line totals and `total_amount` come back in the reservation. A failure here produces **no order row**; the reason label of `orders_rejected_total{reason}` is `insufficient_stock`, `product_not_found`, `timeout`, `connection_error` or `http_5xx`, and `checkout_duration_seconds{outcome="rejected"}` is observed.
4. **Persist the order** in one transaction: `orders` row with `status='PENDING_PAYMENT'`, `payment_status='PENDING'`, `reservation_id`, `idempotency_key`; `order_items` rows; an `order_created` audit event. Business metrics: `checkouts_total`, `orders_total{status="PENDING_PAYMENT"}`, `order_items_per_order`, `order_amount`.
5. **Charge** via `POST /payments` with `Idempotency-Key = order:<order_id>`, timeout 8 s (the PSP is allowed to be slow: median 120 ms but timeouts at 3 s plus one retry). If payment-service is unreachable, times out or returns 5xx, the order is left `PENDING_PAYMENT` with `failure_reason="payment_service_<error_type>"`, `checkout_duration_seconds{outcome="payment_unavailable"}` is observed, `checkout_payment_unavailable` is logged at error level and the client gets 503 `DEPENDENCY_UNAVAILABLE` with the `order_id` in `details` — the customer can poll the order later; the reconciler will settle it.
6. **Settle** (`_settle`): map the payment status to an order transition and an event — `CAPTURED → CONFIRMED / PAID / order.confirmed`, `DECLINED → PAYMENT_FAILED / DECLINED / order.payment_failed`, `FAILED → PAYMENT_FAILED / FAILED / order.payment_failed`. The update is optimistic (`WHERE status='PENDING_PAYMENT'`), so a concurrent settle (e.g. from the reconciler) cannot double-apply. Only when the row actually changed are metrics incremented (`orders_total{status}`, `order_value_total` for confirmed orders) and the event published.
7. `checkout_completed` is logged with the outcome and `duration_ms`; `checkout_duration_seconds{outcome="confirmed"|"payment_failed"}` is observed.

### 6.3 Saga-like behaviour and compensation

This is a synchronous orchestration saga with asynchronous compensation:

| Step fails | Compensation |
|---|---|
| Reservation | nothing to undo (no order yet). |
| Order insert | the reservation is orphaned; the inventory **expiry sweeper** releases it after `reservation_ttl_seconds` (900 s). |
| Payment call | order stays `PENDING_PAYMENT`; the **reconciler** later asks payment-service what happened (`GET /payments?order_id=`) and settles; after `abandon_pending_after_s` (900 s) with no final payment it marks the order `FAILED` and publishes `order.cancelled` so stock is released. |
| Event publish (Redis down) | the order is already committed; the exception propagates as a 500 to the client, while the reservation is left `RESERVED` until the sweeper expires it. There is no outbox table (documented limitation, §21). |

### 6.4 Idempotency guarantees

* `POST /orders`: client-supplied `Idempotency-Key` (unique column). Replays return the existing order (the body is not compared against the original — a documented simplification).
* `POST /reservations`: `order_id` (unique in `inventory.reservations`) — the inventory service returns the existing reservation on replay.
* `POST /payments`: `order:<order_id>` — one payment per order at most; payment-service uses `INSERT … ON CONFLICT (idempotency_key) DO NOTHING`.
* State transitions: `update_status(expected_status=…)` makes every transition conditional; `version` is bumped on each change.

### 6.5 Database operations (schema `orders`)

| Operation label | SQL (abridged) | Where |
|---|---|---|
| `customers.get`, `customers.count`, `customers.list`, `customers.sample` | simple reads | customer endpoints, checkout |
| `orders.get_by_key` | `SELECT * FROM orders WHERE idempotency_key=$1` | replay check |
| `orders.insert`, `order_items.insert` (executemany), `order_events.insert` | one transaction | step 4 |
| `orders.update_status` | `UPDATE … SET status, payment_status=coalesce, payment_id=coalesce, failure_reason, version+1, updated_at WHERE order_id AND (expected IS NULL OR status=expected) RETURNING order_id` | settle, cancel, reconcile |
| `orders.get`, `order_items.list`, `order_events.list` | hydrate | reads |
| `orders.list` | dynamic `WHERE customer_id / status`, `ORDER BY created_at DESC LIMIT/OFFSET` | lists |
| `orders.list_stale_pending` | `status='PENDING_PAYMENT' AND updated_at < now() - $1` | reconciler |
| `orders.advance_fulfilment` | CTE `FOR UPDATE SKIP LOCKED` batch + `UPDATE … RETURNING` | fulfilment |
| `order_events.insert_batch` | `INSERT … SELECT unnest($1::uuid[])` | fulfilment |
| `orders.status_counts` | `GROUP BY status` over the last day | gauges |

### 6.6 Audit trail

`orders.order_events` is append-only. Every transition inserts one row:
`order_created` at insert, then `order_confirmed` / `order_payment_failed` /
`order_cancelled` / `order_failed` / `order_shipped` / `order_delivered` from
`update_status` and `advance_fulfilment`. `GET /orders/{id}?include_events=true`
(used by the gateway summary) returns them in `event_id` order. The seeder
produces the same timeline for historical orders so the table looks consistent.

### 6.7 Reconciliation and fulfilment (background jobs in `main.py`)

| Job | Interval | What it does |
|---|---|---|
| `reconcile_pending` | 30 s | Loads up to 50 `PENDING_PAYMENT` orders older than 20 s; for each, `GET /payments?order_id=` (no retries); if a final payment exists → `_settle()`; else if the order is older than 900 s → `FAILED` + `order.cancelled`; if payment-service is unreachable it stops and retries next tick. Each order is wrapped in a `reconcile_order` span. Logs `orders_reconciled`. |
| `fulfilment` | 60 s | `CONFIRMED → SHIPPED` after 120 s and `SHIPPED → DELIVERED` after 300 s, 200 rows per batch with `SKIP LOCKED` (so several replicas could run it). Increments `orders_total{status="SHIPPED"|"DELIVERED"}`, logs `fulfilment_advanced`. This is deliberate background write load. |
| `gauges` | 15 s | `orders_by_status_24h{status}` and `orders_pending_payment` from `status_counts()`. |

### 6.8 Cancellation (`cancel_order`)

Allowed from `CONFIRMED`, `PENDING_PAYMENT`, `PAYMENT_FAILED`; already
`CANCELLED` is idempotent (returns 200, unchanged); `SHIPPED`/`DELIVERED`/`FAILED`
give 409 `ORDER_STATE_CONFLICT`. For a `CONFIRMED` order with a `payment_id`, the
refund (`POST /payments/{id}/refund`, one retry) is executed **before** the DB
transaction — the code comment explains why: never hold row locks across a
network call. If the refund fails the order is *not* cancelled (503). The
transition is optimistic on the previous status; success increments
`orders_total{status="CANCELLED"}` and `order_cancellations_total{previous_status}`
and publishes `order.cancelled` for `CONFIRMED` (inventory restocks) and
`PENDING_PAYMENT` (inventory releases) — not for `PAYMENT_FAILED`, whose stock was
already released.

### 6.9 Calls to Payment and Inventory

| Call | Timeout | Retries | Idempotency |
|---|---|---|---|
| `POST inventory /reservations` | 3 s | 2 (key present) | `order_id` |
| `POST payment /payments` | 8 s | 2 (key present) | `order:<order_id>` |
| `GET payment /payments?order_id=` | 8 s | 0 (explicit `retries=0`, reconciler) | n/a |
| `POST payment /payments/{id}/refund` | 8 s | 1 (explicit; no key, but `retries=1` is passed — note `ServiceClient` only honours retries for *safe* calls, and a keyless POST is not safe, so effectively 0) | server-side idempotent |

### 6.10 Redis Streams usage

order-service is a **producer only**. `EventBus.publish()` is called from `_settle`
(`order.confirmed` / `order.payment_failed`), `cancel_order` (`order.cancelled`) and
`reconcile_pending` (`order.cancelled` with reason `payment_never_completed`). The
message `key` is the order id. The bus's `ping()` is a critical readiness check.

### 6.11 Failure handling matrix

| Failure | HTTP to caller | Order state | Metrics / logs |
|---|---|---|---|
| Unknown customer | 404 `CUSTOMER_NOT_FOUND` | none | `http_request` warning |
| Unknown/inactive product | 404 `PRODUCT_NOT_FOUND` (passed through from inventory) | none | `orders_rejected_total{reason="product_not_found"}`, `checkout_rejected` |
| Insufficient stock | 409 `INSUFFICIENT_STOCK` with `details.items[]` | none | `orders_rejected_total{reason="insufficient_stock"}` |
| Inventory unreachable/slow | 503 `DEPENDENCY_UNAVAILABLE` | none | `orders_rejected_total{reason="timeout"|"connection_error"}`, `upstream_timeout` |
| Payment declined/failed | 201 with `status=PAYMENT_FAILED` | `PAYMENT_FAILED` | `orders_total{status="PAYMENT_FAILED"}`, `order_payment_failed` warning, event published |
| Payment-service unreachable | 503 `DEPENDENCY_UNAVAILABLE` (+ `order_id`) | `PENDING_PAYMENT` | `checkout_duration_seconds{outcome="payment_unavailable"}`, `checkout_payment_unavailable` error |
| Redis down at publish | 500 `INTERNAL_ERROR` | already `CONFIRMED`/`PAYMENT_FAILED` | `unhandled_exception`; reservation left to expire |
| DB pool exhausted | 503 `DATABASE_UNAVAILABLE` | depends on step | `db_pool_acquire_timeouts_total`, `db_pool_acquire_timeout` |

### 6.12 Complete order lifecycle

```mermaid
stateDiagram-v2
    [*] --> PENDING_PAYMENT: POST /orders (after reservation)
    PENDING_PAYMENT --> CONFIRMED: payment CAPTURED (checkout or reconciler)
    PENDING_PAYMENT --> PAYMENT_FAILED: payment DECLINED / FAILED
    PENDING_PAYMENT --> FAILED: reconciler, no final payment after 900 s
    PENDING_PAYMENT --> CANCELLED: POST /cancel
    CONFIRMED --> SHIPPED: fulfilment job, 120 s
    SHIPPED --> DELIVERED: fulfilment job, 300 s
    CONFIRMED --> CANCELLED: POST /cancel (refund first, stock restocked)
    PAYMENT_FAILED --> CANCELLED: POST /cancel (no event)
    SHIPPED --> SHIPPED: cancel → 409
    DELIVERED --> DELIVERED: cancel → 409
```

`payment_status` follows: `PENDING` → `PAID` | `DECLINED` | `FAILED`; `PAID` → `REFUNDED` on cancellation of a confirmed order. The CHECK constraints in `0002_orders.sql` enforce the allowed vocabularies.

---

## 7. Payment Service

Sources: `sandbox/payment_service/app/{main,service,provider,schemas,settings}.py`. Container `payment-service`, host port `8002`, schema `payments`, role `payments_svc`.

### 7.1 What is real and what is simulated

| Real infrastructure | Simulation |
|---|---|
| The FastAPI service, its HTTP API, its PostgreSQL schema, connection pool, metrics, logs and spans. | The Payment Service Provider. `SyntheticProvider.authorize()` is an in-process coroutine; there is **no network hop**. Latency, declines, timeouts and provider errors are drawn from configurable distributions. |
| Idempotent payment creation, attempt journal, refunds. | Provider references (`psp_<12 hex>`) and auth codes are random strings. |
| The `psp.authorize` span with `peer.service="synthetic-psp"` — Tempo therefore draws `synthetic-psp` as an external node in the service graph. | No settlement, no webhooks, no 3-D Secure round trip. |

The simulation is intentionally *shaped like* a real PSP as seen from the caller, so
that future incidents ("PSP degraded") can be produced by changing the provider
environment variables rather than code.

### 7.2 Payment lifecycle

```mermaid
stateDiagram-v2
    [*] --> PENDING: INSERT payments ON CONFLICT DO NOTHING
    PENDING --> CAPTURED: provider approved
    PENDING --> DECLINED: provider declined (reason)
    PENDING --> FAILED: provider timeout / error on every attempt
    CAPTURED --> REFUNDED: POST /payments/{id}/refund
```

`PaymentService.create()` in detail:

1. Compute the idempotency key: the header if present, else `order:<order_id>` (the same convention the order-service uses).
2. `INSERT INTO payments … status='PENDING' … ON CONFLICT (idempotency_key) DO NOTHING RETURNING *`. If nothing is returned, this is a replay: load the existing row; if it is still `PENDING` (another request is mid-flight) answer 409 `PAYMENT_IN_PROGRESS`, otherwise return the existing payment with 200 and log `payment_replayed`.
3. Log `payment_started`.
4. Loop `attempt_no` from 1 to `provider_max_attempts` (2):
   * `provider.authorize(amount, currency, method, reference=payment_id)`.
   * On `ProviderResult`: insert a `payment_attempts` row (`outcome`, `provider_latency_ms`, `provider_response` JSON) and stop — `approved → CAPTURED` with `provider_ref`, `declined → DECLINED` with the decline reason. **Declines are not retried**; only transport-like failures are.
   * On `ProviderTimeout`: record an attempt with outcome `timeout` and latency `provider_timeout_ms`, set reason `provider_timeout`, log `payment_provider_timeout`, loop.
   * On `ProviderError`: record an attempt with outcome `error`, reason `provider_error`, log `payment_provider_error`, loop.
   * If both attempts fail, the status stays at its initial value `FAILED`.
5. `UPDATE payments SET status, provider_ref, failure_reason, updated_at … RETURNING *`.
6. Metrics: `payments_total{status,payment_method}`, `payment_amount_total{status,currency}`, and for non-captured `payment_failures_total{reason}`; logs `payment_captured` (info) or `payment_failed` (warning).

Note that none of this runs inside a long DB transaction: the insert, the attempt
rows and the final update are separate statements, so a slow PSP never holds a
PostgreSQL connection or row lock — the pool stays available to other requests.

### 7.3 Synthetic PSP behaviour (`provider.py`)

| Characteristic | Implementation | Default |
|---|---|---|
| Latency | `lognormvariate(0, sigma) × median`, clamped to [20 ms, 5 s] | median 120 ms, sigma 0.45 (p99 ≈ 4× median) |
| Timeout | with probability `provider_timeout_rate` the coroutine sleeps `provider_timeout_ms` then raises `ProviderTimeout` | 0.4 %, 3 000 ms |
| Provider error | after the normal latency, with probability `provider_error_rate` raises `ProviderError("… HTTP 502")` | 0.3 % |
| Decline | after latency, with probability `decline_rate(method, amount)`; reason drawn from `DECLINE_REASONS` (`insufficient_funds` 45 %, `card_declined` 25 %, `fraud_suspected` 10 %, `expired_card` 10 %, `3ds_authentication_failed` 10 %) | card 3.5 %, paypal 2 %, bank_transfer 1 %, wallet 2.5 %; +3 % above 500 EUR |
| Approval | otherwise; returns `provider_ref = psp_<12 hex>` | — |

A single random roll decides timeout vs error vs normal so the rates are additive
and independent from the decline roll. Every call runs inside a `CLIENT` span
`psp.authorize` with attributes `peer.service`, `payment.method`, `payment.amount`,
`payment.currency`, and `psp.outcome` (+ `psp.decline_reason` / `psp.reference`).
The span's duration *is* the simulated latency, so a trace of a slow checkout shows
exactly how much time was spent "at the PSP". Metrics
`payment_provider_requests_total{provider,outcome}` and
`payment_provider_request_duration_seconds{provider}` are recorded in a `finally`
so timeouts are counted too.

### 7.4 Retry behaviour

* Inside payment-service: one retry (`provider_max_attempts=2`) on timeout/error only.
* From order-service: the `POST /payments` call carries an `Idempotency-Key`, so `ServiceClient` may retry on transport errors/502-504; the idempotent insert guarantees a retry cannot create a second payment, and the `PENDING → 409 PAYMENT_IN_PROGRESS` rule guarantees a retry cannot observe a half-processed one.

### 7.5 Persistence

* `payments.payments`: one row per order (unique key), amount, currency, method, status, provider, `provider_ref`, `failure_reason`, timestamps. Indexes on `order_id`, `created_at`, `(status, created_at)`.
* `payments.payment_attempts`: `attempt_no`, `outcome` (`approved|declined|timeout|error`), `provider_latency_ms`, `provider_response` JSONB. This is the audit trail of every provider interaction, including retries. The gateway's `/summary` endpoint exposes it, and `tests/integration/test_api_flow.py` asserts attempts exist.

### 7.6 Refunds

`refund()` locks the payment row `FOR UPDATE` inside a transaction, returns 200
unchanged when already `REFUNDED`, 409 `PAYMENT_STATE_CONFLICT` unless `CAPTURED`,
otherwise updates to `REFUNDED`, increments `payment_refunds_total` and
`payment_amount_total{status="REFUNDED"}`, logs `payment_refunded`. There is no
provider call for refunds (simplification).

### 7.7 Endpoints

| Route | Notes |
|---|---|
| `POST /payments` | 201 created / 200 replay / 409 in progress / 422 validation |
| `GET /payments?order_id=` | list for an order (required query parameter) |
| `GET /payments/{id}` | one payment with attempts |
| `POST /payments/{id}/refund` | 200; idempotent |

Readiness: `postgres` only (the PSP is in-process, so there is nothing else to check).

### 7.8 Metrics, logs, traces

* Metrics: RED + DB families, `payments_total`, `payment_failures_total`, `payment_amount_total`, `payment_refunds_total`, `payment_provider_requests_total`, `payment_provider_request_duration_seconds`.
* Logs: `payment_started`, `payment_captured`, `payment_failed`, `payment_replayed`, `payment_provider_timeout`, `payment_provider_error`, `payment_refunded`, plus `http_request` and DB lines.
* Traces: server span `POST /payments`, asyncpg spans (`INSERT`, `UPDATE`), `psp.authorize` client span(s) — two of them when a retry happened.

---

## 8. Inventory Service

Sources: `sandbox/inventory_service/app/{main,routes,repository,schemas,settings}.py`. Container `inventory-service`, host port `8003`, schema `inventory`, role `inventory_svc`.

### 8.1 Stock model

Two counters per product: `stock_on_hand` (physical units) and `stock_reserved`
(units held by unpaid orders). `available = stock_on_hand − stock_reserved` is
computed in SQL (`_PRODUCT_COLS`) and exposed as `stock_available`. The table
constraint `CHECK (stock_reserved <= stock_on_hand)` makes over-reservation
impossible even if application logic had a bug.

`stock_movements` is a ledger: every change appends a row with `delta`, `reason`
(`seed | reserve | commit | release | expire | restock`) and `order_id`, so the
current counters can always be recomputed (this is what
`tests/unit/test_generator.py::test_stock_ledger_consistent` checks for seeded data).

### 8.2 Reservations (`InventoryRepository.reserve`)

1. Merge duplicate product lines and **sort product ids** — every transaction locks rows in the same order, which is what prevents deadlocks between concurrent checkouts touching overlapping products.
2. Open a transaction; if a reservation for this `order_id` already exists, return it with `created=False` (idempotent replay → HTTP 200).
3. `SELECT product_id, name, price, is_active, stock_on_hand − stock_reserved AS available FROM products WHERE product_id = ANY($1) ORDER BY product_id FOR UPDATE` — **row-level locks** on exactly the products involved.
4. Unknown or inactive products → 404 `PRODUCT_NOT_FOUND` with the offending ids (`inventory_reservations_total{outcome="product_not_found"}`).
5. Any line with `available < requested` → 409 `INSUFFICIENT_STOCK` with `details.items[] = {product_id, requested, available}` (`outcome="insufficient_stock"`, log `reservation_rejected`). Because the rows are locked, the check-then-update is race-free.
6. Insert `reservations` (`status='RESERVED'`, `expires_at = now + ttl`), `reservation_items` (with the unit price at reservation time — the order's price is frozen here), `UPDATE products SET stock_reserved += qty`, and `stock_movements(delta = −qty, reason='reserve')`.
7. Commit, then `outcome="reserved"` and log `reservation_created`. The response includes `items[].unit_price`, `line_total` and `total_amount`, which the order-service copies into the order.

The transaction contains only SQL — no network calls — so locks are held for a few milliseconds.

### 8.3 Transitions (`_transition`) and the event consumer

`_transition(tx, reservation_id | order_id, target, reason)` locks the reservation
row `FOR UPDATE` and applies:

| Current → target | Stock effect | Ledger reason | Outcome label |
|---|---|---|---|
| `RESERVED → COMMITTED` | `stock_on_hand −= qty`, `stock_reserved −= qty` | `commit` | `committed` |
| `RESERVED → RELEASED` | `stock_reserved −= qty` | `release` | `released` |
| `RESERVED → EXPIRED` | `stock_reserved −= qty` | `expire` | `expired` |
| `COMMITTED → RELEASED` (cancel after confirmation) | `stock_on_hand += qty` | `restock` | `restocked` |
| already at target | no-op, returns the row (redelivery safe) | — | — |
| any other | 409 `RESERVATION_STATE_CONFLICT` | — | — |

Handlers registered in `main.py`:

| Event type | Handler | Effect |
|---|---|---|
| `order.confirmed` | `repo.commit_by_order(order_id)` | reservation `COMMITTED`, stock leaves the warehouse |
| `order.payment_failed` | `repo.release_by_order(order_id)` | reservation `RELEASED` |
| `order.cancelled` | `repo.release_by_order(order_id)` | `RELEASED` if still reserved, `restock` if it had been committed |

Idempotency matters here because Redis Streams deliver at least once: the
"already at target" branch makes a redelivered `order.confirmed` harmless.

### 8.4 Redis Stream consumer configuration

`EventConsumer(bus, group="inventory-service", consumer_name=<hostname>, handlers=…, dlq_stream="orders.events.dlq", max_delivery_attempts=5, faults=ctx.faults)` with the library defaults `batch_size=10`, `block_ms=2000`. Mechanics (from `sre_common/events.py`):

* **Group creation** at start: `XGROUP CREATE orders.events inventory-service 0 MKSTREAM` — the group starts from the beginning of the stream on first creation so nothing published before the consumer came up is lost; `BUSYGROUP` on restart is ignored.
* **Read loop:** `XREADGROUP GROUP inventory-service <host> COUNT 10 BLOCK 2000 STREAMS orders.events >` — only never-delivered messages.
* **Reclaim (retries):** every 15 s `XAUTOCLAIM … MIN-IDLE 30000 COUNT 50` takes over messages that were delivered (to this or a dead consumer) but not acknowledged within 30 s and re-handles them with the real `times_delivered` from `XPENDING`.
* **Acknowledgement:** `XACK` after the handler succeeds; unknown event types are acked immediately (`status="ignored"`).
* **DLQ:** when a handler raises and `delivery_count >= 5`, the original fields plus `error` are `XADD`ed to `orders.events.dlq` (max ~10 000 entries) and the message is acked so it stops blocking the pending list; `events_consumed_total{status="dead_lettered"}` and `event_dead_lettered` (error log). Before that, failures are `status="error"` with a warning `event_processing_failed`, and the message waits for the next reclaim.
* **Lag metrics:** every 5 s `XINFO GROUPS` → `event_consumer_lag` (entries not yet delivered to the group) and `event_consumer_pending` (delivered, not acked). `EventConsumerLagging` alerts above 100 for 2 minutes.
* **Resilience:** Redis connection errors are logged (`event_consumer_redis_error`) and retried after 2 s; any other exception in the loop is logged and the loop continues.

### 8.5 Reservation expiration

`expire_stale()` runs every 30 s: selects up to 100 `RESERVED` reservations with
`expires_at < now()` and transitions each to `EXPIRED` in its own transaction
(`Conflict` is swallowed — someone else transitioned it first). Log
`reservations_expired` with the count. TTL is 900 s, the same value as the
order-service's `abandon_pending_after_s`, so an abandoned order and its
reservation resolve on the same horizon. Live data shows this path is exercised:
the ledger contains `expire` movements (116 at the time of writing).

### 8.6 Concurrency handling summary

* Row locks in a stable order (`ORDER BY product_id FOR UPDATE`) for reservations.
* `FOR UPDATE` on the reservation row for transitions.
* DB CHECK constraints as the last line of defence.
* Idempotent handlers for at-least-once delivery.
* `lock_timeout=10s` and `idle_in_transaction_session_timeout=60s` in `postgresql.conf` bound the damage of any future lock-related incident.

### 8.7 Persistence

Tables `suppliers`, `products`, `reservations`, `reservation_items`,
`stock_movements` (see §9). Indexes: partial `products(category) WHERE is_active`
(category browsing hits only active products), `lower(name) text_pattern_ops`
(the `q=` prefix search uses `lower(name) LIKE 'x%'`), `reservations(status,
expires_at)` (the sweeper's query), `stock_movements(product_id, created_at)`.

### 8.8 Catalogue endpoints

`GET /products` builds a dynamic `WHERE` (`is_active`, optional `category`, prefix
`q`, `in_stock`) and runs a `count(*)` plus a page ordered by `name, product_id`
(deterministic pagination). `GET /products/categories` aggregates products and
available units per category. `GET /products/{id}` returns one product.

### 8.9 Metrics, logs, traces

* Metrics: RED + DB families, `inventory_reservations_total{outcome}` (`reserved`, `insufficient_stock`, `product_not_found`, `committed`, `released`, `expired`, `restocked`), gauges `inventory_reserved_units`, `inventory_low_stock_products` (available < 10), `inventory_out_of_stock_products` refreshed every 30 s, and the event family `events_consumed_total`, `event_processing_duration_seconds`, `event_consumer_lag`, `event_consumer_pending`.
* Logs: `reservation_created`, `reservation_rejected`, `reservation_committed|released|expired|restocked`, `reservations_expired`, `event_consumer_started`, `event_consumed`, `event_processing_failed`, `event_dead_lettered`.
* Traces: server spans for HTTP routes; `orders.events process` CONSUMER spans linked to the producing request, with asyncpg child spans.

---

## 9. PostgreSQL

Files: `sandbox/db/postgresql.conf`, `sandbox/db/init/01-roles.sh`, `sandbox/db/migrate.py`, `sandbox/db/migrations/000{1,2,3,4}_*.sql`. Image `postgres:16-alpine`, container `postgres`, host port `5432`, database `ecommerce`.

### 9.1 Schemas and ownership

| Schema | Owner role | Tables | Consumers |
|---|---|---|---|
| `orders` | `orders_svc` | `customers`, `orders`, `order_items`, `order_events` | order-service |
| `payments` | `payments_svc` | `payments`, `payment_attempts` | payment-service |
| `inventory` | `inventory_svc` | `suppliers`, `products`, `reservations`, `reservation_items`, `stock_movements` | inventory-service |
| `public` | `postgres` | `schema_migrations` | `migrate.py`; readable by `sre_readonly` |

No service has privileges on another service's schema. Cross-domain references
(`orders.orders.reservation_id`, `orders.orders.payment_id`,
`orders.order_items.product_id`, `payments.payments.order_id`,
`inventory.reservations.order_id`) are plain UUID columns **without foreign keys**
— the consistency between them is maintained by the saga and events, exactly as in
a real service-per-schema deployment.

### 9.2 ER diagram

```mermaid
erDiagram
    CUSTOMERS ||--o{ ORDERS : places
    ORDERS ||--|{ ORDER_ITEMS : contains
    ORDERS ||--o{ ORDER_EVENTS : "audit trail"
    ORDERS ||..o| PAYMENTS : "payment_id (soft ref)"
    ORDERS ||..|| RESERVATIONS : "reservation_id / order_id (soft ref)"
    PAYMENTS ||--o{ PAYMENT_ATTEMPTS : "provider calls"
    SUPPLIERS ||--o{ PRODUCTS : supplies
    RESERVATIONS ||--|{ RESERVATION_ITEMS : holds
    PRODUCTS ||--o{ RESERVATION_ITEMS : "reserved"
    PRODUCTS ||--o{ STOCK_MOVEMENTS : ledger
    ORDER_ITEMS }o..|| PRODUCTS : "product_id (soft ref)"

    CUSTOMERS {
        uuid customer_id PK
        text customer_code UK "CUST-000123"
        char2 country
        text segment "new|regular|vip|business"
        timestamptz created_at
    }
    ORDERS {
        uuid order_id PK
        uuid customer_id FK
        text status "PENDING_PAYMENT|CONFIRMED|PAYMENT_FAILED|SHIPPED|DELIVERED|CANCELLED|FAILED"
        text payment_status "PENDING|PAID|DECLINED|FAILED|REFUNDED|NOT_REQUIRED"
        char3 currency
        numeric total_amount
        int item_count
        uuid reservation_id
        uuid payment_id
        text failure_reason
        text idempotency_key UK
        int version
        timestamptz created_at
        timestamptz updated_at
    }
    ORDER_ITEMS {
        uuid order_id PK, FK
        smallint line_no PK
        uuid product_id
        int quantity
        numeric unit_price
        numeric line_total
    }
    ORDER_EVENTS {
        bigserial event_id PK
        uuid order_id FK
        text event_type
        jsonb payload
        timestamptz created_at
    }
    PAYMENTS {
        uuid payment_id PK
        uuid order_id
        text idempotency_key UK
        numeric amount
        char3 currency
        text payment_method "card|paypal|bank_transfer|wallet"
        text status "PENDING|CAPTURED|DECLINED|FAILED|REFUNDED"
        text provider
        text provider_ref
        text failure_reason
        timestamptz created_at
        timestamptz updated_at
    }
    PAYMENT_ATTEMPTS {
        bigserial attempt_id PK
        uuid payment_id FK
        smallint attempt_no
        text outcome "approved|declined|timeout|error"
        int provider_latency_ms
        jsonb provider_response
        timestamptz created_at
    }
    SUPPLIERS {
        uuid supplier_id PK
        text name
        char2 country
        smallint lead_time_days
    }
    PRODUCTS {
        uuid product_id PK
        text sku UK
        text name
        text category
        numeric price
        char3 currency
        int stock_on_hand
        int stock_reserved "CHECK: reserved at most on_hand"
        uuid supplier_id FK
        bool is_active
        timestamptz created_at
        timestamptz updated_at
    }
    RESERVATIONS {
        uuid reservation_id PK
        uuid order_id UK
        text status "RESERVED|COMMITTED|RELEASED|EXPIRED"
        timestamptz expires_at
        timestamptz created_at
        timestamptz updated_at
    }
    RESERVATION_ITEMS {
        uuid reservation_id PK, FK
        uuid product_id PK, FK
        int quantity
        numeric unit_price
    }
    STOCK_MOVEMENTS {
        bigserial movement_id PK
        uuid product_id FK
        int delta
        text reason "seed|reserve|commit|release|expire|restock"
        uuid order_id
        timestamptz created_at
    }
```

### 9.3 Roles and users

Created once by `01-roles.sh` (first initialisation of the `postgres-data` volume):

| Role | Purpose | Privileges |
|---|---|---|
| `postgres` (from `POSTGRES_USER`) | superuser | migrations (`db-migrate`), seeding (`seeder`) |
| `orders_svc`, `payments_svc`, `inventory_svc` | one per service | owner of its schema (via `AUTHORIZATION` in `0001`), default `search_path` set to its schema |
| `sre_readonly` | monitoring and future investigation agents | `pg_monitor`, `pg_read_all_stats`, `USAGE` on the three schemas, default `SELECT` on their tables, `SELECT` on `schema_migrations`; used by `postgres-exporter` and by the `tests` container (`DATABASE_URL`) |

`tests/integration/test_platform.py::test_readonly_role_cannot_write` proves the
read-only role really cannot `UPDATE`.

### 9.4 Indexes and constraints (why each exists)

| Object | Reason |
|---|---|
| `orders (customer_id, created_at DESC)` | `GET /customers/{id}/orders` and `list_orders(customer_id)` |
| `orders (status, updated_at)` | reconciler (`PENDING_PAYMENT` older than …) and fulfilment batches |
| `orders (created_at)` | 24 h status gauges, seasonality queries |
| `orders.idempotency_key UNIQUE` | idempotent checkout |
| `order_items (product_id)` | future analytics ("which orders contain product X") |
| `order_events (order_id, created_at)` | timeline reads |
| `payments.idempotency_key UNIQUE` | idempotent payments |
| `payments (order_id)`, `(created_at)`, `(status, created_at)` | reconciler lookup, business queries |
| `products.sku UNIQUE`, `(category) WHERE is_active`, `lower(name) text_pattern_ops` | catalogue browsing and prefix search |
| `reservations.order_id UNIQUE` | idempotent reservations, `commit_by_order` |
| `reservations (status, expires_at)` | expiry sweeper |
| `stock_movements (product_id, created_at)` | ledger reads |
| CHECK constraints on statuses, quantities, amounts, `stock_reserved <= stock_on_hand` | invariants enforced independently of application code |

### 9.5 Migrations

`migrate.py` applies `NNNN_name.sql` files in lexical order, each in a
transaction, and records `(version, name, checksum)` in `public.schema_migrations`.
Re-running is a no-op; editing an applied file makes the runner exit 2 with
`migration_modified_after_apply`, which blocks the whole compose start-up chain
(services depend on `db-migrate` completing successfully). Each service migration
starts with `SET ROLE <svc>` so the tables are owned by the service role and
`sre_readonly` receives `SELECT` through the default privileges declared in
`0001`. All statements use `IF NOT EXISTS` (asserted by
`tests/unit/test_domain.py::test_migration_files_are_versioned_and_ordered`).

### 9.6 Connection pools

Each service holds one asyncpg pool of 2–10 connections (`DB_POOL_MIN/MAX` in
compose). Three services × 10 = 30 application connections at most, plus the
exporter, migrations/seeder when running, and `superuser_reserved_connections=3`
— comfortably below `max_connections=100`, but small enough that a future "pool
shrink" or "connection leak" incident is visible on the Database dashboard
(`db_pool_connections{state}` vs `pg_stat_activity_count` vs
`pg_settings_max_connections`).

Pool behaviour worth knowing:

* `max_inactive_connection_lifetime=300` — idle connections above `min` are closed after 5 min.
* `command_timeout` and the per-connection `SET statement_timeout` are both 15 s (service side); the server-wide `statement_timeout` in `postgresql.conf` is 30 s and acts as a ceiling for other clients.
* Acquire timeout 5 s → `DATABASE_UNAVAILABLE` 503.
* `application_name` = service name → visible in `pg_stat_activity.application_name` and in the log prefix.

### 9.7 Important `postgresql.conf` settings

| Setting | Value | Why |
|---|---|---|
| `max_connections` | 100 | modest on purpose: exhaustion must be observable |
| `shared_buffers` / `work_mem` / `effective_cache_size` | 128 MB / 4 MB / 512 MB | laptop sizing inside a 512 MB container limit |
| `shared_preload_libraries` | `pg_stat_statements` (max 5000, track all) | per-statement stats for the Database dashboard and future DB agent |
| `track_io_timing`, `track_functions` | on / all | richer statistics |
| `log_min_duration_statement` | 500 ms | slow queries appear in the Postgres log → Loki (`{service_name="postgres"} |~ "duration:"`) |
| `log_lock_waits`, `log_checkpoints`, `log_temp_files=0`, `log_autovacuum_min_duration=1000` | on | lock waits, checkpoints, every temp file and slow autovacuum are logged |
| `log_line_prefix` | `%m [%p] %q%u@%d app=%a ` | timestamp, pid, user@db and application name on each line |
| `idle_in_transaction_session_timeout` | 60 s | leaked transactions are killed |
| `lock_timeout` | 10 s | a blocked statement fails instead of waiting forever |
| `statement_timeout` | 30 s | runaway queries are bounded |
| `wal_level=replica`, `max_wal_size=512MB`, `checkpoint_completion_target=0.9` | WAL sizing | standard |
| `timezone=UTC`, `log_timezone=UTC` | | consistent timestamps with the services and Loki |

### 9.8 `synchronous_commit = off` — is it used, and why

Yes, it is set in `sandbox/db/postgresql.conf` line 24. With it, `COMMIT` returns
before the WAL record is flushed to disk; the flush happens within roughly
`wal_writer_delay` (default 200 ms). On Docker Desktop the virtual disk makes each
fsync cost 30–40 ms, which would put a floor of tens of milliseconds under every
write and make checkout latency unrealistically dominated by disk. Turning
synchronous commit off keeps write latency close to what a production server with
fast storage would show. The trade-off — losing the last ~200 ms of committed
transactions if the container crashes — is irrelevant for a sandbox that can be
re-seeded. It does not affect atomicity, isolation or the visibility of committed
data to other sessions; only crash durability.

---

## 10. Redis Streams

Files: `sandbox/common/sre_common/events.py` (library), producers in `sandbox/order_service/app/service.py`, consumer in `sandbox/inventory_service/app/main.py`, server settings in `docker-compose.yml` (`redis` service).

### 10.1 Streams, producers, consumers

| Stream | Producer | Event types | Consumer group | Consumers |
|---|---|---|---|---|
| `orders.events` | order-service (`EventBus.publish`) | `order.confirmed`, `order.payment_failed`, `order.cancelled` | `inventory-service` | one consumer per inventory container, named after its hostname |
| `orders.events.dlq` | inventory-service consumer (on the 5th failed delivery) | any of the above + `error` field | none | inspected manually (`XRANGE orders.events.dlq - +`) |

Stream names come from `BaseServiceSettings.events_stream` / `events_dlq_stream`;
the group name from `inventory_service/app/settings.py::events_group`.

### 10.2 Message format

Each entry's fields (all strings, as Redis Streams require):

```
event_id        = "a5f2c6b3-…"                       # uuid4, unique per publish
event_type      = "order.confirmed"
key             = "cd1eff44-…"                       # the order id
producer        = "order-service"
occurred_at     = "2026-09-17T13:50:12.345678+00:00"
payload         = '{"order_id": "cd1eff44-…", "payment_id": "…", "total_amount": "27.49", "reason": null}'
ctx_traceparent = "00-0e4c87f06bd968cfed4e07331c8f6487-86d5a7c4bfdb16db-01"
```

The `ctx_*` prefix is generic: `inject(carrier)` writes whatever propagators are
configured (W3C `traceparent`, and `tracestate` when present). The consumer strips
the prefix and calls `extract()`.

Cancellation payloads carry `previous_status` and `reason` instead of
`payment_id`; the consumer only uses `order_id`.

### 10.3 Acknowledgement, retries, DLQ

```mermaid
flowchart TD
    A[XREADGROUP > new message] --> B{handler known?}
    B -- no --> C[XACK · status=ignored]
    B -- yes --> D[CONSUMER span linked to producer span]
    D --> E{handler ok?}
    E -- yes --> F[XACK · status=ok · log event_consumed]
    E -- no --> G{delivery_count >= 5?}
    G -- no --> H[leave pending · status=error · warning]
    H --> I[XAUTOCLAIM after 30 s idle, every 15 s → re-handle with real delivery count]
    I --> D
    G -- yes --> J[XADD orders.events.dlq + error · XACK · status=dead_lettered · error log]
```

Consequences you can observe:

* `event_consumer_pending > 0` for more than ~30 s means a handler is failing or slow.
* `event_consumer_lag > 0` growing means the consumer is not reading at all (stopped, blocked, Redis unreachable) — the `EventConsumerLagging` alert covers this.
* `XLEN orders.events.dlq` increasing means poison messages; `tests/integration/test_platform.py` asserts it does *not* grow during a normal checkout.

### 10.4 Server configuration

`redis-server --save 60 1000 --appendonly no --maxmemory 128mb --maxmemory-policy noeviction`
inside a 192 MB container. RDB snapshots every 60 s if ≥ 1000 writes; no AOF (a
sandbox does not need per-write durability); `noeviction` so Redis returns errors
instead of silently dropping stream entries under memory pressure; the stream is
trimmed to ~100 000 entries by the producer (`MAXLEN ~ 100000`) and the DLQ to
~10 000.

### 10.5 Why Redis Streams

From `README.md` §10 and `docs/architecture.md` §2.6: it costs ~15 MB of memory,
it provides real queue semantics (consumer groups, pending entries, lag) and
therefore real queue *metrics*, it enables a family of future incidents (consumer
stall, broker down, poison message, backlog), and the same Redis will be reused as
the control-plane task queue in the agent phases. RabbitMQ or Kafka would add
memory and operational surface without adding observability value at this scale.

### 10.6 Event flow examples

**Confirmed checkout**

1. order-service `_settle()` updates the order to `CONFIRMED` and commits.
2. `publish("order.confirmed", {...}, key=order_id)` → `XADD orders.events` returns id `1758116412345-0`; span `orders.events publish`; log `event_published`; `events_published_total{event_type="order.confirmed"}` +1.
3. Within ≤ 2 s the inventory consumer's `XREADGROUP` returns the entry; it starts span `orders.events process` linked to the publish span; `commit_by_order(order_id)` runs one transaction; `XACK`; log `event_consumed` with `delivery_count=1`; `events_consumed_total{event_type="order.confirmed",status="ok"}` +1.
4. `inventory.reservations.status = COMMITTED`, `products.stock_on_hand` decreased, `stock_movements` gained a `commit` row. This is what `tests/integration/test_platform.py::test_order_and_stock_are_consistent_across_services` waits for.

**Declined payment** — identical path with `order.payment_failed` → `release_by_order` → `stock_reserved` decreased, ledger `release`.

**Cancelled after confirmation** — `POST /orders/{id}/cancel` refunds, updates, publishes `order.cancelled` → `release_by_order` sees `COMMITTED` → `restock` (`stock_on_hand` increases).

**Handler failure** — suppose PostgreSQL is unreachable from inventory when `order.confirmed` arrives: `commit_by_order` raises `DatabaseUnavailable`; the message stays pending; every ~15–30 s it is reclaimed and retried; if PostgreSQL is back within five attempts it commits normally (the "already at target" rule makes this safe); otherwise it lands in the DLQ and the reservation will eventually be expired by the sweeper — an inconsistency (order confirmed, stock never decremented) that is a realistic incident scenario.

---

## 11. Synthetic data

Files: `sandbox/seed/generator.py` (pure generation), `sandbox/seed/seed.py` (loading), compose service `seeder` (profile `tools`), `make seed`.

### 11.1 Seed process

```mermaid
flowchart LR
    ENV["SEED, SEED_CUSTOMERS, SEED_PRODUCTS,<br/>SEED_ORDERS, SEED_HISTORY_DAYS, SEED_ANCHOR"] --> CFG["SeedConfig"]
    CFG --> GEN["generate(cfg) → Dataset<br/>(11 lists of tuples)"]
    GEN --> FP["fingerprint = SHA-256 over every row"]
    GEN --> TX["one transaction:<br/>TRUNCATE 11 tables RESTART IDENTITY CASCADE<br/>COPY each table (binary protocol)"]
    TX --> AN["ANALYZE"]
    AN --> OUT["log seed_complete + print fingerprint"]
```

`make seed` = `docker compose run --rm seeder`, which runs `python seed.py` as the
superuser (it truncates across schemas). The run **replaces** all business data:
orders created by traffic since the last seed disappear. Loading 5 000 customers,
3 000 products and 20 000 orders takes a few seconds thanks to `COPY`.

### 11.2 Datasets generated and default volumes

| Table | Rows (defaults) | Derived from |
|---|---|---|
| `orders.customers` | 5 000 | `SEED_CUSTOMERS` |
| `inventory.suppliers` | 60 | `SeedConfig.suppliers` |
| `inventory.products` | 3 000 | `SEED_PRODUCTS` |
| `orders.orders` | 20 000 | `SEED_ORDERS` over `SEED_HISTORY_DAYS`=90 days |
| `orders.order_items` | ≈ 1.9 × orders | items-per-order distribution |
| `orders.order_events` | 1–4 per order | status timeline |
| `payments.payments` | ≈ orders minus `FAILED` ones | one per order that reached the PSP |
| `payments.payment_attempts` | ≈ payments × 1.02 | 2 % of payments needed a retry |
| `inventory.reservations` | = orders | one per order |
| `inventory.reservation_items` | = order_items | |
| `inventory.stock_movements` | seed + reserve + commit/release per line | ledger |

(The live database currently holds more orders than the seed — about 33 000 — because
two days of traffic have been added since the last `make seed`.)

### 11.3 Realistic distributions

* **Customers:** country weights FR 35, DE 15, ES 10, IT 8, GB 8, BE 6, NL 6, US 4, PT 3, CH 3, MA 1, CA 1; segments new 30 %, regular 50 %, vip 8 %, business 12 %; account creation dates spread over the two years before the history window. Codes are `CUST-000001`… — no names, emails or addresses.
* **Products:** 12 categories with weights and category-specific **log-normal prices** (median 6.5 EUR for grocery to 450 EUR for computers), clamped to [2, 2 499] and given retail endings (.99 60 %, .90 15 %, .50 15 %, .00 10 %); names from templates × 20 invented brands × adjectives × model codes (books use Faker catch-phrases); SKUs `ELE-00042`; 3 % out of stock, 7 % low stock (1–8), the rest 20–600 units; 2 % inactive; each product has a supplier.
* **Popularity:** Zipf-like weights `1/(k+1)^0.7` shuffled across sellable products, so a few products dominate sales — visible in `stock_movements` and in which products run low during traffic.
* **Basket:** items per order geometric-like (1 line 45 %, 2 lines 25 %, 3 lines 14 %, … 8 lines 1 %); business customers get 0–3 extra lines (cap 12) and quantities multiplied 1–3×; quantity per line 1 (80 %), 2 (14 %), 3 (4 %), 4–5 (1 % each).
* **Payment method by segment:** e.g. business 48 % bank transfer vs 3 % for new customers; card dominates everywhere else.
* **Outcome by age:** 7 % `PAYMENT_FAILED` (85 % declined / 15 % failed), 0.5 % `FAILED`, 4 % `CANCELLED` (75 % after payment → refunded); otherwise `DELIVERED` if older than 7 days, `SHIPPED` (80 %) or `DELIVERED` between 2 and 7 days, `CONFIRMED` (70 %) or `SHIPPED` between ~2.4 h and 2 days, `CONFIRMED` if younger. Decline reasons and provider failure reasons use the same vocabularies as the live PSP.
* **Timeline coherence:** paid ~0.6–4 s after creation, shipped 4–48 h later, delivered 1–5 days later, cancelled 0.1–30 h after payment, `FAILED` at +16 min; `updated_at` follows the final status; `order_events` rows mirror the transitions; payments/attempts, reservations (`COMMITTED` when paid, else `RELEASED`, `expires_at = created + 15 min`) and ledger rows are all consistent with the order.

### 11.4 Seasonality

Order timestamps are drawn per *hour bucket* over the history window with weight
`DOW_FACTOR[weekday] × HOUR_FACTOR[hour] × trend × promo`:

* `DOW_FACTOR` Mon..Sun = 0.90, 0.95, 1.00, 1.00, 1.10, 1.15, 1.05 (weekend bump).
* `HOUR_FACTOR` has a trough at 03–04 h (0.08) and peaks around 12–13 h (1.15) and 20 h (1.50).
* Linear growth trend of +25 % across the window.
* `history_days // 30` random **promotion days** (3 for 90 days) at ×1.8.
* Within the chosen hour, the second is uniform. Orders are sorted by time.

This is why the Business KPIs dashboard shows a plausible daily curve over the
seeded history and why `orders_by_status_24h` is non-zero right after seeding.

### 11.5 Determinism and fingerprint

`generate()` uses a single `random.Random(seed)` and a Faker instance seeded with
the same value; UUIDs are built from `rng.getrandbits(128)` rather than
`uuid4()`; there is no wall-clock access except the `anchor`, which defaults to the
current hour (so two seeds within the same hour are byte-identical) and can be
pinned with `SEED_ANCHOR=2026-09-14T00:00:00Z` for identical data across days.
`Dataset.fingerprint()` hashes every row of every list in a fixed order, and the
seeder prints it — comparing fingerprints tells you whether two environments hold
the same data. `tests/unit/test_generator.py` asserts same-seed-same-fingerprint and
different-seed-different-fingerprint.

### 11.6 Database insertion

`load()` connects once, registers a binary `jsonb` codec (asyncpg's `COPY` uses the
binary protocol, where jsonb is a version byte `\x01` followed by JSON text), then
in one transaction truncates all eleven tables (`RESTART IDENTITY CASCADE` resets
the `bigserial` counters) and `copy_records_to_table()` each table in FK-safe order
(customers → suppliers → products → orders → order_items → order_events → payments →
payment_attempts → reservations → reservation_items → stock_movements). Each table
logs `table_loaded` with row count and duration. `ANALYZE` afterwards gives the
planner fresh statistics so the first traffic is not slowed by bad plans.

### 11.7 Representative records (from the live database)

```
orders.customers
  customer_code='CUST-000001' country='GB' segment='regular' created_at=2025-03-08 15:27:39+00
  customer_code='CUST-000002' country='FR' segment='regular' created_at=2024-09-09 14:14:39+00

inventory.products
  sku='AUT-00031' name='Nordica Jump Starter A511' category='automotive' price=29.99 stock_on_hand=1   stock_reserved=0 is_active=True
  sku='AUT-00048' name='Kestrel Pro Car Vacuum'    category='automotive' price=23.99 stock_on_hand=316 stock_reserved=0 is_active=True

orders.orders
  order_id=5deadb23-67ed-47d8-a3be-2426b225d8c7 status='DELIVERED' payment_status='PAID' total_amount=12.50 item_count=1 failure_reason=None
  order_id=c255d4db-d41c-426e-8334-8f30e67a75a9 status='DELIVERED' payment_status='PAID' total_amount=32.90 item_count=1 failure_reason=None

status mix (seed + 2 days of traffic):  DELIVERED 29 461 · PAYMENT_FAILED 1 678 · CANCELLED 1 610 · FAILED 119
payments by method/status:               card/CAPTURED 18 013 · paypal/CAPTURED 6 224 · wallet/CAPTURED 2 931 · bank_transfer/CAPTURED 2 293 · card/DECLINED 1 130 · card/REFUNDED 775 …
stock_movements by reason:               reserve 71 722 · commit 66 814 · release 4 792 · seed 2 998 · restock 1 314 · expire 116
```

A generated order tuple, as produced by `generator.py` before loading:

```
(order_id, customer_id, 'CONFIRMED', 'PAID', 'EUR', Decimal('27.49'), 1, reservation_id, payment_id, None, None, 1, created_at, t_paid)
```

and its `order_events`: `('order_created', {"total_amount": "27.49", "items": 1})`, `('order_confirmed', {"payment_status": "PAID", "payment_id": "…"})`.

---

## 12. Traffic generator

File: `sandbox/traffic/traffic_generator.py`. Compose service `traffic` (profile `traffic`, container `traffic-generator`, metrics on host port 8090). Entry points: `make traffic` (foreground, `--rps 6 --duration 300 --scenario ramp-spike`), `make traffic-bg` (background, endless `daily` profile at `TRAFFIC_RPS`).

### 12.1 Model

A population of **virtual users**, each running one *journey* (a short sequence of
HTTP calls with think times) against the gateway only. Ids are discovered through
the API (`bootstrap()` fetches 300 sample customers and up to 25 in-stock products
per category) — never from the database — so the generator is a true external
client.

### 12.2 Weighted journeys

| Journey | Weight | Steps (gateway endpoints) | Outcomes counted |
|---|---|---|---|
| `browse` | 45 % | `GET /products` (70 % with a category, 15 % with a `q=` prefix, paging), then 50 % of the time `GET /products/{id}` | ok / failed |
| `product_detail` | 15 % | `GET /products/{id}` from the known pool, 30 % also `GET /products/categories` | ok / failed |
| `checkout` | 15 % | `GET /products/{id}` (looking at the cart), think 0.5–2 s, `POST /orders` (1–5 in-stock products, qty 1–3, method card 62 / paypal 22 / wallet 10 / bank_transfer 6, fresh `Idempotency-Key`), then `GET /orders/{id}` | ok (`CONFIRMED`) / payment_failed / rejected (409, 404) / failed / skipped |
| `track_order` | 15 % | `GET /orders/{id}/summary` (35 %) or `GET /orders/{id}` on an order this generator created | ok / failed / skipped |
| `customer_history` | 6 % | `GET /customers/{id}/orders?limit=10`, 40 % then `GET /orders/{id}` | ok / failed |
| `cancel_order` | 4 % | `POST /orders/{id}/cancel` on a recent order | ok / rejected (409) / failed |

The mix sums to 100 (`tests/unit/test_domain.py::test_journey_mix_is_consistent`).
`JOURNEY_COST` (average HTTP calls per journey: browse 1.5, checkout 3.0, …) converts
the requested *requests per second* into *journeys per second*.

### 12.3 Rate control, default RPS and concurrency

* `--rps` (default `TRAFFIC_RPS`=6) is the **baseline requests/second**; the scenario multiplies it.
* A credit accumulator (`credit += target_rps / avg_cost × dt`) launches one journey per whole credit, every 50 ms.
* `--max-concurrency` (default 60) caps simultaneously running journeys: when the platform slows down, journeys pile up to the cap and the generator *queues* instead of overwhelming the services — like real users waiting on spinners. `traffic_in_flight` shows this.
* `--seed` (default 1) makes the journey sequence reproducible; `--timeout` 20 s per request.

### 12.4 Scenarios (`shape()`)

| Scenario | Multiplier over time |
|---|---|
| `steady` | 1.0 |
| `ramp-spike` (default for `make traffic`) | first 30 % of the duration ×1.0 → linear ramp to ×3.5 between 30 % and 50 % → plateau ×3.5 until 65 % → linear back to ×1.0 by 80 % → ×1.0. With `--duration 300`: baseline 90 s, ramp 60 s, peak 45 s, ramp-down 45 s, baseline 60 s. Repeats if endless (`--duration 0` uses a 600 s period). |
| `daily` (default for `make traffic-bg`) | a 24 h cosine profile compressed into `--period` minutes (default 60): trough ≈ 0.35 at "04:00", broad daytime peak ≈ 1.0 at "16:00", extra evening bump around "21:00", ±3 % Gaussian noise. |
| `burst` | 0.6 baseline with ×3.1 bursts for 20 s out of every 120 s. |

### 12.5 How traffic creates realistic load

* The mix is read-heavy (≈ 75 % catalogue/tracking reads) with a checkout tail — exactly the shape that makes p50 low and p95 dominated by writes.
* Checkouts exercise the whole saga (three services, PSP latency, two transactions, an event), so each one is 10–50× more expensive than a product read.
* Cancellations and declines happen at natural rates, so business dashboards show non-zero refunds and failures without any fault injection.
* The generator appends the orders it created to `recent_orders` (bounded at 500), so tracking and cancellation hit fresh rows — realistic cache and index behaviour.

### 12.6 Client-side metrics

`traffic_requests_total{journey,step,status_code}` (status includes `timeout` and
`conn_error`), `traffic_request_duration_seconds{journey,step}`,
`traffic_target_rps`, `traffic_actual_rps` (10 s window), `traffic_in_flight`,
`traffic_journeys_total{journey,outcome}`. Prometheus scrapes
`traffic-generator:8000` (job `traffic-generator`); the target is simply *down*
when no traffic is running. Comparing `traffic_request_duration_seconds` with the
gateway's `http_request_duration_seconds` shows the network/queueing overhead
between "what users see" and "what the service measured". Tracing is disabled in
the traffic container (`OTEL_ENABLED=false`) so it does not become a service in the
graph; it still logs JSON (`traffic_started`, `traffic_progress` every 30 s,
`traffic_draining`, `traffic_finished`).

### 12.7 Laptop limitations and how to read the results

The defaults are sized for a 4-vCPU / 8 GB Docker Desktop machine
(`docs/architecture.md` §7): at 6 rps the gateway shows p50 ≈ 60 ms and p95 ≈
0.7 s; the ×3.5 peak (21 rps) visibly increases latency, and the machine saturates
around 20 rps of this mix. What you see during `ramp-spike` is **real queueing**
(CPU contention between 13 containers, Python event loops, PostgreSQL), not a
simulated slowdown. Read it like this:

1. *Platform Overview*: requests/s follows the trapezoid; p95 rises during the plateau; error rate should stay ≈ 0 (rejections are 4xx, not 5xx).
2. *Service Detail (order-service)*: `checkout_duration_seconds` p95 grows first; `http_client_request_duration_seconds{target="payment-service"}` shows whether the PSP or the DB dominates.
3. *Database*: `db_pool_connections{state="in_use"}` approaches 10 under the peak; `db_pool_acquire_duration_seconds` p95 > 0 is the first sign of pool pressure.
4. *Infrastructure*: container CPU ratios near the host's capacity confirm resource saturation rather than a software fault.

If your machine is faster, raise `TRAFFIC_RPS` until the spike produces visible
latency growth; if slower, lower it or the platform will time out at the peak
(seen as `status_code="timeout"` in `traffic_requests_total` and 503s from the
gateway).

---

## 13. Observability

The pipeline, as configured:

```mermaid
flowchart LR
    subgraph svc["each service (sre_common)"]
        M["/metrics (prometheus_client)"]
        L["JSON logs → stdout"]
        T["OTLP spans"]
    end
    %% former design (until 2026-11-28); current: fluentd driver -> fluentforward, docker_stats in otel-collector-docker
    D["Docker json-file logs<br/>/var/lib/docker/containers/*/*-json.log"]
    S["Docker socket"]
    subgraph col["otel-collector"]
        R1["otlp receiver :4317/:4318"]
        R2["filelog receiver"]
        R3["docker_stats receiver (20 s)"]
        P["memory_limiter · resource · batch"]
        X1["otlp/tempo"]
        X2["otlphttp/loki"]
        X3["prometheus exporter :8889"]
    end
    PGX["postgres-exporter :9187"]
    PROM["Prometheus :9090<br/>scrape 10 s · rules 15 s · 7 d / 2 GB"]
    LOKI["Loki :3100 · 7 d"]
    TEMPO["Tempo :3200 · 48 h<br/>metrics-generator"]
    GRAF["Grafana :3000"]

    M -->|scrape| PROM
    L --> D --> R2
    S --> R3
    T --> R1
    R1 & R2 & R3 --> P
    P --> X1 --> TEMPO
    P --> X2 --> LOKI
    P --> X3 -->|scrape job docker| PROM
    PGX -->|scrape job postgres| PROM
    TEMPO -->|remote_write traces_*| PROM
    PROM & LOKI & TEMPO --> GRAF
```

### 13.1 Prometheus

Config: `observability/prometheus/prometheus.yml`; rules: `observability/prometheus/rules/platform.yml`; container flags in `docker-compose.yml` (`--storage.tsdb.retention.time=7d`, `--storage.tsdb.retention.size=2GB`, `--web.enable-remote-write-receiver`, `--web.enable-lifecycle`).

**Scrape targets (all static, every 10 s)**

| Job | Target | What it yields |
|---|---|---|
| `api-gateway`, `order-service`, `payment-service`, `inventory-service` | `<svc>:8000/metrics` | application metrics (RED, DB, events, business, health) + Python process metrics (`process_*`, `python_gc_*`) |
| `traffic-generator` | `traffic-generator:8000` | client-side `traffic_*` (down when idle) |
| `postgres` | `postgres-exporter:9187` | `pg_stat_activity_count`, `pg_settings_max_connections`, `pg_stat_database_*` (commits, rollbacks, tuples, blocks, deadlocks, temp bytes), `pg_stat_statements_*` (calls, seconds), `pg_locks_count`, `pg_long_running_transactions`, `pg_database_size_bytes` |
| `docker` | `otel-collector-docker:8889` (relabelled `instance="otel-collector:8889"`) | `container_cpu_utilization_ratio`, `container_memory_usage_total_bytes`, `container_memory_percent_ratio`, `container_network_io_usage_{rx,tx}_bytes_total`, `container_pids_count`, `container_restarts_total`, `container_uptime_seconds`, `container_cpu_throttling_data_throttled_periods_total` (labelled `container_name`) |
| `otel-collector-docker` | `:8888` | self-telemetry of the docker-stats collector (since 2026-11-28) |
| `otel-collector` | `:8888` | collector self-telemetry `otelcol_receiver_accepted_*`, `otelcol_exporter_sent_*`, `otelcol_exporter_send_failed_*` |
| `prometheus`, `tempo`, `loki`, `grafana` | self | stack health (`prometheus_tsdb_head_series`, …) |
| (remote write from Tempo) | — | `traces_service_graph_request_total`, `traces_service_graph_request_failed_total`, `traces_service_graph_request_server_seconds_bucket`, `traces_spanmetrics_calls_total`, `traces_spanmetrics_latency_bucket` |

**Recording rules** (`interval: 15s`)

| Rule | Meaning |
|---|---|
| `service:http_requests:rate1m`, `service_route:http_requests:rate1m` | throughput per service / per route |
| `service:http_errors:rate1m`, `service:http_error_ratio:rate1m` | 5xx rate and ratio (with `or … * 0` so a service with zero errors still yields 0 rather than no series) |
| `service:http_latency_p50/p95/p99:rate1m` | latency quantiles from the histogram |
| `service_target:http_client_latency_p95:rate1m`, `service_target:http_client_error_ratio:rate1m` | dependency latency and error ratio per caller→target edge |
| `service:db_query_latency_p95:rate1m`, `service:db_pool_utilization` | DB latency, `in_use / max` |
| `postgres:connections_utilization` | `sum(pg_stat_activity_count) / max_connections` |
| `business:orders_per_minute`, `business:orders_confirmed_per_minute`, `business:payment_success_ratio:rate5m`, `business:revenue_per_minute` | business SLIs |

**Alert rules** (definitions only — nothing fires on a healthy platform)

| Alert | Condition | For | Severity |
|---|---|---|---|
| `ServiceDown` | `up == 0` for the four services or `postgres` | 1 m | critical |
| `ServiceNotReady` | `service_ready == 0` | 2 m | warning |
| `HighErrorRate` | error ratio > 5 % **and** rate > 0.5 rps | 2 m | critical |
| `HighLatencyP95` | p95 > 1.5 s and rate > 0.5 rps | 3 m | warning |
| `DbPoolSaturated` | pool utilisation > 90 % | 2 m | warning |
| `PostgresConnectionsHigh` | connections > 85 % of max | 2 m | critical |
| `PaymentSuccessRateLow` | success ratio < 85 % with > 0.05 payments/s | 5 m | critical |
| `EventConsumerLagging` | `event_consumer_lag > 100` | 2 m | warning |
| `ContainerRestarting` | > 2 restarts in 10 m | — | warning |

The rate guards (`and service:http_requests:rate1m > 0.5`) prevent a single failed
request at idle from tripping a ratio alert.

**Useful PromQL**

```promql
# edge golden signals
sum(rate(http_requests_total{service="api-gateway"}[1m]))
service:http_error_ratio:rate1m{service="api-gateway"}
service:http_latency_p95:rate1m

# where is checkout time spent?
histogram_quantile(0.95, sum by (target, le) (rate(http_client_request_duration_seconds_bucket{service="order-service"}[5m])))
histogram_quantile(0.95, sum by (le) (rate(payment_provider_request_duration_seconds_bucket[5m])))

# database pressure
service:db_pool_utilization
histogram_quantile(0.95, sum by (service, le) (rate(db_pool_acquire_duration_seconds_bucket[5m])))
topk(10, histogram_quantile(0.95, sum by (service, operation, le) (rate(db_query_duration_seconds_bucket[5m]))))
sum(pg_stat_activity_count) / max(pg_settings_max_connections)

# events
event_consumer_lag
sum by (status) (rate(events_consumed_total[5m]))

# business
business:payment_success_ratio:rate5m
sum by (reason) (rate(payment_failures_total[5m])) * 60

# dependency map from traces
sum by (client, server) (rate(traces_service_graph_request_total[5m]))

# which alerts are defined / firing
ALERTS
```

### 13.2 Grafana

Provisioning: `observability/grafana/provisioning/`; dashboards generated by
`observability/grafana/build_dashboards.py` into `observability/grafana/dashboards/`.
Folder *Autonomous SRE*; home dashboard is Platform Overview
(`GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH`); feature toggles `traceqlEditor`,
`traceToMetrics`. Login `admin/admin` unless changed in `.env`.

| Dashboard (uid) | Purpose | Main panels | Symptoms it reveals |
|---|---|---|---|
| **Platform Overview** (`sre-platform-overview`, home, last 30 min, 10 s refresh) | "Is the platform healthy right now?" | Stat row: edge requests/s, 5xx ratio, p95, p99, orders/min, payment success, revenue/min, services ready (4), firing alerts. Time series: requests/s, error ratio and p95 per service; gateway percentiles; responses by status code; in-flight. Dependency p95 and error ratio per caller→target; retries/s. App pool utilisation; PostgreSQL connections vs max; DB p95 per service; event lag/pending. Loki panel of application errors & warnings. | Global latency/error regressions, a single service degrading, a dependency edge slowing down, pool pressure, consumer lag, the first error lines. |
| **Service Detail** (`sre-service-detail`, variable `$service`) | "What is wrong with *this* service?" | RED stats (rps, 5xx, p95, in flight, ready, version); requests by route; status codes; latency percentiles; p95 by route; latency heatmap; errors by type. Outbound: rps by target/status, p95 by target, errors & retries. DB: pool in use/idle/max, acquire wait p95 and timeouts, query p95 by operation (top 10), queries ok/error. Events: published/consumed, lag/pending, processing p95. Runtime: RSS, process CPU, container CPU %, container memory. Logs for the service. | Which route is slow, whether the cause is downstream (outbound p95) or the DB (acquire wait, slow operation), a leaking process (RSS), a stuck consumer. |
| **Business KPIs** (`sre-business`, last 1 h) | "Can customers buy?" | Checkouts/min, confirmed/min, payment success, revenue/min, cancellations/min, orders pending payment, low-stock and out-of-stock counts. Order transitions/min, checkout outcomes (incl. rejections by reason), checkout p95 by outcome, orders last 24 h by status, order value p50/p95, items per order. Payments/min by status, failures by reason, method share, revenue vs refunds, PSP outcomes/s, PSP latency p50/p95. Reservations/min by outcome, reserved units, low/out-of-stock. | A PSP degradation (declines/timeouts up, success down), orders stuck pending (reconciler not settling), stock running out (rejections `insufficient_stock` up), revenue drop without HTTP errors. |
| **Database** (`sre-database`) | "Is PostgreSQL the bottleneck?" | Connections used, utilisation gauge, tx/s, rollbacks/s, cache hit ratio, deadlocks (1 h), DB size, long-running transactions. Server connections by state; app pools vs max; acquire wait p95 / timeouts. Commits/rollbacks, rows/s, app query p95 per service, slowest operations top 10, query errors by operation. Tables: top statements by mean time and by calls/s (`pg_stat_statements`); locks by mode; deadlocks & conflicts; temp bytes; Loki panel of slow-query / lock log lines. | Pool exhaustion vs server-side connection exhaustion, a specific slow statement, lock contention, plan regressions (cache hit ratio, temp files). |
| **Infrastructure** (`sre-infrastructure`) | "Are containers starving?" | Running containers, restarts (1 h), total memory/CPU, network in/out, Prometheus series, collector dropped items. CPU and memory per container, memory % of limit, CPU throttled periods. Network rx/tx, PIDs, table of uptime/restarts/PIDs. Collector spans and logs received vs exported, failures. | OOM approaching a limit, restart loops, CPU saturation of the host, a telemetry pipeline that is silently dropping data. |
| **Distributed System** (`sre-distributed`) | "Where do latency and errors propagate?" | Service map (node graph from Tempo). Requests/s, failed/s and p95 per edge (`traces_service_graph_*`). Error spans/s by service, p95 span latency by service, slowest operations top 10, DB spans p95 by service, messaging spans/s, error spans by service and HTTP status. Tables of recent error traces, slow traces (> 1 s), checkout traces; error logs with clickable `trace_id`. | The *edge* where latency originates (e.g. order→payment), error propagation across hops, direct jump into a representative trace. |
| **Logs Explorer** (`sre-logs`, last 15 min, variables `$service`, `$search`) | "What happened?" | Log lines/s by service and by level, errors/s by service, top events (15 min). Regex search panel, errors & warnings, slow HTTP requests (`duration_ms > 1000`), PostgreSQL slow queries/locks. | Bursts of a specific `event`, the first error in a cascade, slow requests by route, DB log evidence. |

Cross-signal navigation provisioned in `datasources.yaml`:

* Loki → Tempo: the `trace_id` field of a log line is a link ("View trace").
* Tempo → Loki: a span's "Logs for this span" queries `{service_name="<service.name>"}` filtered by trace id within ±2 min.
* Tempo → Prometheus: "Request rate" and "p95 latency" for the span's service (±5 min).
* Tempo service map / node graph: from the `traces_service_graph_*` metrics in Prometheus.
* Prometheus exemplars: `exemplarTraceIdDestination` points at Tempo and Tempo remote-writes with `send_exemplars: true`, but Prometheus is not started with `--enable-feature=exemplar-storage`, so exemplar links are configured yet not active in practice (see §21.3).

Dashboards are `editable: true` and the provider allows UI updates, but any change
made in the UI is lost when the JSON on disk changes; the source of truth is the
Python builder (guarded by a unit test).

### 13.3 Loki

Config: `observability/loki/loki.yaml`. Single binary, TSDB v13 on the local
filesystem, WAL enabled, 7-day retention (compactor), 16 MB/s ingestion limit,
structured metadata enabled, `discover_log_levels`, pattern ingester (for
Grafana's "patterns" view), volume API enabled (for the log-volume panels).

**Log format.** Application lines are the JSON objects produced by
`sre_common/logging.py`:

```json
{"timestamp": "2026-09-14T15:32:55.027708Z", "level": "INFO", "service": "order-service", "version": "1.0.0",
 "event": "checkout_completed", "request_id": "7f638580-…", "trace_id": "0e4c87f06bd968cfed4e07331c8f6487",
 "span_id": "86d5a7c4bfdb16db", "order_id": "cd1eff44-…", "status": "CONFIRMED", "payment_status": "PAID",
 "total_amount": "27.49", "duration_ms": 1068}
```

PostgreSQL, Redis, Grafana, Tempo, Loki and the collector log plain text; those lines
are ingested as-is with only the resource labels.

**Labels vs structured metadata** (from `limits_config.otlp_config`):

| Kind | Fields | Why |
|---|---|---|
| Index labels | `service_name` (from the compose service label), `service_namespace`, `deployment_environment` | low cardinality — stream selectors |
| Structured metadata | `level`, `event`, `request_id`, `trace_id`, `span_id`, `service_version` | high cardinality but filterable without `| json` |
| Everything else (`order_id`, `duration_ms`, …) | inside the line | reachable with `| json` |

**Structured logging in practice**: because `event` is machine-readable, `topk(20,
sum by (service_name, event) (count_over_time(...)))` gives an instant picture of
what the platform is doing; because `request_id` and `trace_id` are metadata, you
can filter a request's lines across services without parsing JSON.

**Example LogQL**

```logql
{service_name="order-service"} | level="ERROR"
{service_name=~"api-gateway|order-service|payment-service|inventory-service"} | level=~"ERROR|WARNING" | json
{service_name=~".+"} | request_id="7f638580-…"                        # one request across all services
{service_name=~".+"} | trace_id="0e4c87f06bd968cfed4e07331c8f6487"
{service_name="order-service"} | event="checkout_completed" | json | duration_ms > 2000
{service_name="payment-service"} | event=~"payment_provider_.*"
{service_name="postgres"} |~ "duration:"                              # slow queries > 500 ms
{service_name="postgres"} |~ "deadlock|still waiting|canceling statement"
sum by (service_name) (rate({service_name=~".+"} | level="ERROR" [1m]))
topk(20, sum by (service_name, event) (count_over_time({service_name=~".+"} | event != "" [15m])))
```

### 13.4 Tempo

Config: `observability/tempo/tempo.yaml`. Monolithic mode; OTLP gRPC/HTTP
receivers; local storage (`vParquet4` blocks) with 48 h retention; search SLOs 5 s.

**Trace storage.** Spans arrive from the collector, sit in the ingester until the
trace is idle for 10 s, are cut into blocks every 5 min, and are compacted; the
`tempo-data` volume holds them.

**Metrics-generator.** Three processors run on every ingested trace:
`service-graphs` (edges client→server with request counts, failures and server
latency histograms; dimension `deployment.environment`), `span-metrics` (RED per
span with dimensions `http.route`, `http.request.method`,
`http.response.status_code`, `db.system`, `messaging.system`) and `local-blocks`
(needed for TraceQL metrics queries). Results are remote-written to Prometheus
with exemplars. The service graph as observed: `user → api-gateway`, `api-gateway →
order-service | inventory-service | payment-service`, `order-service →
inventory-service | payment-service | redis | ecommerce`, `payment-service →
synthetic-psp | ecommerce`, `inventory-service → redis | ecommerce` (`ecommerce` is
the PostgreSQL database seen as a peer; `synthetic-psp` comes from
`peer.service` on the `psp.authorize` span).

**Trace lookup.** `GET http://localhost:3200/api/traces/<trace_id>` returns the
OTLP JSON (this is what the tests call); in Grafana, Explore → Tempo → by trace id
or TraceQL; from a log line's `trace_id`; from a service map node.

**Example TraceQL**

```
{ resource.service.name = "api-gateway" && name = "POST /api/v1/orders" }
{ status = error }
{ duration > 1s }
{ name = "psp.authorize" && span.psp.outcome = "timeout" }
{ name = "psp.authorize" && span.psp.decline_reason = "fraud_suspected" }
{ resource.service.name = "order-service" && span.http.route = "/orders/{order_id}/cancel" }
{ span.db.statement =~ "SELECT.*FOR UPDATE.*" }
{ kind = consumer && span.event.delivery_count > 1 }
{ resource.service.name = "order-service" } | avg(duration) by (span.http.route)
```

### 13.5 OpenTelemetry

**Instrumentation (SDK side, `sre_common/tracing.py`).** FastAPI (server spans),
httpx (client spans + `traceparent` injection), asyncpg (`db.system=postgresql`,
`db.statement`), redis (command spans such as `XADD`, `XREADGROUP`). Manual spans:
`psp.authorize` (CLIENT, `peer.service=synthetic-psp`), `orders.events publish`
(PRODUCER, `messaging.*` attributes), `orders.events process` (CONSUMER, with a
`Link` to the producer span and `event.delivery_count`), `reconcile_order`
(INTERNAL). Probe/metrics URLs are excluded.

**Context propagation.** W3C `traceparent`/`tracestate` over HTTP (automatic) and
inside Redis messages as `ctx_traceparent` (manual `inject`/`extract`). The
sampler is parent-based, so a decision made at the gateway holds across all hops.

**Trace ids.** 128-bit, rendered as 32 hex characters; the same value appears in
`trace_id` of every log line emitted while the span is active, and can be chosen
by the client by sending a `traceparent` header (the tests do this to find their
own trace).

**Collectors - current architecture (since 2026-11-28): two collectors.**

| Collector (config) | Pipeline | Receivers | Processors | Exporter |
|---|---|---|---|---|
| `otel-collector` (`otel/collector.yaml`, network `sre-net` only) | `traces` | `otlp` (4317 gRPC, 4318 HTTP) | `memory_limiter` (180 MiB, spike 40), `resource`, `batch` (2 s / 512) | `otlp/tempo` → `tempo:4317` |
| `otel-collector` | `logs/docker` | `fluentforward` (24224, fed by Docker's `fluentd` log driver) | `memory_limiter`, `transform/docker_logs` (OTTL: service identity from the Docker label only, `insert` JSON merge, severity, timestamp, trace context), `groupbyattrs/docker_logs`, `resource/docker_logs`, `resource/logs_fallback`, `resource`, `attributes/logs`, `batch` | `otlphttp/loki` → `http://loki:3100/otlp` |
| `otel-collector` | `logs/otlp` | `otlp` (unused by apps today) | `memory_limiter`, `resource/logs_fallback`, `resource`, `attributes/logs`, `batch` | `otlphttp/loki` |
| `otel-collector-docker` (`otel/collector-docker.yaml`, networks `sre-net` + `docker-api`) | `metrics` | `docker_stats` via `tcp://docker-socket-proxy:2375` (20 s) | `memory_limiter` (90 MiB), `batch` | `prometheus` on `:8889` (Prometheus job `docker`, relabelled `instance="otel-collector:8889"`) |

A proxy outage only stops container metrics: `otel-collector` does not depend on the proxy, so logs and traces
keep flowing (checked on 2026-11-28).

**Historical architecture (until 2026-11-28): one collector**, kept for reference:

| Pipeline | Receivers | Processors | Exporter |
|---|---|---|---|
| `traces` | `otlp` (4317 gRPC, 4318 HTTP) | `memory_limiter` (180 MiB, spike 40), `resource` (adds `deployment.environment=local`), `batch` (2 s / 512) | `otlp/tempo` → `tempo:4317` |
| `logs` | `filelog` + `otlp` (unused by apps today) | `memory_limiter`, `resource/logs_fallback` (insert `service.name=unknown` when missing), `resource`, `attributes/logs` (drop `stream`), `batch` | `otlphttp/loki` → `http://loki:3100/otlp` |
| `metrics` | `docker_stats` (Docker socket, 20 s, extra restart/uptime/throttling/pids metrics) | `memory_limiter`, `batch` | `prometheus` on `:8889` with `resource_to_telemetry_conversion` (container labels become metric labels) |

> **Update 2026-11-28** - the collector no longer reads `/var/lib/docker` nor the Docker socket: logs come
> from Docker's `fluentd` log driver (`fluentforward` receiver, same Loki record shape, OTTL statements in
> `transform/docker_logs`) and container metrics through `docker-socket-proxy`, collected by a second collector
> (`otel-collector-docker`, `collector-docker.yaml`). The description below is the
> former design; see [cloud-security.md](cloud-security.md) for the current one.

The `filelog` operator chain is the interesting part: (1) `json_parser` on the
Docker envelope `{"log","stream","attrs","time"}` with the Docker timestamp; (2)
`move attributes.log → body`; (3) `move attrs["com.docker.compose.service"] →
resource["service.name"]` (this is why the compose logging option `labels:
com.docker.compose.service` exists); (4) a `router` sends bodies that start with
`{` to a second `json_parser` that maps `level` → severity, `timestamp` →
timestamp, `trace_id`/`span_id` → the record's trace context, and moves `version` →
`resource["service.version"]`; non-JSON bodies skip this stage. `start_at: end` with
`file_storage` checkpoints means restarts of the collector neither replay old logs
nor lose position. The collector runs as root (`user: "0:0"`) because it must read
`/var/lib/docker/containers` and the Docker socket; both mounts are read-only.

Collector health: its own metrics on `:8888` (scraped as job `otel-collector`) and
a `health_check` extension on `:13133`.

### 13.6 How metrics, logs and traces correlate during one request

Take `POST /api/v1/orders` with `X-Request-ID: demo-1` and no `traceparent`:

1. **Trace id is born** at the gateway (`FastAPIInstrumentor`), say `0e4c…`. The middleware binds `request_id=demo-1`.
2. **Every log line** on the gateway during the request has `request_id=demo-1`, `trace_id=0e4c…`, and the current `span_id`.
3. **httpx** sends `traceparent: 00-0e4c…-<gateway span>-01` and `ServiceClient` sends `X-Request-ID: demo-1` to order-service, which binds the same request id and continues the same trace. The same happens order→inventory and order→payment. The Redis message carries `ctx_traceparent` with the order-service span, so the inventory consumer's log lines carry `trace_id=0e4c…` too (its `request_id` is absent — the consumer runs outside any HTTP request).
4. **Metrics** cannot carry ids (cardinality), but they carry the *labels* that the trace and logs also expose: `service`, `route` (= `http.route` on the span), `target`, `operation`. Tempo's span-metrics add `traces_spanmetrics_*` with `span_name` and `http.route`, and Prometheus stores exemplars with `trace_id`.
5. **Pivoting in Grafana:** a p95 spike on *Service Detail* → click an exemplar or open *Distributed System* "Slow traces" → the trace shows `psp.authorize` took 3 s → "Logs for this span" opens Loki filtered by `service_name=payment-service` and the trace id → the `payment_provider_timeout` line with `payment_id` → `{service_name=~".+"} | request_id="demo-1"` shows the whole request across four services, including `checkout_completed … duration_ms`.

The design rule that makes this work: **ids in logs and traces, labels in
metrics, and the same label vocabulary everywhere**.

---

## 14. Docker / Docker Compose

File: `docker-compose.yml` (project name `autonomous-sre`). Images for all Python components are built from `sandbox/Dockerfile`.

### 14.1 Every container

| Container | Image | Role | Ports (host→container) | Memory limit | Health check | Starts after |
|---|---|---|---|---|---|---|
| `postgres` | `postgres:16-alpine` | database | `${POSTGRES_PORT:-5432}→5432` | 512 MB | `pg_isready -U $POSTGRES_USER -d $POSTGRES_DB` every 5 s | — |
| `redis` | `redis:7-alpine` | event broker | `${REDIS_PORT:-6379}→6379` | 192 MB | `redis-cli ping` every 5 s | — |
| `db-migrate` | `autonomous-sre/db-migrate` (`SERVICE_PATH=sandbox/db`) | one-shot migrations, `restart: "no"` | — | — | exit code | postgres healthy |
| `inventory-service` | `autonomous-sre/inventory-service` | catalogue, stock, consumer | `${INVENTORY_PORT:-8003}→8000` | 256 MB | `python /app/common/healthcheck.py` every 10 s, 5 retries, 20 s start period | db-migrate completed, redis healthy |
| `payment-service` | `autonomous-sre/payment-service` | payments + synthetic PSP | `${PAYMENT_PORT:-8002}→8000` | 256 MB | same | db-migrate completed |
| `order-service` | `autonomous-sre/order-service` | checkout saga, jobs | `${ORDER_PORT:-8001}→8000` | 256 MB | same | db-migrate completed, redis healthy, inventory **healthy**, payment **healthy** |
| `api-gateway` | `autonomous-sre/api-gateway` | public edge | `${GATEWAY_PORT:-8080}→8000` | 256 MB | same | order-service healthy |
| `seeder` *(profile `tools`)* | `autonomous-sre/seeder` (+ Faker) | dataset loader, one-shot | — | — | — | db-migrate completed |
| `traffic-generator` *(profile `traffic`)* | `autonomous-sre/traffic` | load generator | `8090→8000` (metrics) | 256 MB | — | api-gateway healthy |
| `tests` *(profile `tools`)* | `autonomous-sre/tests` (+ pytest, whole repo) | test runner, default command `pytest -q tests/unit` | — | — | — | none (run with `--no-deps`) |
| `otel-collector` | `otel/opentelemetry-collector-contrib:0.128.0` | telemetry agent (runs as root) | `4317`, `4318`, `8888` | 256 MB | — | loki, tempo (started) |
| `prometheus` | `prom/prometheus:v3.4.1` | metrics TSDB, rules | `${PROMETHEUS_PORT:-9090}→9090` | 512 MB | `wget /-/healthy` | — |
| `postgres-exporter` | `prometheuscommunity/postgres-exporter:v0.17.1` | PostgreSQL metrics (`sre_readonly`) with `stat_statements`, `long_running_transactions`, `stat_activity_autovacuum` collectors | 9187 internal only | 64 MB | — | postgres healthy |
| `loki` | `grafana/loki:3.5.1` | logs (`GOMEMLIMIT=300MiB`) | `${LOKI_PORT:-3100}→3100` | 384 MB | — | — |
| `tempo` | `grafana/tempo:2.8.1` | traces (`GOMEMLIMIT=560MiB`) | `${TEMPO_PORT:-3200}→3200` | 768 MB | — | prometheus (started) |
| `grafana` | `grafana/grafana:12.0.2` | dashboards | `${GRAFANA_PORT:-3000}→3000` | 384 MB | `wget /api/health` | prometheus, loki, tempo (started) |

Total memory budget ≈ 2.7 GB (comment at the top of the compose file), sized for a
16 GB laptop with 8 GB given to Docker Desktop.

### 14.2 Networks

One user-defined bridge network `sre-net`. Every container joins it and resolves
the others by **service name** through Docker's embedded DNS
(`http://order-service:8000`, `postgres:5432`, `redis:6379`,
`otel-collector:4317`). Inside the network every service listens on port 8000;
host ports differ only for convenience. The `tests` container uses the same
internal names, which is why `conftest.py` defaults to `http://api-gateway:8000`
and only needs overriding for a run from the host.

### 14.3 Volumes

| Volume | Mounted at | Holds |
|---|---|---|
| `postgres-data` | `/var/lib/postgresql/data` | database cluster (roles are created only when this is empty) |
| `redis-data` | `/data` | RDB snapshots |
| `prometheus-data` | `/prometheus` | TSDB (7 d / 2 GB) |
| `loki-data` | `/loki` | chunks, TSDB index, WAL, compactor state |
| `tempo-data` | `/var/tempo` | trace blocks, WAL, metrics-generator WAL |
| `grafana-data` | `/var/lib/grafana` | Grafana SQLite DB (UI state) |
| `otel-state` | (not mounted since 2026-11-28) | former `filelog` checkpoints; volume kept |

Bind mounts (read-only): `sandbox/db/postgresql.conf`, `sandbox/db/init/`,
`observability/otel/collector.yaml`, `observability/prometheus/`,
`observability/loki/loki.yaml`, `observability/tempo/tempo.yaml`,
`observability/grafana/provisioning/`, `observability/grafana/dashboards/`, plus
`/var/lib/docker/containers` and `/var/run/docker.sock` into the collector.
`make clean` (`down -v`) deletes the named volumes; a plain `make down` keeps them.

### 14.4 Environment variables

* `x-service-env` (shared by the four services): `ENVIRONMENT=local`, `LOG_LEVEL`, `HTTP_PORT=8000`, `DB_HOST/PORT/NAME`, `DB_POOL_MIN=2`, `DB_POOL_MAX=10`, `REDIS_URL`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SEMCONV_STABILITY_OPT_IN=http`, `INTERNAL_ADMIN_ENABLED`, `INTERNAL_ADMIN_TOKEN`.
* Per service: `SERVICE_NAME`, `DB_USER`, `DB_PASSWORD` (from the matching `*_DB_PASSWORD`), `DB_SCHEMA`, and the `*_SERVICE_URL`s for gateway and order-service. `SERVICE_VERSION` is baked into the image at build time.
* `postgres`: the superuser credentials and the four role passwords (consumed by `01-roles.sh`).
* `db-migrate` / `seeder`: superuser `DB_*` variables; the seeder also gets the `SEED*` knobs.
* `tests`: all service URLs, Grafana credentials, `DATABASE_URL` with the read-only role, `REDIS_URL`.
* `traffic`: `GATEWAY_URL=http://api-gateway:8000`, `TRAFFIC_MAX_CONCURRENCY`, `OTEL_ENABLED=false`.
* Observability: `GOMEMLIMIT` for Loki and Tempo (keeps the Go GC under the cgroup limit), Grafana `GF_*` settings, exporter `DATA_SOURCE_NAME`.

### 14.5 Startup dependencies and sequence

```mermaid
flowchart LR
    PG[postgres healthy] --> MIG[db-migrate exit 0]
    RD[redis healthy]
    MIG --> INV[inventory-service healthy]
    RD --> INV
    MIG --> PAY[payment-service healthy]
    INV --> ORD[order-service healthy]
    PAY --> ORD
    RD --> ORD
    MIG --> ORD
    ORD --> GW[api-gateway healthy]
    GW --> TR[traffic-generator]
    MIG --> SEED[seeder]
    LK[loki] --> OT[otel-collector]
    TP[tempo] --> OT
    PR[prometheus] --> TP
    PR --> GF[grafana]
    LK --> GF
    TP --> GF
```

1. `postgres` starts; on an empty volume the entrypoint runs `initdb`, then `01-roles.sh`; `pg_isready` turns healthy. `redis` starts in parallel.
2. `db-migrate` waits for the DB, applies the four migrations, exits 0 (`service_completed_successfully`).
3. `inventory-service` and `payment-service` start; each logs `service_starting` with its redacted config, connects its pool (`db_pool_ready`), inventory creates the consumer group (`event_consumer_started`), the readiness probe starts, `service_started` is logged, the Docker health check passes after the first successful `/health` (start period 20 s).
4. `order-service` starts only when both are **healthy** (not merely started), so its readiness checks against them succeed immediately.
5. `api-gateway` starts when order-service is healthy.
6. Independently, `prometheus`, `loki`, `tempo` start, then `otel-collector` and `grafana`. Services retry their OTLP export in the background, so the observability plane may come up after the application without losing anything but the very first spans.

The README quotes 1–3 minutes for a first start (image builds and ~1.5 GB of pulls); subsequent starts take 30–60 s. `docker compose ps` shows `healthy` for the services that define health checks.

### 14.6 Health checks

Python services: `python /app/common/healthcheck.py` → `GET /health` (liveness).
Docker restarts a container (`restart: unless-stopped`) only if the process dies;
an unhealthy status alone does not restart it, but it blocks dependants from
starting and shows in `docker compose ps`. Readiness (`/ready`) is not used by
Docker at all — it is for Prometheus (`service_ready`), tests and humans.

### 14.7 Resource-related decisions

* Memory limits on every container make OOM kills observable (`container_restarts_total`, `ContainerRestarting`) and stop a leak from taking the laptop down.
* `GOMEMLIMIT` for Loki/Tempo and `memory_limiter` for the collector prevent the Go processes from being killed at the cgroup limit.
* Redis `maxmemory 128mb noeviction`, Prometheus 7 d / 2 GB, Loki 7 d, Tempo 48 h keep disk use bounded.
* PostgreSQL `shared_buffers=128MB` fits in its 512 MB limit with room for connections and maintenance.
* json-file logging is capped at 20 MB × 3 files per container.
* No CPU limits are set; CPU contention during a spike is real and shared by all containers.

### 14.8 How containers communicate internally

HTTP over `sre-net` using service names and port 8000; PostgreSQL wire protocol to
`postgres:5432`; RESP to `redis:6379`; OTLP gRPC to `otel-collector:4317`; Prometheus
pulls over HTTP; Tempo pushes remote-write to `prometheus:9090`; the collector
pushes OTLP to `tempo:4317` and OTLP/HTTP to `loki:3100/otlp`; Grafana proxies
queries to the three backends. Nothing communicates through shared files except
the collector reading Docker's log files.

---

## 15. Configuration

### 15.1 Layers

| Layer | Where | Examples | Committed? |
|---|---|---|---|
| Secrets & machine-specific values | `.env` (copied from `.env.example`) | DB passwords, Grafana admin, admin token, host ports, seed/traffic defaults | **`.env` never**; `.env.example` yes (placeholders only) |
| Non-secret deployment config | `docker-compose.yml` | pool sizes, service URLs, OTLP endpoint, memory limits, images | yes |
| Service defaults | `sre_common/config.py` + each `settings.py` | timeouts, TTLs, PSP rates, job intervals | yes |
| Observability config | `observability/**` | scrape targets, rules, retention, pipelines, datasources | yes |
| Build-time | `sandbox/Dockerfile` args | `SERVICE_PATH`, `REQUIREMENTS_FILE`, `SERVICE_VERSION` | yes |

### 15.2 `.env.example` in detail

| Variable(s) | Default | Used by |
|---|---|---|
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | `ecommerce`, `postgres`, `postgres-local-dev` | postgres init, `db-migrate`, `seeder` |
| `ORDERS_DB_PASSWORD`, `PAYMENTS_DB_PASSWORD`, `INVENTORY_DB_PASSWORD` | `*-local-dev` | `01-roles.sh` and the matching service's `DB_PASSWORD` |
| `READONLY_DB_PASSWORD` | `readonly-local-dev` | `01-roles.sh`, `postgres-exporter`, `tests` |
| `GRAFANA_ADMIN_USER`, `GRAFANA_ADMIN_PASSWORD` | `admin`/`admin` | Grafana, `tests` |
| `INTERNAL_ADMIN_ENABLED`, `INTERNAL_ADMIN_TOKEN` | `false`, `change-me-internal-token` | every service (`/internal/faults`) |
| `SEED`, `SEED_CUSTOMERS`, `SEED_PRODUCTS`, `SEED_ORDERS`, `SEED_HISTORY_DAYS` | 42 / 5000 / 3000 / 20000 / 90 | `seeder` (`SEED_ANCHOR` is optional and not in the template) |
| `TRAFFIC_RPS`, `TRAFFIC_DURATION`, `TRAFFIC_SCENARIO`, `TRAFFIC_MAX_CONCURRENCY` | 6 / 300 / ramp-spike / 60 | `traffic` service and `Makefile` defaults |
| `GATEWAY_PORT` … `TEMPO_PORT` | 8080, 8001, 8002, 8003, 5432, 6379, 9090, 3000, 3100, 3200 | host port mappings |
| `LOG_LEVEL` (optional) | `INFO` | all services and the traffic generator |

### 15.3 Service configuration (environment → `Settings`)

Every field of `BaseServiceSettings` and the subclass is an environment variable of
the same name (case-insensitive). The ones you are most likely to change:

| Variable | Default | Effect |
|---|---|---|
| `DB_POOL_MIN` / `DB_POOL_MAX` | 2 / 10 (compose) | pool bounds; `db_pool_connections{state="max"}` |
| `DB_POOL_ACQUIRE_TIMEOUT_S` | 5.0 | when `DATABASE_UNAVAILABLE` fires |
| `DB_STATEMENT_TIMEOUT_MS` | 15000 | per-connection `statement_timeout` and asyncpg `command_timeout` |
| `HTTP_CLIENT_TIMEOUT_S` / `HTTP_CLIENT_MAX_RETRIES` | 5.0 / 2 | default client policy (gateway and order-service override timeouts per target) |
| `ORDER_TIMEOUT_S`, `INVENTORY_TIMEOUT_S`, `PAYMENT_TIMEOUT_S` | 15 / 5 / 5 (gateway); 3 / 8 (order-service) | per-dependency timeouts |
| `OTEL_ENABLED`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_TRACES_SAMPLER_RATIO` | true / `http://otel-collector:4317` / 1.0 | tracing |
| `READINESS_PROBE_INTERVAL_S` | 15 | how often `service_ready` is refreshed |
| `SHUTDOWN_GRACE_SECONDS` | 10 | uvicorn graceful shutdown |
| `LOG_LEVEL`, `LOG_FORMAT` | INFO / json | logging |
| `EVENTS_STREAM`, `EVENTS_DLQ_STREAM`, `EVENTS_MAX_DELIVERY_ATTEMPTS` | `orders.events` / `orders.events.dlq` / 5 | event bus |
| `RECONCILE_INTERVAL_S`, `RECONCILE_AFTER_S`, `ABANDON_PENDING_AFTER_S`, `FULFILMENT_INTERVAL_S`, `SHIP_AFTER_S`, `DELIVER_AFTER_S`, `GAUGES_INTERVAL_S` | 30 / 20 / 900 / 60 / 120 / 300 / 15 | order-service jobs |
| `RESERVATION_TTL_SECONDS`, `EXPIRY_SWEEP_INTERVAL_S`, `LOW_STOCK_THRESHOLD`, `STOCK_GAUGE_INTERVAL_S`, `EVENTS_GROUP` | 900 / 30 / 10 / 30 / `inventory-service` | inventory-service |
| `PROVIDER_*` (see §7.3) | | synthetic PSP profile |

### 15.4 Database configuration

`sandbox/db/postgresql.conf` (server), `01-roles.sh` (roles, first boot only),
migrations (schema), compose `DB_*` variables (clients). See §9.

### 15.5 Observability configuration

`prometheus.yml` (targets, intervals), `rules/platform.yml` (SLIs, alerts),
`collector.yaml` (pipelines), `loki.yaml` (labels, retention), `tempo.yaml`
(retention, metrics-generator), Grafana provisioning (datasources, dashboard
provider) and `GF_*` env in compose. See §13.

### 15.6 Feature flags

There are only two behavioural switches in Phase 1:

* `OTEL_ENABLED` — turns the tracer provider and instrumentation off (used by the traffic generator and the unit tests).
* `INTERNAL_ADMIN_ENABLED` — mounts the `/internal/faults` router; a warning `internal_admin_enabled` is logged when on.

`LOG_FORMAT=console` is a developer convenience, not a feature flag.

### 15.7 Fault API configuration

`INTERNAL_ADMIN_ENABLED=true` **and** a non-empty `INTERNAL_ADMIN_TOKEN` are both
required for the admin endpoints to answer anything but 401 (`require_token`
rejects when the configured token is empty). Default is disabled. See §16.

### 15.8 Values that must never be committed

Anything in `.env`: real database passwords, `GRAFANA_ADMIN_PASSWORD`,
`INTERNAL_ADMIN_TOKEN`. The repository only contains `.env.example` with obvious
placeholder values (`*-local-dev`, `admin`, `change-me-internal-token`); `.gitignore`
excludes `.env` and `*.local`, `.dockerignore` keeps both out of images. Because the
passwords are burned into PostgreSQL roles at first boot, rotating them requires
`make clean` or a manual `ALTER ROLE`.

---

## 16. FaultRegistry

File: `sandbox/common/sre_common/faults.py`. Status in Phase 1: **surface only —
no fault behaviour is implemented and nothing is enabled**.

### 16.1 What exists

```mermaid
flowchart LR
    subgraph runtime["Call sites already in the runtime"]
        MW["middleware.py<br/>faults.inbound(route, method)<br/>per HTTP request"]
        DB["db.py _timed()<br/>faults.before_db(operation)<br/>per query"]
        HC["http_client.py request()<br/>faults.outbound(target, method)<br/>per outbound call"]
        EV["events.py _handle()<br/>faults.consumer(event_type)<br/>per event"]
    end
    REG["FaultRegistry (one per service, app.state.ctx.faults)<br/>_faults: enabled FaultSpec by name<br/>_handlers: name → coroutine (EMPTY in Phase 1)"]
    API["/internal/faults (only if INTERNAL_ADMIN_ENABLED)<br/>GET list · PUT enable · DELETE disable · DELETE all<br/>Bearer token"]
    MET["fault_injection_active{service,fault} gauge<br/>0 for all 8 names at start"]
    MW & DB & HC & EV --> REG
    API --> REG
    REG --> MET
```

* `KNOWN_FAULTS` — the catalogue of eight fault names, each bound to one hook and a parameter list.
* `FaultSpec(name, enabled, params)` with a `hook` property derived from the catalogue.
* `FaultRegistry(service_name)` — created once per service by `create_app()`; initialises the gauge to 0 for every known fault; `enable(name, params)` (KeyError for unknown names), `disable`, `clear`, `active()`, `register_handler(name, coroutine)`.
* Four async hooks. Each returns immediately when no fault is enabled (`if self._faults:`), and even with faults enabled does nothing unless a **handler** is registered for that fault name — and no code in Phase 1 registers one. `tests/unit/test_common.py::test_fault_registry_hooks_are_inert_without_handlers` proves both properties.
* `build_internal_router()` — `GET /internal/faults` (known + active), `PUT /internal/faults/{name}` with `{"params": {...}}`, `DELETE /internal/faults/{name}`, `DELETE /internal/faults`. Every route depends on `require_token`, which demands `Authorization: Bearer <INTERNAL_ADMIN_TOKEN>` and refuses when the token is empty.

### 16.2 Every current hook / fault name

| Fault name | Hook | Where the hook runs | Context passed | Params (catalogue) | What it does today | Enabled by default? | Intended future incidents |
|---|---|---|---|---|---|---|---|
| `latency` | `inbound` | `RequestContextMiddleware.__call__`, before the app handles a non-probe request, with the route template and method | `{route, method}` | `delay_ms`, `route`, `probability` | nothing (no handler) | no | added request latency on one route or all routes; "slow service" scenarios |
| `error_rate` | `inbound` | same | `{route, method}` | `status_code`, `route`, `probability` | nothing | no | injected 5xx ratio; `HighErrorRate` alert exercises |
| `cpu_burn` | `inbound` | same | `{route, method}` | `duration_ms`, `probability` | nothing | no | CPU saturation, throttling, latency without errors |
| `memory_leak` | `inbound` | same | `{route, method}` | `bytes_per_request` | nothing | no | growing RSS, OOM kill, `ContainerRestarting` |
| `db_slow_query` | `before_db` | `_Executor._timed()` before every query, with the logical operation name | `{operation}` | `delay_ms`, `operation`, `probability` | nothing | no | slow SQL on one operation; pool pressure; `pg_stat_statements` evidence |
| `db_pool_shrink` | `before_db` | same | `{operation}` | `max_connections` | nothing | no | connection exhaustion (`DbPoolSaturated`, `DATABASE_UNAVAILABLE`) |
| `dependency_timeout` | `outbound` | `ServiceClient.request()` before the first attempt, with target and method | `{target, method}` | `target`, `delay_ms`, `probability` | nothing | no | slow/unavailable dependency (e.g. order→payment), retries, cascading failure, reconciler behaviour |
| `consumer_stall` | `consumer` | `EventConsumer._handle()` inside the consumer span, before the handler | `{event_type}` | `delay_ms` | nothing | no | consumer lag/pending growth, `EventConsumerLagging`, stock never committed |

Activation path (once handlers exist): set `INTERNAL_ADMIN_ENABLED=true` and a
token, restart the service, then `PUT /internal/faults/latency {"params": {"delay_ms": 500, "probability": 0.5}}`
→ `fault_injection_active{fault="latency"}` becomes 1 on that service → the hook
calls the handler on each matching request. `DELETE` disables it and resets the
gauge. Note the gauge flips even today (the registry state is real); only the
*effect* is missing.

### 16.3 How this prepares Phase 2+ without implementing it

* **The seams are cut.** The four hooks sit exactly where a real fault manifests — request path, query path, outbound path, consumer path — and are already invoked in production code with the low-cardinality context the future handlers need (route template, operation name, target, event type). Adding a fault means writing a handler and calling `register_handler`, not touching business code.
* **The control surface exists and is secured.** The admin router, its token check, its 404 for unknown names and its JSON shapes are tested now, so the Incident Simulator can be built against a stable API.
* **The observability of faults exists.** `fault_injection_active` lets dashboards and the future Verification agent distinguish "the platform is broken" from "a fault is injected", and lets evaluations confirm restoration.
* **Complementary levers already exist outside the registry:** every PSP characteristic, pool size, timeout and TTL is an environment variable (a "bad config" incident is a restart with a different value); `SERVICE_VERSION` gives a "bad deployment" marker; container memory limits make leaks lethal in a visible way.
* **Nothing is simulated in Phase 1:** no handler, no default-enabled fault, admin router disabled by default, the token empty by default. The eight names are documentation of intent, not behaviour.

---

## 17. Tests

Layout: `tests/unit/` (no infrastructure), `tests/integration/` (running platform,
marker `integration`), `tests/smoke/` (running platform, marker `smoke`,
ordered `test_01`…`test_07`). Shared fixtures in `tests/conftest.py`.
Configuration in `pyproject.toml`. Dependencies in `tests/requirements.txt`
(pytest 8.3.5, pytest-asyncio 0.26.0, Faker 37.1.0) on top of
`sandbox/common/requirements.txt`.

### 17.1 How to run

| Command | What | Needs |
|---|---|---|
| `make test` / `docker compose run --rm --no-deps tests pytest -q tests/unit` | unit tests inside the `tests` image | Docker only |
| `make integration-test` | `pytest -q tests/integration` | platform up **and seeded** |
| `make smoke-test` | `pytest -q -p no:cacheprovider tests/smoke` | platform up and seeded |
| `pip install -r sandbox/common/requirements.txt -r tests/requirements.txt && pytest tests/unit` | local unit run | Python 3.12 |
| `GATEWAY_URL=http://localhost:8080 ORDER_URL=… DATABASE_URL=… pytest tests/integration` | local integration run against the host ports | platform up, env overrides |

Last verified run (this repository state, via the `tests` container): unit **26 passed**, integration + smoke **31 passed**.

### 17.2 Fixtures (`tests/conftest.py`)

| Fixture | Scope | Provides |
|---|---|---|
| `urls` | session | dict of base URLs from `GATEWAY_URL`, `ORDER_URL`, `PAYMENT_URL`, `INVENTORY_URL`, `PROMETHEUS_URL`, `LOKI_URL`, `TEMPO_URL`, `GRAFANA_URL`, defaulting to the compose service names |
| `database_url` | session | `DATABASE_URL` (defaults to the `sre_readonly` DSN) |
| `redis_url` | session | `REDIS_URL` |
| `http` | session | a plain `httpx.Client(timeout=30)` |
| `gateway` | session | an `httpx.Client` bound to the gateway, after polling `/ready` for up to 120 s |
| `sample_customer` | function | first result of `GET /api/v1/customers/sample?n=1` (fails with "run `make seed`" if empty) |
| `in_stock_products` | function | up to 5 in-stock products from the `books` category |
| helpers `wait_until(predicate, timeout, interval, message)` and `new_traceparent()` | — | polling with a clear failure message; a fresh W3C header whose trace id the test knows |

### 17.3 Unit tests

**`tests/unit/test_common.py`** builds a real FastAPI app with `create_app()`
(tracing off, admin on, token `secret`) plus a `/things/{thing_id}` route and one
fake dependency check, and verifies:

* `/health` 200 and `/ready` 200 with the dependency breakdown; `/ready` 503 `not_ready` when the dependency check returns False.
* `X-Request-ID` is echoed when supplied and generated (≥ 32 chars) when not.
* Error contract: `NotFound` → 404 with `code` and `request_id`; a `RuntimeError` → 500 `INTERNAL_ERROR`.
* `/metrics` contains `http_requests_total{method="GET",route="/things/{thing_id}",…}` (template, not raw path), histogram buckets, in-progress gauge, `service_info`, and no series for `/health` or `/metrics`.
* `/internal/faults` requires the bearer token, lists exactly `KNOWN_FAULTS`, enabling `latency` flips `fault_injection_active` to 1, disabling works, unknown names give 404.
* Registry hooks are inert without handlers and dispatch only to the matching hook once a handler is registered.
* `ServiceClient` retries a GET after a 503 but not a keyless POST; a read timeout becomes `UpstreamError(error_type="timeout")` (using `httpx.MockTransport`, no network).
* JSON logging: key order starts with `timestamp, level, service, version, event`; level upper-cased; extra fields preserved.

**`tests/unit/test_domain.py`**: with a seeded RNG and 1 ms latency, the PSP
approves > 500 of 600 card payments and declines 10–60 at a 5 % rate; high amounts
decline more than low ones; forced timeout/error rates raise `ProviderTimeout` /
`ProviderError`. Traffic `shape()` returns the expected multipliers for each phase
of `ramp-spike`, a bounded `daily` profile, `burst` peaks, and `ValueError` for
unknown names; the journey mix matches the journey functions and sums to 100.
Migration files are `NNNN_` versioned, ordered, unique, contain `CREATE` and
`IF NOT EXISTS`. Each committed dashboard JSON equals the builder's output and has
unique panel ids.

**`tests/unit/test_generator.py`** (small config: 300 customers, 200 products,
1 500 orders, 30 days, fixed anchor): same seed → same fingerprint; different
seeds differ; volumes match the config and relational counts hold; no PII shape;
each line total equals unit × qty and each order total equals the sum of its
lines; status ↔ payment ↔ reservation coherence for every order; timestamps inside
the window and sorted; realistic proportions (60–95 % delivered, 3–12 % payment
failed, ≥ 10 categories, card > paypal > bank transfer, 1-line > 2-line > 3-line
orders, median order 30–400 EUR); the stock ledger reconciles exactly to
`stock_on_hand` and `stock_reserved = 0`.

### 17.4 Integration tests

**`test_api_flow.py`** (through the gateway): catalogue endpoints and shapes;
checkout returns 201 with `CONFIRMED` or `PAYMENT_FAILED`, consistent totals,
reservation and payment ids, and an `Idempotency-Key` replay returns 200 with the
same order; `/summary` shows `order_created` first and recorded payment attempts;
cancelling a confirmed order yields `CANCELLED/REFUNDED`, is idempotent, and the
payment reads `REFUNDED`; customer history; the error contract for unknown order
(404 + `x-request-id`), invalid body (422), unknown customer (404), unknown product
(404), and insufficient stock (409 with `details.items[0].available`); a supplied
`X-Request-ID` comes back.

**`test_platform.py`**: `/health` and `/ready` for all four services with all
dependencies up; expected tables exist, ≥ 1000 customers/products and ≥ 5000 orders
are present, ≥ 4 migrations recorded, `pg_stat_statements` installed; the read-only
role cannot write; a confirmed order ends with `COMMITTED` reservation,
`stock_on_hand − 1`, ledger `{reserve, commit}`, `CAPTURED` payment and events
`[order_created, order_confirmed]` — cross-service consistency via Redis; the
consumer group exists, drains to zero pending/lag after a checkout, and the DLQ does
not grow; each service exposes the required metric families with the `service`
label and without `_created` series; Prometheus reports all ten jobs `up` and the
key rules loaded; container and PostgreSQL metrics exist.

**`test_observability.py`**: a checkout with a client-chosen `traceparent` appears
in Tempo within 60 s with spans from all four services named `POST /api/v1/orders`,
`POST /reservations`, `POST /payments`, `psp.authorize`, SQL verbs and a publish
span; Loki returns lines from the gateway and order-service filtered by the test's
`request_id`, all carrying the chosen `trace_id` and a level; `postgres` is a Loki
`service_name`; Grafana has the three datasources healthy (Tempo via the proxy
`api/echo`) and the seven dashboard uids.

### 17.5 Smoke test (`tests/smoke/test_smoke.py`)

One scripted journey sharing state through `pytest.smoke_ctx`: (01) all services
ready → (02) products and customers present → (03) a confirmed checkout with a
known trace id and request id, reservation `COMMITTED` within 30 s, payment
`CAPTURED` in the summary → (04) Prometheus has `up{job="order-service"}`,
`checkouts_total`, `pg_stat_activity_count`, `container_memory_usage_total_bytes` →
(05) Loki has that request's logs from ≥ 3 services, all with the trace id → (06)
Tempo has the trace with all four services → (07) Grafana datasources healthy and
≥ 7 dashboards.

### 17.6 Isolation vs integration

* Unit tests never open a socket: FastAPI's `TestClient`, `httpx.MockTransport`, a seeded `random.Random`, pure functions. They run in the `tests` image with `--no-deps` or locally.
* Integration and smoke tests treat the platform as a black box reachable over the network, plus two *read* side channels: the database through the `sre_readonly` role (to assert consistency) and Redis (to inspect the consumer group). They never write to the database directly.
* Tests that depend on a probabilistic outcome (a captured payment) retry a handful of times and `skip` rather than fail if the PSP declines every attempt.

### 17.7 What is NOT tested today

* Fault handlers (none exist) and the runtime effect of enabling a fault.
* The reconciler and the abandonment path (would require payment-service to be down for 20–900 s).
* Reservation expiry by the sweeper (15 min) and DLQ delivery after five failures.
* Fulfilment transitions `CONFIRMED → SHIPPED → DELIVERED` (2–5 min delays).
* Concurrency: two simultaneous checkouts on the same product, deadlock freedom under load, `SKIP LOCKED` batches from multiple replicas.
* Graceful shutdown behaviour (`/health` 503 while stopping, trace flush).
* Alert rules actually firing (only their presence is asserted); recording-rule values.
* The traffic generator's journeys against a live platform (only its shapes and mix are unit-tested).
* Grafana panel queries returning data (only datasource health and dashboard presence).
* Windows-specific `make.ps1` behaviour and the `console` log format.
* Load/performance thresholds (p95 targets are documented, not asserted).

---

## 18. CI

File: `.github/workflows/ci.yml`, workflow name `ci`.

**Triggers:** `push` to `main` and every `pull_request`.

**Job `unit`** (`ubuntu-latest`):

1. `actions/checkout@v4`.
2. `actions/setup-python@v5` with Python 3.12 and pip cache.
3. `pip install -r sandbox/common/requirements.txt -r tests/requirements.txt`.
4. `python observability/grafana/build_dashboards.py && git diff --exit-code observability/grafana/dashboards` — regenerates the dashboards and fails if the committed JSON differs (drift guard, independent of the unit test that checks the same thing).
5. `pytest -q tests/unit`.

**Job `platform`** (`ubuntu-latest`, `needs: unit`, `timeout-minutes: 30`):

1. Checkout.
2. `cp .env.example .env` — CI uses the placeholder secrets; nothing sensitive is needed.
3. `docker compose up -d --build --wait --wait-timeout 300` — builds all images (no registry), starts the full stack and waits until every health-checked service is healthy and one-shots have completed.
4. `docker compose run --rm seeder` — loads the deterministic dataset.
5. `docker compose run --rm --no-deps tests pytest -q tests/integration tests/smoke`.
6. On failure: `docker compose ps -a && docker compose logs --tail=100` (diagnostics in the job log).
7. Always: `docker compose --profile tools --profile traffic down -v` (cleanup).

**Services:** none of GitHub's `services:` feature — the compose file *is* the
environment, which keeps CI identical to a laptop run.

**Failure conditions:** any pytest failure, dashboard drift, a compose service not
becoming healthy within 300 s, migration checksum mismatch (`db-migrate` exits 2 →
dependants never start → `--wait` fails), or the 30-minute timeout.

**Artifacts:** none are uploaded; logs are printed inline on failure. The `.env`
created in CI contains only the example placeholders.

---

## 19. Execution walkthrough

From an empty machine (Docker Desktop running, repository cloned) to a trace in
Grafana. Commands are the Linux/macOS form; on Windows use `.\make.ps1 <target>`.

### Step 0 — `make up` (or `cp .env.example .env && docker compose up -d --build`)

Compose reads `.env`, builds seven images from `sandbox/Dockerfile` (the pip layer
is built once and shared), pulls the eight third-party images, creates `sre-net`
and the seven volumes.

### Step 1 — Database initialisation

`postgres` starts with `-c config_file=/etc/postgresql/postgresql.conf`. Because
`postgres-data` is empty, the entrypoint runs `initdb`, creates database
`ecommerce` and superuser `postgres`, then executes `01-roles.sh`: four roles are
created with the passwords from `.env`, `sre_readonly` gets `pg_monitor`, and each
service role gets its `search_path`. `pg_isready` succeeds → **healthy**.

`db-migrate` starts (`python migrate.py`): waits for the DB, creates
`public.schema_migrations`, applies `0001` (extensions, schemas, read-only grants),
`0002` (orders tables), `0003` (payments), `0004` (inventory) — each logged as
`migration_applied` — then `migrations_complete` and exit 0.

### Step 2 — Service startup

`inventory-service` and `payment-service` start in parallel (both need
`db-migrate` completed; inventory also needs `redis` healthy). In each container:

```
service_starting   config={... db_password: "***" ...}
db_pool_ready      host=postgres database=ecommerce schema=inventory pool_min=2 pool_max=10
event_consumer_started  stream=orders.events group=inventory-service consumer=<hostname> handlers=[order.cancelled, order.confirmed, order.payment_failed]   (inventory only)
service_started    port=8000
readiness_changed  ready=true dependencies={postgres: up, redis: up}
```

Uvicorn listens on 8000; the Docker health check hits `/health`; after the first
200 the container is **healthy**. `order-service` then starts (its dependants are
healthy, so its non-critical checks on inventory/payment pass), and finally
`api-gateway`. In parallel `prometheus`, `loki`, `tempo` come up, then
`otel-collector` (which starts tailing `/var/lib/docker/containers/*/*-json.log`
from the end) and `grafana` (which provisions the three datasources and the seven
dashboards from the mounted files).

`docker compose ps` now shows every health-checked service `healthy`;
`curl localhost:8080/ready` returns `{"status":"ready", "dependencies": {...}}`.

### Step 3 — Data seeding: `make seed`

The `seeder` container generates the dataset (`seed_started` → `dataset_generated`
with the fingerprint and counts), truncates the eleven tables, `COPY`s them
(`table_loaded` per table), runs `ANALYZE`, logs `seed_complete` and prints
`Dataset fingerprint: <sha256>`. Within 30 s the inventory gauges
(`inventory_low_stock_products`, …) and order gauges (`orders_by_status_24h`)
reflect the new data.

### Step 4 — Traffic generation: `make traffic`

The `traffic` container runs `traffic_generator.py --rps 6 --duration 300
--scenario ramp-spike`. `bootstrap()` fetches 300 customers and up to 300
in-stock products through the gateway (`bootstrap_complete`), then `traffic_started`.
Every 50 ms the scheduler converts the current target rate into journeys; every
30 s `traffic_progress` logs the target rps, in-flight journeys and orders created.
Prometheus starts scraping `traffic-generator:8000`. After 300 s: `traffic_draining`
→ `traffic_finished`.

### Step 5 — One API request

A `checkout` journey issues `POST /api/v1/orders` with a fresh `Idempotency-Key`.
The gateway's middleware assigns `request_id`; the FastAPI instrumentation opens
the trace; `_proxy` forwards to `order-service:8000/orders` with `X-Request-ID` and
`traceparent`.

### Step 6 — Database writes and the saga

order-service: `orders.get_by_key` (miss) → `customers.get` → `POST
inventory-service:8000/reservations` → inventory runs one transaction (`products.lock_for_reservation`,
`reservations.insert`, `reservation_items.insert`, `products.reserve_stock`,
`stock_movements.insert`) → back in order-service one transaction (`orders.insert`,
`order_items.insert`, `order_events.insert`) → `POST payment-service:8000/payments`
→ payment-service `payments.insert`, `psp.authorize` (≈ 120 ms), `payment_attempts.insert`,
`payments.update_status` → order-service `orders.update_status` (→ `CONFIRMED`) +
`order_events.insert`.

### Step 7 — Redis event

`EventBus.publish("order.confirmed", …)` → `XADD orders.events` (span `orders.events
publish`, log `event_published`). Within 2 s the inventory consumer's `XREADGROUP`
returns it; `commit_by_order` runs (`reservations.lock_by_order`,
`reservation_items.list_for_update`, `products.commit_stock`, `stock_movements.insert`,
`reservations.update_status`); `XACK`; log `event_consumed`; the reservation is
`COMMITTED` and `stock_on_hand` decreased.

The gateway meanwhile returned `201` with the order JSON and `x-request-id`; the
journey then calls `GET /api/v1/orders/{id}` and records `traffic_journeys_total{journey="checkout",outcome="ok"}`.

### Step 8 — Metrics

Within 10 s Prometheus scrapes all services: `http_requests_total` on four services,
`checkouts_total`, `orders_total{status="PENDING_PAYMENT"}` and `{status="CONFIRMED"}`,
`payments_total{status="CAPTURED",payment_method="card"}`,
`payment_provider_requests_total{outcome="approved"}`,
`inventory_reservations_total{outcome="reserved"}` and `{outcome="committed"}`,
`events_published_total`, `events_consumed_total{status="ok"}`, `db_query_duration_seconds`
buckets for every operation above, `db_pool_connections`. 15 s later the recording
rules produce `service:http_latency_p95:rate1m` and `business:orders_per_minute`.

### Step 9 — Logs

> **Current path (since 2026-11-28):** stdout → Docker's `fluentd` log driver → `otel-collector`'s
> `fluentforward` receiver (127.0.0.1:24224) → `transform/docker_logs` (service from the compose label only,
> severity, trace context) → Loki, same record shape. The paragraph below describes the historical path
> (json-file + `filelog`), as observed when this walkthrough was written.

Each container wrote JSON lines to stdout → Docker's json-file → the collector's
`filelog` receiver (poll 500 ms) parsed the envelope and the JSON, set
`service.name` from the compose label, `severity` from `level`, trace context from
`trace_id`/`span_id` → Loki (`otlphttp/loki`). Query
`{service_name=~".+"} | request_id="<id>"` returns roughly a dozen lines from
api-gateway, order-service, inventory-service and payment-service; the consumer's
`event_consumed` / `reservation_committed` lines share the `trace_id` but have no
`request_id`.

### Step 10 — Traces

Every service's `BatchSpanProcessor` exported its spans within ~2 s to
`otel-collector:4317` → Tempo. After the 10 s idle period the trace is queryable:
`GET localhost:3200/api/traces/<trace_id>` or Grafana Explore. Tempo's
metrics-generator has also emitted `traces_service_graph_request_total{client="order-service",server="payment-service"}`
etc. to Prometheus.

### Step 11 — Grafana visualisation

Open `http://localhost:3000` (admin/admin). *Platform Overview* (home) shows
requests/s rising with the ramp, p95 climbing during the peak, orders/min and
revenue/min, four services ready, zero firing alerts, and the latest warnings
(declines) in the log panel. *Business KPIs* shows payments by status and PSP
latency. *Distributed System* draws the service map with the `synthetic-psp` and
`ecommerce` peers. Click a slow trace, then "Logs for this span" to land in Loki on
the same request.

### Step 12 — Verify end to end: `make smoke-test`

Runs `tests/smoke/test_smoke.py` inside the `tests` container and prints `7 passed`.
`make down` stops everything (data kept); `make clean` wipes the volumes; `make reset`
does clean + up + seed.

---

## 20. Example incident observation

No fault injection exists yet, but the platform already produces genuine
degradations under load. Here is how an engineer investigates one with the
Phase 1 stack, using only what is provisioned today.

### Scenario: checkout latency rises during the `ramp-spike` peak

**1. Symptom in Prometheus.** `service:http_latency_p95:rate1m{service="api-gateway"}`
climbs from ~0.7 s toward 1.5 s while `service:http_requests:rate1m` triples. If it
stays above 1.5 s for 3 minutes, the `HighLatencyP95` alert becomes `pending` then
`firing` (`/alerts` in Prometheus, or `ALERTS{alertname="HighLatencyP95"}`). The
error ratio stays near 0 — this is slowness, not failure.

**2. Where in Grafana.** *Platform Overview*: "p95 latency by service" shows
`order-service` rising first and highest, `inventory-service` and
`payment-service` moving less; "Dependency p95 latency" shows the edge
`order-service → payment-service` at ~0.3–0.5 s and `api-gateway → order-service`
carrying the whole checkout time; "App pool utilisation" for `order-service`
approaches 1.0 during the plateau.

**3. Narrowing with Service Detail (order-service).** "p95 latency by route" isolates
`POST /orders` (checkout) from `GET /orders/{order_id}` (fast). "Pool acquire wait
p95 / timeouts" shows acquire wait rising above zero — requests are waiting for
one of the 10 pooled connections. "Query p95 by operation" shows which operations
slowed (`orders.insert`, `orders.update_status`) versus which did not. "Container
CPU %" shows the service and PostgreSQL near saturation.

**4. Hypothesis A — the PSP is slow.** *Business KPIs* → "Payment provider latency
p50/p95": if p95 is still ≈ 0.3–0.5 s and "Payment provider outcomes / s" shows no
timeout growth, the PSP is not the cause. TraceQL `{ name = "psp.authorize" &&
duration > 1s }` returning nothing confirms it. Reject A.

**5. Hypothesis B — PostgreSQL is the bottleneck.** *Database* dashboard:
"Connections / max_connections" is well below 85 % (server capacity is fine),
but "Application pools (in use) vs max" shows order-service pinned at 10 while
"Commits / rollbacks per second" plateaus and "Top statements by mean time" lists
the checkout statements with growing mean time; `pg_stat_activity_count{state="active"}`
is high. `{service_name="postgres"} |~ "duration:"` in Loki shows whether any single
statement crossed 500 ms (usually none — it is many small queries queueing, not
one slow query). Confirm B partially: the pool is saturated because each checkout
holds connections for longer under CPU contention.

**6. Logs.** *Logs Explorer* with `$service=order-service`, "Slow HTTP requests"
(`event="http_request" | duration_ms > 1000`) lists the slow checkouts; pick one
`request_id`, query `{service_name=~".+"} | request_id="…"` to see the whole
request: the `checkout_completed` line's `duration_ms`, the inventory
`reservation_created` timing, the payment `payment_captured` timing. If
`db_pool_acquire_timeout` lines appear, the situation has crossed into errors
(`DATABASE_UNAVAILABLE` 503s), and `HighErrorRate` would follow.

**7. Traces.** From the same log line click the `trace_id` → the waterfall shows
the gateway span (≈ 2 s), inside it the order-service span, inside it: a short
inventory call, then a gap before `INSERT INTO orders` (that gap is pool acquire
wait — it is not a span, it is the absence of one), then `POST /payments` with
`psp.authorize` at ~150 ms, then `UPDATE orders`. Time is spent *between* spans on
order-service, not inside a dependency. `{ resource.service.name = "order-service" } | avg(duration) by (span.http.route)`
quantifies it across many requests.

**8. Redis.** *Service Detail (inventory-service)* "Consumer lag / pending" stays at
0 — events are processed promptly; the asynchronous side is not implicated.
`redis-cli XINFO GROUPS orders.events` confirms `pending 0`.

**9. Conclusion and evidence.** The degradation is CPU/pool contention on
order-service (and the shared PostgreSQL) under 3.5× load; PSP and broker are
healthy. Evidence chain: recording rule → dashboard edge → route → pool acquire
histogram → traces showing inter-span gaps → PostgreSQL server headroom intact →
consumer lag zero. In a later phase the remediation options this points at are
"scale order-service" or "raise `DB_POOL_MAX`", and the Verification step is
`service:http_latency_p95:rate1m` returning below 1.5 s while `traffic_target_rps`
is unchanged.

### Why the stack is shaped this way

Each layer answered a different question: metrics said *that* and *where* (cheap,
aggregated, alertable); dashboards turned the metric vocabulary (`service`,
`route`, `target`, `operation`) into a navigation path; logs gave the *which
request* and the exact numbers; traces gave the *inside of one request* including
time that no component claimed; PostgreSQL and Redis metrics rejected two
hypotheses quickly. Without the shared label vocabulary and the ids in logs and
spans, none of the pivots would have worked.

---

## 21. Current limitations

### 21.1 Intentional simplifications (accepted for the sandbox)

| Limitation | Where | Why acceptable now |
|---|---|---|
| No outbox: events are published after the DB commit; a crash or Redis failure between the two leaves a reservation to expire (15 min) and returns a 500 for an order that is actually confirmed. | `order_service/app/service.py::_settle`, `docs/architecture.md` §3 | Documented; produces a realistic incident family later. |
| `Idempotency-Key` replays return the stored order without comparing the request body. | `OrderService.create_order` | Real APIs often fingerprint the body; not needed to exercise the saga. |
| Cancelling a `PENDING_PAYMENT` order does not coordinate with an in-flight payment: if the PSP later captures it, the payment stays `CAPTURED` while the order is `CANCELLED` (the reconciler only looks at `PENDING_PAYMENT` orders). | `cancel_order`, `reconcile_pending` | Rare window (payment call is ≤ 8 s); a candidate for a future consistency incident. |
| Refunds do not call the PSP; they are a DB state change. | `PaymentService.refund` | No provider network hop exists anyway. |
| The `refund` call passes `retries=1` but keyless POSTs are never retried by `ServiceClient`. | `cancel_order` | Harmless: the refund endpoint is idempotent server-side, and a failure surfaces as 503 without cancelling. |
| The PSP is in-process; there is no network hop, no TLS, no DNS to fail. | `payment_service/app/provider.py` | Its latency and failure modes are configurable, which is what matters for incidents. |
| Single replica per service; no circuit breakers, rate limiting, bulkheads, authentication or TLS at the gateway. | `docker-compose.yml`, `api_gateway` | Would obscure the failure signals the project wants to study; can be added as Phase 2+ scenarios. |
| Plain-text PostgreSQL/Redis/Grafana logs (not JSON) — only resource labels, no structured fields. | `collector.yaml` router | Enough for slow-query and lock evidence via regex. |
| The `PaymentDeclined` error class exists but is unused (declines are a 201 with `PAYMENT_FAILED`). | `sre_common/errors.py` | Business decision: a declined checkout is a normal outcome, not an HTTP error. |
| Reservation `commit`/`release` HTTP endpoints exist but nothing calls them (events do the work). | `inventory_service/app/routes.py` | Operator escape hatch; harmless. |
| `docs/service-topology.md` says downstream services are non-critical for the gateway; the code marks order-service and inventory-service critical. | `api_gateway/app/main.py::on_startup` | Documentation lag; the code behaviour is the sensible one. |

### 21.2 Laptop / resource constraints

* Sized for 4 vCPU / 8 GB Docker Desktop: saturation near 20 rps of the default mix; `ramp-spike` at 6 rps baseline is calibrated to *just* show degradation.
* `synchronous_commit=off` trades crash durability for realistic write latency on a virtual disk.
* Retention is short: Prometheus 7 d / 2 GB, Loki 7 d, Tempo 48 h.
* `docker stats` CPU percentages on Docker Desktop/WSL2 can be inflated; `process_cpu_seconds_total` is the better per-service signal.
* The collector's bind mount of `/var/lib/docker/containers` works on Docker Desktop and Linux; other engines would need a different log discovery mechanism.
* No CPU limits, so a spike degrades every container at once (realistic for a small host, unrealistic for Kubernetes).

### 21.3 Missing production features

* No authentication/authorisation anywhere (gateway, Grafana beyond admin/admin, Prometheus, Loki, Tempo all open on localhost).
* No TLS, no secrets manager (secrets in `.env`), no password rotation path beyond re-initialising the volume.
* No horizontal scaling, no load balancer, no service discovery beyond Docker DNS.
* No alert routing (Alertmanager is not deployed; alerts exist only as Prometheus rule state), no on-call integration, no Grafana alerting provisioning (the `alerting/` folder is empty).
* No backups, no PITR, no replica.
* No caching layer, no CDN, no rate limiting.
* No schema for customers' real data (deliberately: no PII).
* Grafana runs without persistent users/teams beyond the admin; UI edits to dashboards are overwritten by provisioning.
* Exemplars are configured on both ends (`send_exemplars`, `exemplarTraceIdDestination`) but Prometheus is not started with `--enable-feature=exemplar-storage`, so exemplar links are not available in practice.

### 21.4 Future Phase 2+ work (out of scope here, listed only to draw the boundary)

* Fault **handlers** for the eight `KNOWN_FAULTS` and an Incident Simulator that drives them and the environment levers (PSP rates, pool sizes, versions, resource limits) with scenario definitions (injection, expected symptoms, restoration).
* The agentic control plane: monitoring/anomaly/correlation agents reading the Prometheus alerts API and recording rules; log/metrics/trace analysis agents using LogQL/PromQL/TraceQL; a database investigation agent using `sre_readonly`; deployment/config agents comparing `service_info{version}` and start-up configs; remediation/rollback/verification agents acting through allow-listed tools on this compose stack.
* Knowledge base and evaluation harness (`control_plane/`, `incident_simulator/`, `knowledge/`, `evaluations/` in the spec's layout).
* Tests for the untested paths listed in §17.7 (reconciler, expiry, DLQ, concurrency, alert firing).

---

## 22. Knowledge checklist

### What I should understand before starting Phase 2

Tick each item only when you can explain it *and* point at the file that implements it.

**Distributed tracing**
- [ ] What a trace, a span, a span kind (SERVER/CLIENT/PRODUCER/CONSUMER/INTERNAL) and a span link are, and why the Redis consumer uses a link rather than a parent (`sre_common/events.py`).
- [ ] How W3C `traceparent` propagates over HTTP automatically (FastAPI + httpx instrumentation in `sre_common/tracing.py`) and manually through Redis (`ctx_traceparent`).
- [ ] What `ParentBased(TraceIdRatioBased)` sampling means and why the ratio is 1.0 here.
- [ ] Why probe URLs are excluded from tracing and why `OTEL_SEMCONV_STABILITY_OPT_IN=http` matters for span-metrics dimensions.
- [ ] How to read a waterfall and recognise time spent *between* spans (pool wait, event-loop contention).

**Redis Streams and consumer groups**
- [ ] `XADD`, `XREADGROUP … >`, `XACK`, `XPENDING`, `XAUTOCLAIM`, `XINFO GROUPS` and what "pending" vs "lag" mean.
- [ ] At-least-once delivery and why every handler must be idempotent (`_transition`'s "already at target" branch).
- [ ] How redelivery and the dead-letter stream work (`max_delivery_attempts=5`, `orders.events.dlq`).
- [ ] What `MAXLEN ~` trimming and `noeviction` imply.

**Prometheus metrics**
- [ ] Counter vs gauge vs histogram; `rate()`, `increase()`, `histogram_quantile()` over `_bucket` series; why `sum by (le)` is required.
- [ ] The RED method and the golden signals as implemented in `sre_common/middleware.py` and `metrics.py`.
- [ ] Label cardinality: why `route` is a template and ids never become labels.
- [ ] Recording rules vs alert rules, `for:` durations, the rate guards in `platform.yml`, and where alert state is visible.
- [ ] How pull-based scraping works (`prometheus.yml` jobs), what `up` means, and how Tempo's remote-write adds `traces_*` series.

**Loki logs**
- [ ] Index labels vs structured metadata vs parsed fields (`loki.yaml` `otlp_config`) and the cost of each in a query.
- [ ] LogQL stream selectors, line filters (`|~`), label filters (`| level="ERROR"`), `| json`, `rate()`/`count_over_time()` metric queries.
- [ ] How a Docker log line becomes a Loki entry with `service_name`: today the `fluentd` driver + `fluentforward` receiver + OTTL `transform/docker_logs` statements (`otel/collector.yaml`); historically (until 2026-11-28) json-file + the collector's `filelog` operators.
- [ ] Why `request_id` and `trace_id` are on every application log line (`sre_common/logging.py`, `middleware.py`).

**Tempo traces**
- [ ] Trace lookup by id vs TraceQL search; the `{ … }` selector syntax, `resource.` vs `span.` attributes, `status = error`, `duration >`.
- [ ] What the metrics-generator produces (service graph, span metrics) and how Grafana's service map is built from Prometheus series.
- [ ] Trace→logs and logs→trace links in `datasources.yaml`.

**FastAPI microservices**
- [ ] The app factory pattern (`create_app`), lifespan hooks, `app.state`, dependency-free request handlers reading services from `request.app.state`.
- [ ] Pure-ASGI middleware vs `BaseHTTPMiddleware`, and why middleware order matters for trace ids in access logs.
- [ ] Pydantic request/response models as the API contract and how validation errors are surfaced (`VALIDATION_FAILED`).
- [ ] Liveness vs readiness and `critical` dependencies (`sre_common/health.py`).
- [ ] Graceful shutdown (`timeout_graceful_shutdown`, `/health` 503 while stopping, trace flush).

**PostgreSQL pools and behaviour**
- [ ] What an asyncpg pool is, `min/max`, acquire timeout, why exhaustion shows as `DATABASE_UNAVAILABLE` and `db_pool_acquire_timeouts_total`.
- [ ] `search_path`, per-connection `statement_timeout`, `application_name`, `pg_stat_activity`, `pg_stat_statements`.
- [ ] Row locks (`FOR UPDATE`), lock ordering to avoid deadlocks, `SKIP LOCKED` batches, `lock_timeout`, `idle_in_transaction_session_timeout`.
- [ ] Schema-per-service with least-privilege roles and soft (FK-less) cross-schema references.
- [ ] `synchronous_commit=off`: what it changes (durability) and what it does not (atomicity, isolation).
- [ ] Migrations with checksums and why an edited applied migration must fail.

**Retries and timeouts**
- [ ] Connect vs read timeouts, per-dependency budgets (15/5/5 s at the gateway, 3/8 s in order-service) and how they nest.
- [ ] Safe-to-retry rules (idempotent methods or `Idempotency-Key`), retryable statuses (502/503/504), exponential back-off with jitter, retry budgets.
- [ ] How retries interact with idempotency on the server (`ON CONFLICT DO NOTHING`, `PAYMENT_IN_PROGRESS`).
- [ ] Why the PSP retries only on timeout/error and never on decline.

**Saga and idempotency**
- [ ] The checkout saga steps, which are synchronous, which compensation exists for each failure (§6.3), and what "eventual consistency" means for stock.
- [ ] The three idempotency keys (`Idempotency-Key`, reservation `order_id`, payment `order:<id>`) and the optimistic `expected_status` transitions with `version`.
- [ ] The role of the reconciler, the abandonment TTL and the reservation expiry sweeper, and why they share the 900 s horizon.
- [ ] The audit trail (`order_events`, `payment_attempts`, `stock_movements`) and how to reconstruct history from it.

**Observability correlation**
- [ ] The rule "ids in logs and traces, labels in metrics, same vocabulary everywhere" and how §13.6's pivots depend on it.
- [ ] How to go alert → dashboard → route → dependency edge → trace → logs → DB evidence, as in §20.
- [ ] What each of the seven dashboards is *for* and which symptom sends you to which one.
- [ ] How to tell "platform broken" from "fault injected" (`fault_injection_active`) once Phase 2 exists.

**Docker networking and operations**
- [ ] User-defined bridge networks, DNS by service name, internal vs published ports, why every service listens on 8000.
- [ ] `depends_on` conditions (`service_healthy`, `service_completed_successfully`), health check parameters, `restart: unless-stopped`, profiles.
- [ ] Named volumes vs bind mounts, what `down` vs `down -v` destroys, and why roles/passwords live in the `postgres-data` volume.
- [ ] Memory limits, `GOMEMLIMIT`, the collector's `memory_limiter`, and how OOM shows up in metrics.
- [ ] How the collector reads container logs (json-file driver, labels option, root user, read-only mounts).

**Synthetic data and traffic**
- [ ] Why the generator is a pure function of `SeedConfig`, what the fingerprint proves, and what `SEED_ANCHOR` changes.
- [ ] How the journey mix, `JOURNEY_COST`, `max_concurrency` and the scenario shapes produce the load you see, and how to re-calibrate `TRAFFIC_RPS` for your machine.

**The Phase 2 boundary**
- [ ] Exactly which hook points exist, what they receive, what they do today (nothing) and how a handler would be attached (`register_handler`).
- [ ] Which environment variables are the non-code levers (PSP rates, pool sizes, timeouts, TTLs, `SERVICE_VERSION`) and which dashboards/alerts would reveal each.
- [ ] Which read-only interfaces future agents will use: Prometheus HTTP API (`/api/v1/query`, `/api/v1/alerts`, `/api/v1/rules`), Loki (`/loki/api/v1/query_range`), Tempo (`/api/traces/{id}`, `/api/search`), PostgreSQL via `sre_readonly`, Redis `XINFO`, service `/ready` and `/metrics`.
