# Incident Simulator (Phase 2)

The Incident Simulator injects **controlled, reproducible, reversible** incidents
into the Phase 1 sandbox so that the platform itself produces realistic symptoms
in Prometheus, Loki, Tempo and its health endpoints - and so that every incident
carries an explicit, machine-readable **ground truth** for the evaluation
framework of the later phases.

No AI agents, no RCA, no remediation live here. This phase is the foundation
they will be tested against.

```
make sim-up                                   # enable fault hooks + start the simulator
make sim-list                                 # the catalogue
make sim-start SCENARIO=db_pool_exhaustion    # inject   (auto-restores after 5 min)
make sim-active                               # what is injected, and what the targets really report
make sim-stop  SCENARIO=db_pool_exhaustion    # restore
make sim-down                                 # restore everything, stop the simulator, disable the hooks
```

Windows: `.\make.ps1 sim-up | sim-list | sim-start -Scenario <id> | sim-active | sim-stop -Scenario <id> | sim-down`.

---

## 1. Architecture

```
                 ┌──────────────────────────────────────────────────────────────┐
                 │  incident-simulator  (compose profile `simulator`, :8085)     │
                 │                                                                │
                 │  catalog.py   8 scenarios = fault actions + ground truth       │
                 │  engine.py    start / stop / TTL / conflicts / reconciler      │
                 │  transport.py plain HTTP to allowlisted hosts only             │
                 │  main.py      GET/POST /scenarios/*   (bearer token)           │
                 └───────┬──────────────┬──────────────┬──────────────┬──────────┘
      PUT/DELETE /internal/faults/{f}   │              │              │  PUT/DELETE /control/load
                         ▼              ▼              ▼              ▼
                 ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌────────────────┐
                 │order-service│ │payment-svc  │ │inventory-svc│ │traffic-generator│
                 │FaultRegistry│ │FaultRegistry│ │FaultRegistry│ │  LoadControl    │
                 └──────┬──────┘ └──────┬──────┘ └──────┬──────┘ └────────────────┘
      hook points:  inbound · before_db · outbound · consumer  (+ stateful faults)
                         │              │              │
                         ▼              ▼              ▼
              real symptoms  ─►  Prometheus · Loki · Tempo · /ready · business metrics
```

Two layers, both built on Phase 1:

| Layer | Where | What |
|---|---|---|
| **Fault primitives** | `sandbox/common/sre_common/faults.py` (+ `db.py`, `http_client.py`, `payment_service/app/provider.py`, `traffic/traffic_generator.py`) | small, allowlisted, parameter-validated behaviours behind the hook points every service already calls. Enabled per service through `/internal/faults` (bearer token, only mounted when `INTERNAL_ADMIN_ENABLED=true`). |
| **Scenarios** | `sandbox/simulator/` | declarative incidents: which primitive(s), on which component, with which parameters, expected symptoms, ground truth, acceptable / ineffective remediations, recovery criteria, restore method, evaluation metadata. Driven by the simulator's API. |

The Phase 1 `FaultRegistry` and its four hook points are reused as-is; they gained
parameter schemas (pydantic, with bounds), a lifecycle for stateful faults
(`on_enable` / `on_disable`), service-specific registrations and real handlers.
No parallel injection mechanism was introduced.

### 1.1 Fault primitives

| Fault | Hook | Effect (real, not simulated) | Parameters (bounded) |
|---|---|---|---|
| `latency` | inbound | `asyncio.sleep` before the handler, inside the server span and the RED timing | `delay_ms` ≤ 30000, `jitter_ms`, `route` prefix, `method`, `probability`, `seed` |
| `error_rate` | inbound | request answered with a 5xx through the standard error contract | `status_code` 5xx, `route`, `method`, `probability`, `seed` |
| `db_slow_query` | before_db | `SELECT pg_sleep(..)` **on the same pooled connection** right before matching operations - slow in Postgres (slow-query log, `pg_stat_activity`, `pg_stat_statements`), an extra DB span, longer connection hold | `delay_ms` ≤ 10000, `operation` prefix, `probability`, `seed` |
| `db_pool_exhaustion` | stateful | N pooled connections checked out and kept busy (`pg_sleep` loop) until disabled; other requests hit the 5 s acquire timeout → 503 `DATABASE_UNAVAILABLE`, `/ready` fails | `held_connections` ≤ pool max |
| `dependency_timeout` | outbound | the call is delayed; the client's deadline is enforced across delay + call, so a delay ≥ timeout is a genuine timeout and the request is **never sent** (black-holed path) | `target`, `delay_ms`, `probability`, `seed` |
| `consumer_stall` | consumer | delay before each event handler (consumer lag grows) | `delay_ms`, `event_type` |
| `cpu_burn` | stateful | 1-4 daemon threads in a tight loop: real CPU, GIL contention → every request slows | `workers` ≤ 4 |
| `process_crash` | one-shot | `CRITICAL fatal_error` log, then `os._exit(code)` after a grace period; Docker's `restart: unless-stopped` brings the container back | `delay_ms`, `exit_code` |
| `payment_provider_degraded` | payment-service only | runtime override of the synthetic PSP: timeouts, HTTP errors, slow answers or declines at a given rate | `mode`, `rate`, `latency_median_ms`, `seed` |
| `load` | traffic-generator only | bounded, time-limited multiplier on the traffic shape (`PUT /control/load`) | `multiplier` ≤ 10, `duration_s` ≤ 3600, `max_concurrency` ≤ 500 |

Probabilistic faults take a `seed` and use their own `random.Random`, so the
same parameters reproduce the same sequence of decisions.

### 1.2 The control plane stays out of the signals

The simulator must not leak the answer into the data the agents will read:

* `/internal/*` requests are *quiet* in every service: no RED metrics, no access
  log line, no server span (`_QUIET_PREFIXES` in `middleware.py`, `excluded_urls`
  in `tracing.py`).
* the simulator runs with `OTEL_ENABLED=false` - no `incident-simulator →
  order-service` edges in the service graph.
* enabling / disabling a fault is logged at DEBUG inside the target (invisible at
  the default INFO level); the audit trail lives in the simulator's own logs
  (`scenario_started`, `scenario_stopped`, `scenario_action_*`).
* the injected crash logs a realistic `fatal_error`, not "fault injected".

What remains visible on purpose, as the **ground-truth plane** for humans and
the evaluator: `fault_injection_active{service,fault}` on each service,
`incident_scenario_active{scenario_id}` / `incident_scenario_runs_total` on the
simulator, `traffic_load_multiplier` on the generator, and the simulator's logs
(`service_name="incident-simulator"`). **The agent harness must deny these
series and that log stream** (see §8).

---

## 2. Scenario model

Every scenario (`sandbox/simulator/app/models.py`, instances in `catalog.py`) is a
validated pydantic object with:

| Field | Meaning |
|---|---|
| `scenario_id`, `name`, `description` | identity; the description never mentions the root cause |
| `target` | component under fault (e.g. `order-service`, `payment-service -> synthetic-psp`) |
| `lifecycle` | `continuous` (fault stays until stop), `repeating` (re-triggered every `repeat_every_s`, e.g. crash loop), `one_shot` |
| `injection_mechanism` | human-readable explanation of *how* |
| `actions[]` | `(service, fault, params[, repeat_every_s])` - the allowlisted primitives to enable |
| `parameters{}` | tunable action params with `default / minimum / maximum`; anything else is rejected at start |
| `expected_symptoms[]` | `(signal ∈ metric/log/trace/health/business, description, query)` - what an observer should see |
| `ground_truth` | `root_cause` (machine id), `category`, `component`, `summary`, `evidence[]` (signals that discriminate it from look-alikes) |
| `acceptable_remediations[]` | `(action, target, note)` - what fixes it |
| `evaluation.ineffective_remediations[]` | plausible actions that do **not** fix it (e.g. restarting payment-service for a PSP outage) |
| `recovery_criteria[]` | `(signal, query, condition)` - when the incident counts as over |
| `restore` | `method` (`disable_faults` / `self_healing` / `reset_load`), description, `reapply_on_restart` |
| `evaluation` | `difficulty`, `blast_radius`, `tags`, `detection_hint_s` |
| `default_duration_s`, `max_duration_s` | TTL: every run auto-restores |
| `preconditions[]` | e.g. "the traffic generator must be running" |

`restore.reapply_on_restart` encodes an important semantic: for causes that live
*outside* the process (a broken provider, a degraded network path) a restart of
the target must **not** make the incident go away, so the simulator re-injects
the fault when it notices the target restarted. For causes that live *inside*
the process (leaked pool, runaway threads) a restart genuinely fixes it; the
simulator then records `cleared_externally` on the action and leaves the run
open - the evaluator can see that (and when) something fixed the incident.

---

## 3. Scenarios

Tuned for the sandbox's timeouts: order→inventory 3 s (2 retries on
idempotent POSTs), order→payment 8 s, gateway→inventory 5 s, gateway→order 15 s,
pool acquire 5 s (pool max 10), PSP timeout 3 s (2 attempts).

### 3.1 `db_pool_exhaustion` - order-service connection pool exhausted

| | |
|---|---|
| Injection | `order-service` / `db_pool_exhaustion` `{held_connections: 10}` - every pooled connection is checked out and kept busy (`SELECT pg_sleep(2)` loop). Tunable: `held_connections` 1-10. |
| Symptoms | `db_pool_connections{service="order-service",state="in_use"} == 10`; `db_pool_acquire_timeouts_total` climbs; every DB-backed order-service route answers 503 after ~5 s (`DATABASE_UNAVAILABLE`), gateway retries idempotent calls (3×5 s); `service_ready{order-service} = 0`, `/ready` lists postgres down; `pg_stat_activity` shows 10 active `order-service` backends running `pg_sleep`; Loki: `event="db_pool_acquire_timeout"` with pool stats, `dependency_failed` at the gateway; `business:orders_per_minute → 0`; traces: order-service spans end in error after ~5 s with no DB child span. |
| Ground truth | `database_connection_pool_exhaustion` @ `order-service.db_pool`. Evidence: only order-service's pool is full; `pg_settings_max_connections` far from reached; payment/inventory DB latency normal; order-service `db_query_duration_seconds` *not* elevated (queries never start). |
| Remediation | acceptable: restart order-service, terminate the stuck backends. Ineffective: restart postgres / inventory-service. |
| Recovery | `in_use < 8` and no acquire timeouts for 60 s, `service_ready == 1`, error ratio < 2 % for 2 min. |
| Restore | disable the fault - connections released within ~2 s. |

### 3.2 `db_slow_queries` - slow SQL on the product catalogue

| | |
|---|---|
| Injection | `inventory-service` / `db_slow_query` `{delay_ms: 800, operation: "products."}` - `pg_sleep(0.8)` on the same connection before every `products.*` operation. Tunable: `delay_ms` 100-5000. |
| Symptoms | `db_query_duration_seconds` p95 up **only** for `operation=~"products.*"` in inventory-service; `GET /products` server-side p95 > 1.5 s (2 queries per page); gateway catalogue routes slow, order routes unchanged; inventory pool `in_use` grows; Postgres slow-query log lines (> 500 ms, `app=inventory-service`) in Loki; `pg_stat_statements` shows `pg_sleep` as the top statement; traces show an ~800 ms `SELECT pg_sleep($1)` span before the real query; checkouts unaffected. |
| Ground truth | `slow_database_queries` @ `inventory-service.catalogue_queries`. Evidence: DB latency elevated only for that operation family; no dependency errors; inventory CPU / pool not saturated; `reservations.*` latency normal. |
| Remediation | acceptable: restart inventory-service, terminate the slow statements. Ineffective: restart order-service, scale out inventory (every replica is as slow). |
| Recovery | `products.*` DB p95 < 50 ms and inventory p95 < 300 ms for 60 s. |
| Restore | disable the fault - the next query is fast. |
| Honest limitation | the slowness is a separate `pg_sleep` statement on the session, so DB spans and the slow-query log show `pg_sleep`, not a slow version of the real SELECT. With 3 000 products no real query can be made slow by e.g. dropping an index. |

### 3.3 `payment_provider_outage` - external PSP stops answering

| | |
|---|---|
| Injection | `payment-service` / `payment_provider_degraded` `{mode: timeout, rate: 1.0, seed: 7}`. Tunable: `rate` 0.1-1.0. |
| Symptoms | `payment_provider_requests_total{outcome="timeout"}` ≈ 100 %; provider latency pinned at 3 s; `payment_failures_total{reason="provider_timeout"}`; payments `FAILED`, orders `PAYMENT_FAILED`, stock released; `business:payment_success_ratio → 0`, `PaymentSuccessRateLow` fires after 5 min; checkout latency ≈ 6 s (2 × 3 s) but HTTP 201; **no 5xx anywhere**, payment-service ready, DB fine; Loki: `payment_provider_timeout`, `payment_failed`; traces: `psp.authorize` spans of 3 s with `psp.outcome=timeout`. |
| Ground truth | `payment_provider_unavailable` @ `synthetic-psp` (dependency, external). Evidence: provider timeouts at 100 %; payment-service error ratio ~0 and readiness OK; restarting payment-service changes nothing (`reapply_on_restart: true`). |
| Remediation | acceptable: escalate to the vendor, acknowledge and wait (the reconciler settles orders once the PSP recovers). Ineffective: restart / scale payment-service, restart order-service. |
| Recovery | payment success > 90 %; no provider timeouts for 2 min. |
| Restore | remove the override; the PSP answers normally again. |

### 3.4 `inventory_latency` - inventory-service is slow to answer

| | |
|---|---|
| Injection | `inventory-service` / `latency` `{delay_ms: 3500}` on every route. Tunable: `delay_ms` 100-10000. |
| Symptoms | inventory-service server-side p95 ≈ 3.5 s on every route; order-service → inventory timeouts (`http_client_errors_total{error_type="timeout"}`), retries, `orders_rejected_total{reason="timeout"}`, `POST /orders` 503 `DEPENDENCY_UNAVAILABLE`; gateway catalogue routes slow (3.5 s < 5 s timeout); inventory **DB latency unchanged**; order-service readiness shows inventory-service down (2 s health timeout); traces: 3.5 s inventory server spans with no slow child. |
| Ground truth | `inventory_service_latency` @ `inventory-service.request_handling` (compute). Evidence: server latency high while DB latency normal; caller latency == callee latency (no network gap); no CPU saturation. |
| Remediation | acceptable: restart inventory-service, roll back. Ineffective: restart order-service / postgres. |
| Recovery | inventory p95 < 300 ms and no client timeouts for 60 s. |
| Restore | disable the fault; in-flight requests finish their delay. |

### 3.5 `network_latency` - order-service → inventory-service path degraded

| | |
|---|---|
| Injection | `order-service` / `dependency_timeout` `{target: inventory-service, delay_ms: 3500}` - the client deadline (3 s) fires before anything is sent. Tunable: `delay_ms` 100-10000 (< 3000 = slow but working). |
| Symptoms | order-service client timeouts and retries toward inventory-service, client p95 at 3 s; checkouts rejected with `reason=timeout`, `POST /orders` 503 after 3 × 3 s (the gateway retries the idempotent POST: ~28 s end to end); **inventory-service server-side rate/latency normal, gateway → inventory catalogue calls normal**; Loki: `upstream_retry` / `upstream_timeout` in order-service only; traces: order-service client spans of 3 s with **no inventory-service span in the trace**. |
| Ground truth | `network_latency_between_services` @ `network.order-service->inventory-service`. Evidence: exactly the discriminators above versus 3.4; restarting either service does not help (`reapply_on_restart: true`). |
| Remediation | acceptable: escalate the network path, raise the client timeout (mitigation). Ineffective: restart inventory-service or order-service. |
| Recovery | no client timeouts on the path for 60 s, client p95 < 300 ms. |
| Restore | remove the outbound delay. |
| Honest limitation | the delay is applied in the caller's process (the outbound hook), not by shaping the Docker network - there is no `tc netem` from inside a container without extra privileges, and the simulator has no host access by design. The caller-side observation is identical. |

### 3.6 `service_crash_loop` - payment-service keeps crashing

| | |
|---|---|
| Injection | `payment-service` / `process_crash` `{delay_ms: 250, exit_code: 1}` re-triggered every 45 s (`lifecycle: repeating`). Tunable: `delay_ms`. |
| Symptoms | `container_restarts_total{payment-service}` increases (`ContainerRestarting` alert), `up{job="payment-service"}` flaps, `service_start_time_seconds` jumps, `process_*` metrics reset; order-service `http_client_errors_total{target="payment-service",error_type="connection_error"}`, checkouts 503 `DEPENDENCY_UNAVAILABLE`, orders stuck `PENDING_PAYMENT` (`orders_pending_payment`), gateway summary fan-out fails; `service_dependency_up{dependency="payment-service"} = 0` on order-service and gateway; Loki: `CRITICAL fatal_error` then `service_starting` in payment-service, `checkout_payment_unavailable` / `dependency_failed` upstream; traces: order-service spans ending in connection errors. |
| Ground truth | `service_process_crash_loop` @ `payment-service.process`. Evidence: restart counter; `fatal_error` with no graceful `service_stopping`; only this target flaps. |
| Remediation | acceptable: roll back the faulty process, stop the crash loop. Ineffective: restart payment-service (it restarts by itself and crashes again), restart postgres. |
| Recovery | no restart for 3 min, target up continuously, pending orders drained. |
| Restore | `self_healing`: the simulator stops re-triggering; Docker brings the service back within ~10 s and the reconciler settles pending orders. |

### 3.7 `cpu_saturation` - order-service is CPU-bound

| | |
|---|---|
| Injection | `order-service` / `cpu_burn` `{workers: 2}`. Tunable: `workers` 1-4. |
| Symptoms | `container_cpu_utilization_ratio{order-service}` and `rate(process_cpu_seconds_total{job="order-service"})` up; order-service p50/p95 up on **every** route (GIL contention), including routes without dependencies (`GET /customers`); gateway latency up only toward order-service; DB latency slightly up (event-loop starvation) but pool not exhausted; no errors; checkout duration p95 up; Loki: slow `http_request` access logs, no errors; traces: uniformly slower order-service spans with gaps between children. |
| Ground truth | `cpu_saturation` @ `order-service.process`. Evidence: CPU high for order-service only; latency up on dependency-free routes; no timeouts / errors / pool saturation. |
| Remediation | acceptable: restart order-service, scale out. Ineffective: restart postgres / inventory-service. |
| Recovery | order-service CPU < 30 % and p95 < 500 ms for 60 s. |
| Restore | disable the fault; the threads stop within milliseconds. |

### 3.8 `traffic_spike` - 4× the user population

| | |
|---|---|
| Precondition | the traffic generator must be running **and** have been started after `make sim-up` (`make traffic-bg`; it reads `INTERNAL_ADMIN_ENABLED` from `.env` at start). Otherwise start fails with `424 PRECONDITION_FAILED` (not running) or `502 INJECTION_FAILED` (running without the control endpoint). |
| Injection | `traffic-generator` / `load` `{multiplier: 4.0, max_concurrency: 200}`, `duration_s` set from the scenario TTL (a second safety net inside the generator). Tunable: `multiplier` 1.5-10. |
| Symptoms | `service:http_requests:rate1m` × 4 on every service; `traffic_target_rps` × 4; latency p95 up roughly proportionally; CPU up on all services and Postgres; pool utilisation up everywhere; `business:orders_per_minute` × 4; log volume × 4 with no new error events. |
| Ground truth | `traffic_spike` @ `ingress.load`. Evidence: uniform increase across services/routes, proportional latency, flat error ratio, nothing pinned. |
| Remediation | acceptable: scale out, rate-limit at the edge, acknowledge and wait. Ineffective: restart order-service. |
| Recovery | gateway request rate < 2× baseline, gateway p95 < 1 s for 60 s. |
| Restore | `DELETE /control/load` on the generator (multiplier back to 1). |

### 3.9 Intentionally not implemented

| Scenario | Why not (yet) |
|---|---|
| **Memory leak** | inside a 256 MB container a real leak ends in an OOM kill within a minute, i.e. it collapses into the crash scenario; a slow, observable RSS ramp needs a controlled allocation rate and a higher memory limit. Deferred rather than faked. |
| **Redis / broker outage, Postgres outage** | would require stopping or partitioning containers, i.e. Docker-level control from the simulator. The simulator deliberately has no docker socket and no shell; a `consumer_stall` primitive exists for messaging incidents and can become a scenario when needed. |
| **Bad deployment / configuration error** | needs image or environment changes (a redeploy), again Docker-level control. `SERVICE_VERSION` and the redacted config log are ready for it. |
| **Real network shaping** (`tc netem`, packet loss) | needs `NET_ADMIN` inside containers or host access. The caller-side `dependency_timeout` reproduces the observable effect on the affected path. |
| **Partial errors (`error_rate`)** as a scenario | the primitive exists and is tested; a scenario was not added because its symptoms overlap with the crash loop's and the initial set favours distinguishable root causes. |

---

## 4. Lifecycle and safety

```
POST /scenarios/{id}/start
  ├─ unknown id ............................ 404 SCENARIO_NOT_FOUND
  ├─ parameter not tunable / out of bounds . 422 INVALID_PARAMETERS
  ├─ (service, fault) already in use ....... 409 SCENARIO_CONFLICT
  ├─ target unreachable .................... 424 PRECONDITION_FAILED   (rolled back)
  ├─ target rejected the fault ............. 502 INJECTION_FAILED      (rolled back)
  └─ ok → run {run_id, expires_at, actions[], ground_truth}; already active → same run, created=false
       │
       │  reconciler (every 5 s): TTL expiry → restore; repeating actions re-fired; continuous
       │  actions verified on the target: missing → re-inject (reapply_on_restart) or mark
       │  cleared_externally
       ▼
POST /scenarios/{id}/stop  (idempotent: restore always executes)  |  TTL  |  simulator shutdown
       └─ faults disabled on every target → system returns to normal
```

Guarantees:

* **Off by default.** `INTERNAL_ADMIN_ENABLED=false` in `.env.example`: no service mounts
  `/internal/*`, the traffic generator mounts no `/control`, and the simulator is
  behind a compose profile. `make sim-up` is the single explicit switch (it sets the
  flag to `true` and recreates the services); `make sim-down` restores everything.
* **Allowlist only.** The simulator can start catalogue scenarios and nothing else;
  scenarios can only name the five compose hosts (`TargetName`); hosts can only
  enable faults that exist in their registry with parameters that pass the
  fault's schema (`extra="forbid"`, numeric bounds). There is no endpoint that
  takes a command, a script, a host name or a free-form fault.
* **No host access.** The simulator container has no docker socket, no shell
  endpoint, no privileges; it speaks HTTP to `sre-net` hosts. Its API is
  published on `127.0.0.1:8085` only and requires the bearer token.
* **Bounded blast radius.** Every parameter has a maximum (delays ≤ 30 s, ≤ 4 burn
  threads, ≤ 10 held connections, load ≤ 10×, spike ≤ 1 h).
* **Never permanently broken.** Every run has a TTL (default 5-10 min, max 15-30
  min per scenario); the traffic generator additionally expires its own multiplier;
  the simulator restores all runs on shutdown; at start-up it sweeps faults left
  behind by a previous process (`orphaned_faults_detected`) and clears them;
  `POST /scenarios/stop-all` and `make sim-down` restore everything regardless of
  the simulator's memory. Restoration is verified by the integration tests for
  every scenario.
* **Reproducible.** Scenarios are code with fixed parameters and seeds; the only
  non-deterministic parts are the platform's own real behaviour (timing, load).

---

## 5. Control interface

Base URL `http://localhost:8085` (host) / `http://incident-simulator:8000` (sre-net).
Every route needs `Authorization: Bearer <INTERNAL_ADMIN_TOKEN>`.

| Method & path | Purpose |
|---|---|
| `GET /scenarios` | catalogue summary (`?include_ground_truth=true` to include it) |
| `GET /scenarios/{id}` | full definition without ground truth (symptoms, remediations, recovery, restore, parameters) |
| `GET /scenarios/{id}/ground-truth` | root cause, acceptable & ineffective remediations, recovery criteria - **for the evaluator** |
| `POST /scenarios/{id}/start` | body `{"duration_s": 300, "parameters": {"delay_ms": 1500}}` (both optional) |
| `POST /scenarios/{id}/stop` | restore; idempotent |
| `GET /scenarios/active` | running scenarios with per-action `observed` (`present` / `missing` / `unreachable` / `n/a`) as reported by the targets |
| `GET /scenarios/history` | last 50 finished runs with their event trail |
| `POST /scenarios/stop-all` | restore everything |
| `GET /health`, `GET /ready`, `GET /metrics` | the simulator is an ordinary sandbox service |

```bash
TOKEN=change-me-internal-token
curl -s -H "Authorization: Bearer $TOKEN" localhost:8085/scenarios | jq '.scenarios[] | {scenario_id, target, difficulty}'
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     localhost:8085/scenarios/inventory_latency/start -d '{"duration_s": 120, "parameters": {"delay_ms": 2000}}'
curl -s -H "Authorization: Bearer $TOKEN" localhost:8085/scenarios/active
curl -s -X POST -H "Authorization: Bearer $TOKEN" localhost:8085/scenarios/inventory_latency/stop
```

Low level (per service, same token): `GET /internal/faults` (known + active),
`PUT /internal/faults/{fault}` `{"params": {...}}`, `DELETE /internal/faults/{fault}`,
`DELETE /internal/faults`. The scenarios are the supported interface; the raw
endpoints are for debugging a primitive.

Make targets wrap `python -m app.cli` inside the container (no curl / jq / Python
needed on the host): `sim-list`, `sim-active`, `sim-start SCENARIO=<id>
[SIM_DURATION=<s>] [SIM_PARAMS="k=v k=v"]`, `sim-stop SCENARIO=<id>`,
`sim-stop-all`. `.\make.ps1 sim-start -Scenario <id> -SimDuration 120 -SimParams "delay_ms=500"` on Windows.

---

## 6. Observing a scenario

**Grafana → Autonomous SRE → Incident Simulator** (`sre-incident-simulator`): the
top row is the ground-truth plane (active scenarios, enabled faults per service,
traffic multiplier); below it the symptoms (error ratio, p95, request rate,
dependency latency/errors, readiness, pools, acquire timeouts, DB p95 by
operation, container CPU and restarts, scrape targets, provider outcomes,
business KPIs), then errors/warnings, the simulator's audit trail and slow/failed
traces. The other dashboards (Platform Overview, Service Detail, Database,
Distributed System, Logs Explorer) show the same symptoms without the ground truth.

**Prometheus** (`localhost:9090`) - the `query` of every expected symptom in the
catalogue is a ready-to-paste expression; the most useful ones:

```promql
fault_injection_active == 1                                        # ground truth: what is enabled where
incident_scenario_active == 1
service:http_error_ratio:rate1m                                    # symptoms
service:http_latency_p95:rate1m
service_target:http_client_latency_p95:rate1m
sum by (service, target, error_type) (rate(http_client_errors_total[1m]))
db_pool_connections{state="in_use"}  /  rate(db_pool_acquire_timeouts_total[1m])
histogram_quantile(0.95, sum by (service, operation, le) (rate(db_query_duration_seconds_bucket[1m])))
sum by (outcome) (rate(payment_provider_requests_total[1m]))
increase(container_restarts_total[10m])  /  up{job=~"api-gateway|order-service|payment-service|inventory-service"}
container_cpu_utilization_ratio  /  rate(process_cpu_seconds_total[1m])
ALERTS{alertstate="firing"}
```

**Loki** (Grafana → Explore → Loki):

```logql
{service_name="order-service"} | json | event="db_pool_acquire_timeout"
{service_name="postgres"} |= "duration:"                                     # slow SQL
{service_name="payment-service"} | json | event=~"payment_provider_timeout|payment_failed"
{service_name="order-service"} | json | event=~"upstream_timeout|upstream_retry|checkout_rejected"
{service_name="payment-service"} | json | event=~"fatal_error|service_starting"    # crash loop
{service_name="order-service"} | json | event="http_request" | duration_ms > 500
{service_name="incident-simulator"} | json | event=~"scenario_.*"                 # audit trail (ground truth)
```

**Tempo** (Grafana → Explore → Tempo, TraceQL):

```
{ resource.service.name = "inventory-service" && span.db.system = "postgresql" && duration > 500ms }   # pg_sleep spans
{ name = "psp.authorize" && span.psp.outcome = "timeout" }
{ resource.service.name = "order-service" && status = error }
{ resource.service.name = "inventory-service" && kind = server && duration > 3s }
{ resource.service.name =~ "api-gateway|order-service|payment-service|inventory-service" && (duration > 2s || status = error) }
```

Sending a `traceparent` header to the gateway lets you pick the trace id and
fetch it with `curl localhost:3200/api/traces/<id>`; the integration tests do
exactly that for the slow-SQL and black-holed-network cases.

**Health**: `curl -i localhost:8001/ready` (order-service) turns 503 with
`"postgres": {"status": "down"}` during `db_pool_exhaustion`; `service_ready` and
`service_dependency_up` follow within 15 s.

---

## 7. Testing

```bash
make test                                                           # unit: primitives, catalogue, engine, API
make integration-test                                               # includes tests/integration/test_simulator_scenarios.py
```

* `tests/unit/test_faults.py` - every primitive: validation and bounds, unknown
  faults, idempotent enable / safe disable, hooks are cheap when idle, latency /
  error / dependency-timeout / consumer-stall behaviour, seeded reproducibility,
  deadline enforcement in `ServiceClient` (the callee is never called),
  `db_slow_query` runs `pg_sleep` on the same connection, `db_pool_exhaustion` holds
  and releases, `cpu_burn` starts/stops threads, `process_crash` exits after the
  grace period (intercepted), provider overrides install and restore, admin API
  (401 / 404 / 422, listing, error contract, quiet `/internal`).
* `tests/unit/test_simulator_engine.py` - catalogue well-formed (distinct ground truths,
  only allowlisted faults, defaults within bounds, no leak in descriptions),
  model rejects unsafe definitions, parameter bounds, start/stop/idempotency,
  unknown scenario, conflicts, rollback on failed injection, TTL expiry, crash-loop
  repetition with an unreachable target, reapply-on-restart vs cleared-externally,
  orphan sweep, API auth and flows.
* `tests/integration/test_simulator_scenarios.py` (needs `make sim-up`; skipped otherwise) -
  every scenario against the live platform: real symptom (timed requests, status
  codes, metrics text), Prometheus and Loki evidence, `observed=present`,
  restoration, idempotent stop, TTL expiry, conflicts, stop-all, and the
  discriminating signal of `network_latency` (inventory-service receives nothing).
  CI runs it with the simulator profile and the traffic generator.

Phase 1 tests are unchanged and still pass.

---

## 8. How the AI agents will use this (later phases)

* **Evaluation loop**: the harness calls `POST /scenarios/{id}/start`, lets the
  platform produce symptoms for `evaluation.detection_hint_s`, hands the agents
  the *observability* interfaces only (Prometheus, Loki, Tempo, `/health`,
  `/ready`), and scores their output against `GET /scenarios/{id}/ground-truth`:
  root-cause id and component for RCA, `acceptable_remediations` /
  `ineffective_remediations` for remediation choice, `recovery_criteria` for
  "did it actually recover", `run.started_at` / `history` events for time-to-detect
  and time-to-recover.
* **Isolation rules the harness must enforce**: agents are denied the simulator
  API, the series `fault_injection_active`, `incident_scenario_*`,
  `traffic_load_multiplier`, and the log stream `service_name="incident-simulator"`
  (a denylist on the Prometheus / Loki tool wrappers). `/internal/*` is already
  invisible in RED metrics, access logs and traces.
* **Remediation semantics**: when an agent restarts a service, the reconciler
  either re-injects the fault (external causes: PSP outage, network path) or
  records `cleared_externally` with a timestamp (internal causes: pool leak, CPU,
  latency) - so "restart everything" is scored as ineffective where it should be.
* **Look-alike pairs are deliberate**: `inventory_latency` vs `network_latency`,
  `db_pool_exhaustion` vs `db_slow_queries`, `service_crash_loop` vs
  `payment_provider_outage` share symptoms at the gateway and differ in the
  evidence listed under each ground truth.

---

## 9. Files

```
sandbox/common/sre_common/faults.py      primitives, schemas, FaultRegistry, /internal/faults
sandbox/common/sre_common/db.py          db_slow_query + db_pool_exhaustion handlers
sandbox/common/sre_common/http_client.py deadline enforcement for dependency_timeout
sandbox/common/sre_common/middleware.py  quiet /internal/*, injected-error contract
sandbox/payment_service/app/provider.py  payment_provider_degraded
sandbox/traffic/traffic_generator.py     LoadControl + /control/load
sandbox/simulator/app/{models,catalog,engine,transport,main,cli,settings}.py
observability/grafana/build_dashboards.py  Incident Simulator dashboard
tests/unit/test_faults.py · tests/unit/test_simulator_engine.py · tests/integration/test_simulator_scenarios.py
```
