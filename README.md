# Autonomous SRE

**An agentic incident-investigation platform, built and evaluated against a production-shaped system that can be
broken on purpose.**

> **Status: in active development.** Some components are implemented and tested. Others are designed but not built
> yet: the RCA agent, the Independent Verifier and multi-agent orchestration. This README says which is which. Every
> result quoted here comes from a run that actually happened, with its limits.

---

## 1. The problem

When a distributed system degrades, an on-call engineer has to correlate metrics, logs and traces across several
services to find **what** is failing and **why**. Large language models can drive that investigation: choose
queries, read results, form and test hypotheses. They also bring their own failure modes:
- conclusions without evidence;
- invented numbers;
- unbounded tool use and cost;
- unsafe access to data.

Autonomous SRE explores how far an LLM agent can investigate **real telemetry** while being:
- **evidence-bound**: every claim must cite a query result that a deterministic validator re-checks;
- **contained**: tool allowlists, permissions, budgets, timeouts, query guards;
- **measurable**: reproducible injected incidents with an explicit ground truth that agents never see.

## 2. Vision

A multi-agent platform where specialist agents (**Metrics**, **Logs**, **Traces**) investigate in parallel and
exchange unverified leads. An **RCA agent** then ranks causal hypotheses from their validated claims, and an
**Independent Verifier** re-checks them with its own queries before anything is reported. Automatic remediation is
explicitly **out of scope** for now.

| Component | State |
|---|---|
| Production-shaped e-commerce system + full observability | **Implemented** |
| Incident simulator (8 scenarios, ground truth) | **Implemented** |
| `AgentRuntime` (execution harness and guardrails) | **Implemented** |
| Metrics Analysis Agent (Prometheus) | **Implemented**, evaluated with real LLMs |
| Logs Analysis Agent (Loki) | **Implemented**, opt-in in the service |
| Traces Analysis Agent (Tempo) | **Implemented**, standalone runner, one real-LLM test |
| Shared claims / evidence provenance contracts | **Implemented** |
| Contracts for RCA, Verifier, leads between agents | **Defined only** (Pydantic contracts and tests, no agent) |
| RCA agent, Independent Verifier, multi-agent LangGraph orchestration | **Not implemented** (roadmap) |

## 3. Architecture

```
                 ┌──────────────── Incident simulator (fault hooks, TTL, ground truth) ──────────────┐
                 ▼                                                                                    │
   traffic ─▶ api-gateway ─▶ order-service ─▶ payment-service ─▶ synthetic PSP                        │
                    │              │    └──────▶ inventory-service                                   │
                    └──────────────┴──── PostgreSQL 16 · Redis Streams                                │
                                     │                                                                │
         OpenTelemetry ─▶ Prometheus (metrics) · Loki (logs) · Tempo (traces) · Grafana               │
                                     │  read-only, allowlisted HTTP APIs                              │
                                     ▼                                                                │
   ┌─────────────────────────── agent-orchestrator ─────────────────────────────┐   evaluator (offline,
   │  LangGraph workflow: intake → Metrics agent → report validator → finalize │   never visible to the
   │  Logs agent (opt-in, after Metrics) · Traces agent (standalone runner)    │   agents) ◀─────────┘
   │  AgentRuntime: allowlist ∩ permissions, budgets, guards, journal,         │
   │                validator, evidence ledger with provenance                 │
   └───────────────────────────────────────────────────────────────────────────┘
```

Detailed design:
- [`docs/architecture.md`](docs/architecture.md)
- [`docs/service-topology.md`](docs/service-topology.md): who calls whom, timeouts, ports
- [`docs/incident-simulator.md`](docs/incident-simulator.md)
- [`agents/README.md`](agents/README.md): the agent orchestrator
- [`docs/PROJECT_WALKTHROUGH.md`](docs/PROJECT_WALKTHROUGH.md): file-by-file walkthrough of the system under
  observation

## 4. The simulated e-commerce system (`sandbox/`)

| Service | Role |
|---|---|
| **api-gateway** | Public edge (`/api/v1`), request ids, trace propagation, per-dependency timeouts, retries |
| **order-service** | Customers, orders, **checkout saga** (reserve stock → persist → charge → confirm/fail → event), reconciler and fulfilment jobs |
| **payment-service** | Idempotent payments against a **synthetic payment provider**: log-normal latency, realistic declines, timeouts and provider errors, refunds |
| **inventory-service** | Catalogue, stock with reservations committed or released by **Redis Streams events**, expiry sweeper |
| **traffic-generator** | Virtual users running weighted journeys (`steady`, `ramp-spike`, `daily`, `burst`) |

Infrastructure:
- PostgreSQL 16, one schema and role per service;
- Redis 7 Streams;
- a deterministic synthetic dataset (seeded).

**Incident simulator** (`sandbox/simulator/`): controlled, reproducible, reversible incidents injected through the
services' own fault hooks. They are off by default, allowlisted, token-protected and TTL-limited.

| Scenario | Ground-truth root cause |
|---|---|
| `db_pool_exhaustion` | database connection pool exhaustion (order-service) |
| `db_slow_queries` | slow database queries (inventory-service) |
| `payment_provider_outage` | payment provider unavailable (external) |
| `inventory_latency` | inventory-service latency |
| `network_latency` | network latency between services |
| `service_crash_loop` | payment-service process crash loop |
| `cpu_saturation` | order-service CPU saturation |
| `traffic_spike` | ingress traffic spike |

## 5. Observability

- **Metrics:** Prometheus. Service RED metrics, business KPIs, PostgreSQL exporter, container stats through a
  read-only Docker socket proxy.
- **Logs:** structured JSON logs → Docker fluentd driver → OpenTelemetry Collector → **Loki**.
- **Traces:** OpenTelemetry SDK in every service → Collector → **Tempo** (span metrics and service graph through
  the metrics-generator).
- **Grafana:** 7 provisioned dashboards, generated from code (`observability/grafana/build_dashboards.py`).

## 6. The agents (`agents/`)

All three specialists share the same harness and contracts.
- **The model never writes raw queries.** It calls typed tools. The code builds the PromQL, LogQL or TraceQL, and
  checks it against a guard before it is sent.
- **Every number in a finding must come from the evidence ledger.**

| Agent | Source | Tools (examples) | Output |
|---|---|---|---|
| **Metrics Analysis** | Prometheus | catalogue queries per service, saturation and alert triage, exploration within allowlisted metric families | `MetricsAnalysisOutput`: observations citing evidence, confidence rules |
| **Logs Analysis** | Loki | log pattern statistics (focus vs reference period), pattern search, examples (masked) | `LogsAnalysisOutput`: changes only, with copied, verifiable numbers |
| **Traces Analysis** | Tempo | `trace_stats`, `search_traces`, `get_trace` (call tree, self time, critical path), `trace_dependencies`, `trace_attribute_values` | `TracesAnalysisOutput`: findings, hypotheses kept separate from conclusions, limitations |

Each agent produces **shared claims**: a common, source-independent format, with provenance of the evidence per
agent and per attempt. These claims are what a future RCA agent would consume.

## 7. `AgentRuntime`: the safety and control layer

The runtime, not the prompt, enforces the rules:
- **Tool allowlist ∩ permissions**:
  - an agent can only call tools allowed for it **and** permitted by its role (`metrics:read`, `logs:read`,
    `traces:read`);
  - anything else is a recorded violation.
- **Budgets**:
  - max LLM calls, tool calls, cumulated input and output tokens, wall clock, per-call timeouts;
  - an input-token projection forces a final submission before a budget would be exceeded.
- **Query guards**:
  - GET-only clients restricted to a few endpoints;
  - queries are built from typed arguments and re-parsed, with an allowlist of metrics, attributes and services;
  - the simulator, the traffic generator and the agent's own telemetry are hidden from the agents;
  - secrets, IPs and SQL statements are masked in everything the model sees.
- **Investigation journal**:
  - the agent records hypotheses and the checks it commits to;
  - a check can only be resolved with evidence obtained after it was planned;
  - open commitments block the submission.
- **Deterministic validators**: unknown or failed evidence, numbers that do not match the cited row, unsupported
  "changes", invented trace ids, all rejected. One corrective attempt, then pruning or `unvalidated`.
- **Policy**: repeated calls and denied queries count as violations, and a threshold aborts the run. Transcripts are
  redacted.
- **Cost control for paid runs**: a persistent **Budget Guard**.
  - Every LLM request is reserved at its worst-case cost before it is sent, then settled from the provider's usage.
  - A campaign has a hard cap with a reserve inside it.

## 8. Experiments and results

All runs below used the real platform with injected incidents. The ground truth was read by the evaluator **only
after** each investigation.

Each row is a small, exploratory evaluation: one run, a few windows, **no statistical significance**. Costs are
ledger amounts from the Budget Guard (conservative, 1 USD counted as 1 EUR), not yet reconciled with an invoice.

| Date | What was evaluated | LLM | Key result (as recorded) |
|---|---|---|---|
| 2026-11-25 | Logs agent on a control window and `db_pool_exhaustion` (2 of 9 planned windows; the campaign stopped early) | `gpt-4.1-mini` | control: true negative 2/2; `db_pool_exhaustion` nominal: missed 2/2 in the independent runs |
| 2026-12-03 | GPT-6 Luna pilot: Metrics and Logs agents, 3 windows each | `gpt-6-luna` | Metrics: root cause 2/2 correct. Logs: detection 2/2, localisation 1/2. 40/40 claims validated. 21 requests, ≈ €0.044 |
| 2026-12-03 | **Experiment 1**, equal budget: static vs dynamic agents, 11 windows (8 incidents + 3 controls), 44 investigations | `gpt-6-luna` | Metrics v2 (static) RCA **6/8** vs dynamic v3 **3/8** (McNemar p = 0.25; the dynamic agent hit its token budget in 16/18 runs). Logs dynamic detection 7/8 vs 5/8. ≈ €0.73 |
| 2026-12-04 | Metrics v3.1 (dynamic) pilot, same 11 windows | `gpt-6-luna` | **5/11 investigations ended without a report** (output contract, policy aborts, budget): judged *not reliable yet*. 3/8 correct, 1 partial. ≈ €0.15 |
| 2026-12-06 | Metrics triage scan benchmark: anomaly ranking only, not RCA. 24 incidents + 9 controls, held-out split | none (deterministic) | discriminant signal in the top 3 for **21/24** (87.5 %); 0/9 strong false positives on controls; the 3 misses are all `payment_provider_outage` |
| 2026-12-06 | Traces agent harness on 22 real Tempo windows, driven by a reactive **test policy**, not an LLM | none | 22/22 outputs validated, 0 policy violations. The expected component was cited in 12/16 incidents |
| 2026-12-06 | **Traces agent, first real-LLM test**, 1 window (`payment_provider_outage`) | `gpt-6-luna` | adaptive investigation: 11 calls, 14 tool calls, sub-periods, trace drill-down, database ruled out. Latency findings validated. Provider timeouts seen in one trace and kept as an *unverified hypothesis*. RCA **partial**. ≈ €0.057 |

What these results show: the guardrails hold, and real models do run evidence-bound investigations. What they do not
show yet: reliable root-cause analysis. The dynamic agents are not better than the simpler ones at equal budget so
far, and several failure modes are documented and being worked on.

## 9. Current limitations

- **Small evaluations:** pilots and single-window tests, not statistically significant benchmarks.
- **No multi-agent collaboration yet:**
  - the Logs agent runs after the Metrics agent in the service;
  - the Traces agent has its own runner;
  - leads, RCA and Verifier exist only as contracts.
- **Traces Agent, known issue** (diagnosed, fix prepared but **not yet applied** on this branch):
  - Tempo's TraceQL metrics engine (`query_range`) only sees server spans and root spans in this configuration
    (`local_blocks.filter_server_spans`);
  - as a result, `trace_stats` currently under-counts client spans (calls to the database or the payment
    provider).
- **Resources:** the sandbox runs on one VM. Tempo and Loki run close to their memory limits under heavy queries,
  and parallel investigations need admission control.
- **Data that is not published** (see below): some tests need private evaluation data.

## 10. Roadmap

1. Apply the Tempo coverage fix and the journal-ordering fix (prepared and tested).
2. Wire the Logs and Traces agents into the LangGraph workflow, with a lead-exchange step and a global budget per
   investigation.
3. **RCA agent:** rank causal hypotheses citing only validated claims, with supporting **and** contradicting
   evidence.
4. **Independent Verifier:** re-check claims and hypotheses with its own queries (confirmed, refuted or
   unverifiable).
5. Larger evaluation campaigns across all scenarios, with controls.

## 11. Running it

Requirements: Docker with Compose v2. GNU make is optional: `make.ps1` exists for Windows.

```bash
cp .env.example .env          # then set REDIS_PASSWORD and GRAFANA_ADMIN_PASSWORD (or: make secrets)
make up                       # platform + observability (first run builds the images)
make seed                     # deterministic synthetic dataset
make traffic                  # 5-minute traffic scenario
make sim-up                   # enable fault hooks + start the incident simulator
make sim-start SCENARIO=payment_provider_outage
```

Grafana: http://localhost:3000. Every port is bound to `127.0.0.1`.

The agent orchestrator has its own compose file and `.env` (`agents/.env.example`). By default it runs with the
**offline** deterministic provider, so no API key is needed. See [`agents/README.md`](agents/README.md).

### Tests

These were verified on this exact published tree before publication, in Docker, with no network access.

| Suite | Command | Result |
|---|---|---|
| Sandbox unit tests | `make test`, or `pytest tests/unit` with `sandbox/common/requirements.txt` and `tests/requirements.txt` installed | **216 passed** |
| Agent unit tests | `cd agents && pytest tests/unit` (agents' requirements) | **1,299 passed, 16 skipped, 79 failed** |

The 79 agent-test failures are expected on the public tree. Those tests check the real campaign manifests (budgets,
caps, approval hashes, pricing) or private evaluation data, which are **not published**. Integration tests
(`tests/integration`, `agents/tests/integration`) need the running platform.

### What is not in this repository

These are excluded on purpose:
- secrets and `.env` files;
- evaluation datasets and ground-truth labels (`eval-data/`);
- campaign manifests, budget ledgers and reservations;
- raw logs and LLM transcripts.

The code that produced the results above is here. The private data used to score it is not.

---

*Author: [@Abdelmoughitelhassani](https://github.com/Abdelmoughitelhassani).*
