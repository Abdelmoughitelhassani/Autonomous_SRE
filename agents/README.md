# agent-orchestrator — Phase 3, increment 1

A separate, read-only investigation service. It receives an incident, runs the **Metrics Analysis
Agent** under an **execution harness**, orchestrated by a **LangGraph** workflow, and returns a
structured report in which every claim is backed by the Prometheus query that produced it.

It has **no** access to the incident simulator (API, ground truth, catalogue), the services'
`/internal/*` fault hooks, Docker, a shell or Grafana, and it has **no remediation tool**.

```
POST /investigations ─► LangGraph: intake ─► investigate_metrics ─► validate_report ─┬─► finalize
                                                 ▲                                  │ (invalid: 1 retry
                                                 └──────────── validator feedback ──┘  with feedback)
investigate_metrics = deterministic triage (harness) + bounded LLM drill-down (AgentRuntime)
AgentRuntime ─► LLMProvider (Groq / OpenAI-compatible, or "offline")
             └► read-only tools ─► guard (AST via Prometheus parse_query + denylist + result filter) ─► Prometheus
```

## Layout

| Path | Role |
|---|---|
| `sre_agents/contracts/` | Pydantic contracts: `IncidentInput`, evidence (`PrometheusEvidence` alias `Evidence`, `LogEvidence`, `TraceEvidence`, union `AnyEvidence`), `MetricsAnalysisOutput`, `AgentSpec`/`Budget`/`AgentResult`, `InvestigationReport` (see *Multi-source contracts* below) |
| `sre_agents/tools/base.py`, `tools/ledger.py` | Tool interface/registry, `ToolContext` (window, ledger, per-source backends), evidence ledger shared by every source |
| `sre_agents/runtime/runtime.py` | **Execution harness**: input/output validation, tool allowlist ∩ permissions, budgets (LLM calls, tool calls, tokens, wall clock, per-call timeouts), retries, stop rules, violations, logs/metrics |
| `sre_agents/workflow/` | **LangGraph workflow** (`graph.py`) and the deterministic report validator (`validation.py`) |
| `sre_agents/agents/metrics_analysis/` | The agent: spec, versioned prompt, deterministic triage |
| `sre_agents/tools/prometheus/` | Fixed GET-only client, query **catalogue** (`catalog.py`), **guard**, evidence collector, tools |
| `sre_agents/tools/loki/` | Loki (step 1): fixed GET-only client, LogQL **catalogue**, **guard**, `LogEvidence` collector, tools (`logs:read`) |
| `sre_agents/tools/registry.py` | The shared tool registry (Prometheus + Loki); an agent gets allowlist ∩ permissions |
| `sre_agents/llm/` | `LLMProvider` interface, OpenAI-compatible client (Groq), `offline` deterministic provider, `ScriptedLLM` for tests |
| `sre_agents/api.py`, `service.py`, `store.py` | HTTP API, bounded background execution, report persistence (`/data` volume) |
| `tests/unit`, `tests/integration` | No-network unit tests; live tests against Prometheus and the running service |

## What the LLM can and cannot do

* It picks **tools with typed arguments** (`service ∈ {api-gateway, order-service, payment-service,
  inventory-service}`); it never writes PromQL. The tools render templates from `catalog.py`, whose
  metrics all exist in this repository and in Prometheus (`test_every_catalogue_metric_exists_in_prometheus`).
* Every rendered query is still parsed by **Prometheus itself** (`/api/v1/parse_query`) and its AST is
  checked: allowlisted metric names only, no `__name__` regex, no `label_replace`/`label_join`, no
  matcher that can select `incident-simulator`, `traffic-generator` or `agent-orchestrator`.
* Returned series mentioning those components, or named `fault_injection_*`, `incident_*`,
  `traffic_*`, `sre_agent_*`, are dropped (and counted in `filtered_series`).
* The HTTP client only accepts `/api/v1/query_range`, `/api/v1/alerts`, `/api/v1/parse_query` and
  `/-/ready` on `PROMETHEUS_URL` — no `/targets`, `/series`, label enumeration, admin or federation.
* Limits are enforced by `AgentRuntime`, not by the prompt: max LLM calls (the last one forces
  `submit_findings`), tool calls, cumulated tokens, wall clock, per-call timeouts, max policy
  violations (abort), repeated calls refused, one output repair round.
* The report validator rejects observations citing unknown/empty evidence, numbers that do not
  match the cited series (±5 %), dangling references, unsupported confidence (> 0.7 needs ≥ 2
  queries), inconsistent status. One retry with the validator's feedback, then `unvalidated`.

## Configuration (`agents/.env`, copied from `.env.example`)

| Variable | Default | Meaning |
|---|---|---|
| `ORCHESTRATOR_API_TOKEN` | — (required) | Bearer token for `/investigations` |
| `ORCHESTRATOR_PORT` | `8095` | Host port, bound to `127.0.0.1` |
| `LLM_PROVIDER` | `offline` | `offline` (no network, no key) or `openai_compat` |
| `LLM_BASE_URL` | `https://api.groq.com/openai/v1` | Any OpenAI-compatible endpoint (https only) |
| `LLM_MODEL` | — | Required with `openai_compat`; must support tool calling |
| `LLM_API_KEY` | — | **Secret**, only in `agents/.env` (git-ignored) |
| `AGENT_MAX_LLM_CALLS` / `AGENT_MAX_TOOL_CALLS` | 8 / 16 | Per agent run |
| `AGENT_MAX_INPUT_TOKENS` / `AGENT_MAX_OUTPUT_TOKENS` / `AGENT_MAX_TOKENS_PER_CALL` | 60000 / 8000 / 2000 | Token budgets |
| `AGENT_TIMEOUT_S` / `AGENT_LLM_CALL_TIMEOUT_S` / `AGENT_TOOL_TIMEOUT_S` | 120 / 30 / 10 | Timeouts |
| `PROM_MAX_SERIES` / `PROM_MAX_POINTS` / `PROM_MIN_STEP_S` | 50 / 240 / 15 | Query limits |

The orchestrator is a **separate Compose project** (`agents/compose.yaml`). It joins the external
network `sre-net` to reach `prometheus:9090` and reads only `agents/.env` — the root `.env`
(with `INTERNAL_ADMIN_TOKEN`) is never passed to it. The container runs as uid 10001 with a
read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, no Docker socket, port on localhost.

## Run it (Windows, PowerShell or Git Bash, from the repository root)

```powershell
docker compose up -d                                   # 1. the sandbox (creates sre-net, Prometheus)
Copy-Item agents\.env.example agents\.env              # 2. then edit ORCHESTRATOR_API_TOKEN (and the LLM settings)
docker compose -f agents/compose.yaml up -d --build    # 3. the orchestrator
Invoke-RestMethod http://localhost:8095/ready

$h = @{ Authorization = "Bearer <ORCHESTRATOR_API_TOKEN>" }
$body = @{ title = "checkout errors reported"; alerts = @(@{ alertname = "HighErrorRate"; service = "order-service" }) } | ConvertTo-Json -Depth 4
$r = Invoke-RestMethod -Method Post http://localhost:8095/investigations -Headers $h -ContentType application/json -Body $body
Invoke-RestMethod "http://localhost:8095/investigations/$($r.investigation_id)" -Headers $h | ConvertTo-Json -Depth 12
```

Optional body fields: `detected_at` (ISO 8601 with timezone, default now) and `window`
(`{"start": ..., "end": ...}`, 60 s to 1 h, default the 15 minutes before `detected_at`; the
baseline is the window of equal length just before).

To use Groq: in `agents/.env` set `LLM_PROVIDER=openai_compat`, `LLM_MODEL=<a Groq model with tool
calling>`, `LLM_API_KEY=<key>`, then `docker compose -f agents/compose.yaml up -d`.

## Groq models and rate limits (measured 2026-10-17, free / on-demand tier)

`GET /models` for the configured key lists 11 models. Only three are general chat models usable by an agent:

| Model | Tool selection | Forced `submit_findings` with the full schema | Per-minute limits seen | Role here |
|---|---|---|---|---|
| `openai/gpt-oss-120b` | yes, one tool per turn | intermittent `400 tool_use_failed` / `output_parse_failed` | 8k tokens/min, 200k tokens/day | alternative investigator (not better in our runs) |
| `openai/gpt-oss-20b` | yes, one tool per turn | intermittent as a forced tool; **reliable as strict `json_schema`** | 8k tokens/min | **default investigator** + live smoke tests |
| `qwen/qwen3.8-27b` | yes, **parallel** tool calls | unreliable: emits `<tool_call><parameter=…>` that Groq fails to parse on nested objects | 7k input tokens/min, **1k output tokens/min** | not suitable for the structured submission |

Not usable for this agent: `allam-2-7b` (4k context), `whisper-*` / `canopylabs/orpheus-*` (audio),
`meta-llama/llama-prompt-guard-2-*` and `openai/gpt-oss-safeguard-20b` (classifiers - a possible
later use: screening tool outputs for prompt injection).

Consequences handled by the harness:

* **Tokens/minute, not money, is the binding limit**: every call resends the conversation. The provider
  reads `x-ratelimit-*` headers and the runtime waits for capacity (`llm_throttled`) instead of burning
  a call on a 429; 429 waits use `retry-after` / "try again in Ns".
* `AGENT_MAX_CONTEXT_TOKENS` caps one request: older tool results are summarised (evidence ids and
  exact top-series values kept), then the agent is forced to submit. 5500 fits gpt-oss under 8k/min.
* Requests that can never fit the window (Groq `413`, or `429 Request too large … reduce max_tokens`)
  are not retried.
* `400 tool_use_failed` / `output_parse_failed` (Groq validates tool arguments server-side and rejects
  the whole response) are retried with the provider's reason fed back to the model and a temperature
  of 0.4 (a temperature-0 retry repeats the same rejected sample).
* `LLM_FINAL_OUTPUT_MODE=json_schema`: the forced final submission uses a **strict structured output**
  (`response_format: json_schema, strict: true`, constrained decoding) instead of a forced tool call,
  which failed repeatedly on Groq for the large nested findings object. The strict schema makes optional
  fields nullable; nulls are dropped and the Pydantic model stays the validator. Verified with
  `openai/gpt-oss-20b`; not yet with `gpt-oss-120b` (its daily quota was exhausted during the tests).
* A 429 whose wait exceeds 60 s (Groq's **tokens-per-day** quota, 200k for gpt-oss-120b) is not
  retried: the run fails at once with the wait in the message.
* The run's deadline forces the submission while one call (plus a rate-limit wait) still fits;
  two calls are reserved for it. With 8k tokens/min, plan `AGENT_TIMEOUT_S=420`.
* There is **no fallback to `offline`**: a provider failure ends the run as `failed` / `agent_failed`,
  and `/ready` and every agent run report the provider and model actually used.

Live tests (opt-in, consume quota): `docker compose -f agents/compose.yaml --profile live run --rm
agent-live-tests` (`-e LIVE_MODEL=openai/gpt-oss-20b` to target another model).

## Tests

```powershell
docker compose -f agents/compose.yaml --profile test run --rm agent-tests          # unit + live integration
docker compose -f agents/compose.yaml --profile test run --rm agent-tests pytest -q tests/unit   # no platform needed
```

No test needs an LLM key: unit tests use `ScriptedLLM` (including adversarial scripts) and the
`offline` provider; integration tests skip themselves when Prometheus / Loki (`LOKI_URL`) / the service are
not running.
In Git Bash, prefix `docker exec` commands that pass container paths with `MSYS_NO_PATHCONV=1`.

## Metrics v2 and the evaluation harness

`METRICS_PROFILE=v2` (default) adds a deterministic saturation + alerts triage and stricter, generic
validation rules (attribution to a component's own metrics, independent signal families, contradiction by
the component's own metrics, ignored strong deviations). `v1` is kept for side-by-side evaluation.

Every agent entry of a report also carries its **claims**: the source-agnostic, harness-built form of its output.
Every evidence record carries its **provenance** (the agent attempt that obtained it). Directional Metrics
observations must agree with the data, and a retry cannot cite another attempt's evidence. See
[docs/claims-and-evidence.md](docs/claims-and-evidence.md).

`sre_eval/` is a separate evaluator (container `agent-evaluator`, profile `eval`): it alone reads the
ground truth, captures and replays Prometheus interactions offline, scores trials (technical failures
apart from wrong diagnoses) and leak-checks everything sent to the model. See
[docs/evaluation.md](docs/evaluation.md). Tempo is currently unreadable beyond a few minutes; the
recovery procedure (not executed) is in [docs/tempo-recovery.md](docs/tempo-recovery.md).

## Multi-source contracts (step 0, no new behaviour)

The contracts are ready for Logs / Traces agents; nothing produces logs or traces evidence yet.

* **Evidence** - `EvidenceBase` carries the provenance common to every source (`evidence_id`, `tool`,
  `query_id`, `description`, `window`, `executed_at`, `status`, `error`, `truncated`, `raw_sha256`,
  `duration_ms`). `PrometheusEvidence` (`source="prometheus"`, ids `ev-…`) is unchanged apart from the
  `source` field; `LogEvidence` (`loki`, `lg-…`) and `TraceEvidence` (`tempo`, `tr-…`) are **provisional**
  shapes, to be confirmed with the Loki / Tempo tools. `AnyEvidence` discriminates on `source`; a record
  without `source` (every report written before) is Prometheus. Ids are
  `<prefix>-sha256(query_id|query|start|end)[:10]`: Prometheus ids are byte-identical to before.
  Step 1 made `LogEvidence` real (adds `LogCount.stats` and `timeline: list[LogBucket]`).
* **Ledger** - one `EvidenceLedger` per investigation for all sources (`tools/ledger.py`, still importable
  from `tools.prometheus.evidence`); `get(id, source=...)` / `of_source(...)` select one source. The
  Metrics validators (v1, v2) read Prometheus evidence only; a Metrics observation citing another source
  is rejected (`unsupported_evidence_source`).
* **Agents** - permissions `metrics:read`, `logs:read` (the Loki tools), `traces:read` (no tool yet).
  `AgentResult.output` holds any registered output contract (`OUTPUT_MODELS` in `contracts/agent.py`),
  named by `output_model`; stored results without the name are read as `MetricsAnalysisOutput`. An
  `AgentSpec` whose output model is not registered is refused.
* **ToolContext** - `window`, `ledger`, `sources` (`ObservabilitySources`: one typed slot per backend,
  `prometheus` and `loki` = client + collector). Build it with `ToolContext.for_prometheus(...)` or with
  `ObservabilitySources(...)`; tools call `ctx.require_prometheus()` / `ctx.require_loki()` and fail as a
  tool error when the source is absent.
* **Report** - `findings` / `validation` stay the Metrics agent's; `agent_findings` lists each agent's
  validated output (`agent`, `output_model`, `findings`, `validation`); `evidence` holds every source.
  No field can carry a scenario or ground truth (`extra="forbid"` everywhere).

## Loki tools (step 1, no Logs agent yet)

Six tools, all `logs:read`, typed arguments, never LogQL: `get_log_signatures` (service | event | level +
status/code/target/error_type, incident vs equal baseline, contrast class NEW/UP/GONE/DOWN as in the offline
analysis `log-signatures-1`), `get_log_signature_detail` (timeline + 3 entries), `get_log_samples` (≤ 10
entries), `get_request_logs` (one `request_id` across services, with its `trace_id`s), `get_trace_logs` (one
`trace_id`, entries grouped by `span_id`), `get_database_logs` (PostgreSQL: slow statements, errors, lock waits
per client application - statement kind, tables, fingerprint, durations, never the SQL text). No agent is
granted them yet; the Metrics agent cannot reach them (no `logs:read`, not in its allowlist).

The guard (`tools/loki/guard.py`, docstring for details) layers: catalogue-only LogQL re-checked
(`check_logql`: one allowlisted stream per selector - the four services or `postgres` -, known filters and
groupings only, safe literals, no formatting/parsing stage); entries dropped when the stream is not
allowlisted (simulator, `traffic`, orchestrator, `unknown`, tests, infrastructure), the `service` attribute
disagrees with the stream, the event is a control-plane event (`fault_*`, `cpu_burn_*`, `scenario_*`,
`incident_*`, `traffic_*`, `internal_admin_*`), or any key/value/raw line mentions a denied component or
artefact; projection on an allowlist of structured fields (never the raw line, `log_file_name`, `client`...);
masking after NFKC/zero-width normalisation (`pg_sleep` in any form, secrets, IP addresses); a final
fail-closed scan of every tool output. Loki errors become `error` evidence without echoing Loki's text.

Client: `/loki/api/v1/query`, `/loki/api/v1/query_range`, `/ready` only; ≤ 500 entries per request, 5 MB per
response. Not wired into the service yet (no `LOKI_URL` setting; `loki` stays in `FORBIDDEN_HOSTS` for
`PROMETHEUS_URL`). Capture / replay: `python -m sre_eval.cli capture-loki` (see docs/evaluation.md).

## Not in this increment

No other agents (logs, traces, RCA, remediation), no evaluation harness, no OpenTelemetry traces of
the orchestrator (logs + `/metrics` only; `/metrics` is not scraped by Prometheus), no CI job and no
Make targets (they would modify files outside `agents/`).
