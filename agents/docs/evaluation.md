# Evaluation harness (`agents/sre_eval`) and Metrics v2

## Separation of duties

| | Investigation (`sre_agents`) | Evaluation (`sre_eval`) |
|---|---|---|
| Receives | `IncidentInput` + read-only tools | captures, scenario id, ground truth |
| Ground truth | never (no field, no import, not in its image) | `eval-data/ground_truth/<scenario>.json`, fetched with the operator's `SIM_TOKEN` |
| LLM | offline / Groq | offline, scripted or recorded transcripts only - **never a hosted model** |
| Container | `agent-orchestrator` (runtime stage: no `sre_eval`, no `eval-data`) | `agent-evaluator` (profile `eval`, mounts `eval-data`, no `agents/.env`) |

Checked by `tests/unit/test_eval_harness.py` (AST import scan, Dockerfile runtime stage, compose mounts,
refusal of hosted LLMs) and, on every trial, by a **leak check**: every message sent to or produced by
the model is scanned for the scenario id, the root-cause id, the ground-truth component string and the
simulator's vocabulary (`incident-simulator`, `fault_injection`, `ground_truth`, ...).

## Capture and offline replay

* `RecordingTransport` stores raw Prometheus exchanges (before the agent's guard) in a capture
  (`capture.json.gz`, keyed by endpoint + parameters, `timeout` ignored).
* `ReplayTransport` serves them offline. The agent's client, guard (incl. the parse_query AST check),
  collector and tools run unchanged. A request absent from the capture gets an explicit
  `replay_miss` error - never invented data - and is counted in the trial record.
* `sweep.capture_window` builds a capture by running the **whole catalogue** (v1 + v2, all services)
  through the agent's own collector, so both profiles can be replayed on the same capture.
  For a past window (`reconstructed_from_tsdb`) Prometheus' TSDB answers the same queries;
  `/api/v1/alerts` (not historical) is rebuilt from the `ALERTS` series at the window end.

## Trial record

`TrialRecord` (one per agent run): configuration (profile, LLM, model, agent and prompt versions,
budget), tools called, evidence **available** (ledger) / **consulted** (shown to the model) / **cited**
(final findings), whether a *discriminating* deviation was available / consulted / cited / already in
the triage, final diagnosis, outcome, technical category, v1 and v2 validator verdicts, tokens, LLM
calls, latency, replay hits/misses, leak hits.

The evidence flags are counted per evidence id: "cited" means an observation cites that evidence, not
that it quotes the series of the expected service (a triage evidence holds every service), and they do
not depend on the validator verdict.  The outcome is scored from the diagnosis only; read it together
with the validator verdicts.

Outcomes: `CORRECT` (component + mechanism + category), `PARTIAL` (right mechanism, adjacent component,
e.g. the pool blamed on PostgreSQL), `WRONG`, `NO_ANOMALY_CLAIMED`, `NO_HYPOTHESIS`, and
`TECHNICAL_FAILURE` with a separate category (`provider_error`, `provider_quota`, `timeout`,
`budget_exhausted`, `invalid_output`, `aborted_policy`, `infrastructure`, `replay_miss`).

## Metrics v2 (profile `v2`, default of the service; `v1` kept for comparison)

* **Triage v2** (harness-run, before the LLM): v1 RED/health + `ALERTS` (pending/firing), pool
  utilisation, pool acquire timeouts, DB query p95, outbound error ratio and p95, container CPU,
  restarts, consumer lag, PostgreSQL connections. The model receives only the ranked deviations
  (max 12, strong first, each with its evidence id and statistics) and the list of flat queries:
  the first request costs the same as v1 (~4k tokens on the Groq captures).
* **Prompt v2**: start from the anomalies; attribution rules; alerts / readiness / dependency checks
  are symptoms; independence of signal families; address every strong anomaly.
* **Validator v2** (`workflow/validation_v2.py`, generic rules, reject or flag only):
  `attribution_unsupported`, `overconfident_single_family`, `contradicted_by_own_metrics`,
  `ignored_strong_evidence` (resource families only) / `unaddressed_anomaly`, `inconsistent_confidence`,
  `observation_scope_mismatch` (warning).
  Hypotheses at confidence <= 0.5 are exploratory: attribution issues only warn.
* **Scope of a series** (attribution and contradiction alike): its labels (`service`, else `job`, else
  `container_name` of an application container for the docker_stats job `docker`), else the single
  component its PromQL pins (aggregations such as `sum by (le)` drop the label); unknown or ambiguous
  scopes count for no service.  The `service` an observation declares is never trusted: it supports a
  hypothesis only through a cited series of that component whose statistics it quotes (observations
  without figures: any cited series of the component), and a declaration that matches none of the
  quoted series raises `observation_scope_mismatch`.

## Commands

```bash
cd agents
python -m sre_eval.cli fetch-ground-truth --scenario db_pool_exhaustion           # SIM_TOKEN=... (operator)
python -m sre_eval.cli import-window --dataset eval-data/datasets/NAME --id pass1 \
       --incident incident.json --scenario db_pool_exhaustion --legacy r_*.json --capture
python -m sre_eval.cli compare --dataset eval-data/datasets/NAME    # -> results/<ts>/{results.json,summary.md}
```

Or in Docker: `docker compose -f agents/compose.yaml --profile eval run --rm agent-evaluator compare --dataset /app/eval-data/datasets/NAME`.

## Limits of offline replay

* The **LLM is not replayed under v2**: without a hosted call we cannot know what the model would answer
  to the v2 triage and prompt. Offline we measure the deterministic parts (triage content, validator
  verdicts on recorded findings, the offline heuristic end to end) and the fidelity of the replay.
* `reconstructed_from_tsdb` captures depend on Prometheus' 7-day retention and ignore samples that were
  not yet ingested at investigation time (measured fidelity on the Groq windows: 100 % of re-executed
  series within 5 %); `activeAt` of alerts is unknown.
* A capture only answers the queries of the catalogue version that built it: a new template needs a new
  capture (misses are reported, not hidden). Traces are not captured yet.

## Loki capture and replay (step 1)

* `loki_sweep.capture_loki_window` runs the Loki catalogue through the agent's own Loki client and
  collector: signature counts of every service, timeline + samples of each addressable signature (exact
  and event-only, ≤ 15 per service), the request_id / trace_id lookups of ids seen in those samples
  (≤ 10 each), the PostgreSQL summary. `meta.backend = "loki"`, `meta.collector` = the collector limits.
* The capture holds the raw responses of those allowlisted queries; the guard runs again on replay, so a
  replay sees exactly what a live run would have shown (tested: same contents, evidence ids, `raw_sha256`).
* Every capture (Prometheus too) is now saved with `meta.fingerprint`, verified on `Capture.load`
  (`CaptureIntegrityError` if a body or key changed), written without gzip timestamp (same capture ->
  same bytes) and **never overwrites** an existing file (`FileExistsError`). Captures saved before this
  step have no fingerprint and load unchanged.
* `python -m sre_eval.cli capture-loki --start ... --end ... --out loki_capture.json.gz [--loki-url URL]`.
