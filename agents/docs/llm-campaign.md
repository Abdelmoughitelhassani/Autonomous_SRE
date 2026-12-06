# Real-LLM campaign (OpenAI): preparation and runbook

Status: **prepared, DISABLED**. `campaign/manifest.openai-2026-12.json` has `enabled: false`, and the price of
its model is `verified: false`. Nothing in this document has been run against OpenAI.

## What runs, and what does not

| | |
|---|---|
| Agents | The existing Metrics Analysis agent (LangGraph workflow, profile v2) and Logs Analysis agent, unchanged, on the existing `AgentRuntime` (budgets, allowlists, timeouts) |
| Provider | `OpenAICompatProvider` → `https://api.openai.com/v1/chat/completions`, wrapped by `BudgetedLLM` (one shared `CampaignBudget`) |
| Data | Live Prometheus and Loki, queried for **past** windows. Tempo is only used indirectly: there is no traces agent, and the service-graph metrics are read through Prometheus |
| Modes | **A** Metrics alone · **B** Logs alone · **C** both agents, concurrently and independently on the same window, with their claims **compared**. C is not a multi-agent workflow: no agent sees the other, and nothing is correlated or decided |
| Not run | Remediation, ground truth in any agent input, the production orchestrator (it stays `LLM_PROVIDER=offline`, Logs disabled), the `live` compose profile |

## Two phases

1. **Windows (free, no LLM).** The existing driver injects each scenario once, through the simulator's own CLI,
   plus two no-incident controls. It then writes neutral inputs: `inputs/Wxx.json` has the same title for every
   window and no scenario. The evaluator-only labels are `inputs/Wxx.scenario` and `labels/window_labels.json`.

   ```bash
   python -I -B agents/scripts/run_full_campaign.py preflight
   python -I -B agents/scripts/run_full_campaign.py run --campaign agents/eval-data/campaigns/openai-2026-12
   python -I -B agents/scripts/run_full_campaign.py build-windows --campaign agents/eval-data/campaigns/openai-2026-12
   ```

   This phase needs a `plan.json` / `FROZEN.json` like `campaigns/full-2026-11-25b` (same 10-window sequence).
   Its last attempt was cut short when the host went to sleep, so keep the host awake for about 4 to 5 hours.

2. **Investigations (paid, gated).** `sre_campaign` investigates every window in the modes of the manifest.

## Budget layers: what each one guarantees

| Layer | Where | What it guarantees | What it does not |
|---|---|---|---|
| **Application budget** (`sre_agents/llm/budget.py`) | Persistent SQLite ledger `eval-data/<dataset>/llm/<campaign>/budget.sqlite3` | Every request reserves its worst case *before* it is sent: prompt estimate × 1.25, plus `max_tokens`, at the model's price, converted at 1 EUR per USD. Nothing is sent once the internal budget (**7.50 EUR**) cannot cover the next request, and the campaign halts. Restarts never reset the budget. An uncertain request (timeout, 5xx, cancellation) blocks everything until it is reconciled | It relies on the prices in `campaign/pricing.openai.json` being right. OpenAI's invoice is authoritative |
| **Per-investigation caps** | Same ledger, keyed per (investigation, agent) | One agent run can never cost more than its planned worst case | — |
| **Runtime budgets** | `AgentRuntime` (unchanged; the manifest cannot loosen them) | Maximum LLM calls, tokens, tool calls and wall clock per run | Cost (they know nothing about prices) |
| **OpenAI project budget / limit** | OpenAI dashboard, set manually | An extra, provider-side stop | An exact ceiling: enforcement can lag, and requests in flight still complete |
| **Prepaid balance, auto-recharge OFF** | OpenAI billing, set manually | The strongest technical ceiling, if your account uses prepaid credits | — |

## Currency

OpenAI bills in **USD**. The application converts with `eur_per_usd = 1.0`. That over-estimates the cost in EUR
whenever 1 EUR is worth at least 1 USD, which covers card FX fees of a few percent. Re-check the rate before
approval, and lower the internal budget if the euro has fallen to parity or below.

## Manual OpenAI configuration (operator, before approval)

Claude does not access billing settings.

1. Create a **dedicated project** (for example `sre-campaign-2026-12`) and a key for that project only. Never
   reuse a production key.
2. Restrict the project to the campaign model (`gpt-4.1-mini`) if your account offers model allow-lists.
3. Set the project **budget / spending limit to USD 8** (about EUR 7, below the EUR 10 authorisation), with email
   alerts at USD 3 and USD 5. Check in the dashboard whether this limit is *enforced* or *notification-only* on
   your account; the behaviour has varied between account types. Do not rely on it as the only stop.
4. If billing is prepaid: buy at most USD 8 of credit and **disable auto-recharge**. No automatic purchase of any
   kind.
5. Note the project's **rate limits** (RPM / TPM for `gpt-4.1-mini`). The runtime makes one request at a time per
   agent; mode C runs two agents in parallel. A 429 is released (not billed) and retried within the runtime's
   budget.
6. Check the model's **price** on <https://openai.com/api/pricing>. Correct `campaign/pricing.openai.json` if it
   differs, then set `"verified": true` and `"verified_on": "YYYY-MM-DD"`. Every price change alters the ledger
   fingerprint: an existing ledger then refuses to reopen.

## Approval and run (after the review only)

```bash
# 1. dry-run: prints the plan, the worst-case cost, the reserve and why the campaign is not eligible
docker run --rm --network none -v "$PWD/agents/eval-data:/app/eval-data:ro" \
  autonomous-sre/agent-orchestrator-tests:0.1.0 \
  python -m sre_campaign.cli dry-run --manifest campaign/manifest.openai-2026-12.json --eval-data /app/eval-data
# 2. approve: set "enabled": true in the manifest, re-run the dry-run, copy its manifest_sha256 into the
#    campaign env file (from campaign/openai-campaign.env.template; *.env is git- and docker-ignored)
# 3. run (paid) - the only command that reads LLM_API_KEY:
docker run --rm --network sre-net --env-file agents/campaign/openai-campaign.env \
  -v "$PWD/agents/eval-data:/app/eval-data" autonomous-sre/agent-orchestrator-tests:0.1.0 \
  python -m sre_campaign.cli run --manifest campaign/manifest.openai-2026-12.json --eval-data /app/eval-data
# 4. follow / reconcile
python -m sre_campaign.cli budget-status    --manifest ... --eval-data ...
python -m sre_campaign.cli budget-reconcile --manifest ... --eval-data ...   # what blocks the guard (uncertain / orphaned)
python -m sre_campaign.cli budget-resolve   --manifest ... --reservation ID --operator NAME --note "usage page: ..." \
       [--input-tokens N --output-tokens N] [--premium-tier]   # without figures: charged at the full reservation
python -m sre_campaign.cli budget-release-unsent --manifest ... --reservation ID --operator NAME --note "..."
       # only for an orphan whose process died BEFORE the write-ahead "sending" mark (provably never sent)
# 5. score (evaluator; fetch the ground truth of each scenario first with sre_eval.cli fetch-ground-truth)
python -m sre_campaign.cli score --manifest ... --eval-data ...
```

`run` refuses to start unless every condition below holds:
* `enabled` is true;
* `SRE_CAMPAIGN_APPROVED` holds this exact manifest's sha256;
* `LLM_PROVIDER=openai_compat` (never `offline`);
* a key is present;
* the price is verified;
* the windows exist;
* the ledger is neither halted nor blocked.

The run is resumable: a written record is never redone or overwritten.

**Hardened guard (ledger schema v2, 2026-12-03 - see
`eval-data/campaigns/dynamic-agents-upgrade/REPORT-PRECAMPAIGN-HARDENING.md`).** Each request reserves a
*guaranteed* bound, not an estimate: the prompt's UTF-8 bytes plus framing allowances (a byte-level BPE token is
never shorter than one byte), `max_completion_tokens`, the highest input-side rate, the long-context rates above
272K and the x2 premium tier. A request is sent only if `committed + reservation <= internal budget`. A
settlement above its bound is recorded as billed, flagged `bound_violated` and halts the campaign; the
authorised cap is checked separately. Every request is written `reserved`, then `sending` (write-ahead), then
settled. After a crash, open requests of the dead process become `orphaned`: they stay counted and block every
new request until an operator reconciles them with the commands above. Nothing is released automatically. The
ledger is bound to the campaign id, the manifest hash, the model, the budget, the cap, the rate, the safety
factor, the tier factor and the pricing fingerprint. v1 ledgers (the pilot) are never written to:
`budget-status` reads them only.

## How a real provider call is proven

A real call cannot be inferred from `LLM_PROVIDER`. Each settled request in the ledger carries:
* the **model id returned by OpenAI** (for example `gpt-4.1-mini-2025-04-14`);
* its **`x-request-id`**;
* the **usage OpenAI reported**.

Each record's `provider_proof` counts them. The offline providers produce no request id and are named `offline` /
`offline_logs`, which the gates refuse. The totals can be checked against the project's usage page.

## What is recorded and scored

* **Recorded per investigation** (`records/Wxx-<mode>-rN.json`):
  * the neutral input and the full redacted transcripts of every run;
  * tool calls and results;
  * findings, validator verdicts, claims and evidence with provenance;
  * the billing rows (model, tokens, reserved / actual EUR, request id), duration, timeouts and errors;
  * the mode C comparison and the leak check.
* **Scoring** (`sre_campaign/scoring.py`, after the runs, ground truth on the evaluator side only):
  * Metrics diagnosis CORRECT / PARTIAL / WRONG, from the existing `EXPECTATIONS`;
  * Logs detection and localisation;
  * control windows: TN / FP;
  * detection precision and recall per agent;
  * claim-level unsupported and "hallucination" rate (validator-level, not proof), and evidence precision;
  * cost per investigation and per scenario, latency.

  A schema-valid output never counts as correct.

## GPT-6 Luna pilot (prepared 2026-12-03, DISABLED, never run)

| | |
|---|---|
| Manifest | `campaign/manifest.pilot-gpt6-luna-2026-12.json` (`enabled: false`), generated by `scripts/build_campaign_manifest.py --profile gpt-6-luna` from the simulator catalogue |
| Windows | `db_pool_exhaustion`, `payment_provider_outage`, 1 no-incident control |
| Investigations | Mode A (Metrics) + mode B (Logs), once per window = **6 single-agent investigations**. Independent runs on the same windows, not a collaborative workflow |
| Budget | Own ledger (`campaign_id` `pilot-gpt6-luna-2026-12`), cap **EUR 2.00**, internal **EUR 1.60**, reserve EUR 0.40 |
| Pricing | `campaign/pricing.gpt6-luna.json` (verified 2026-12-03 against the official model and pricing pages) |
| Future campaign | `campaign/manifest.gpt6-luna-full-2026-12.json`: 8 scenarios + 2 controls, A + B = 20 investigations, internal EUR 7.50 / cap EUR 10. Proposed only |

**Request shape.** The provider stays on Chat Completions. OpenAI documents that gpt-6-luna supports function calling
on Chat Completions only with `reasoning_effort: "none"`, so the manifest pins:
* `reasoning_effort: "none"`;
* `max_tokens_param: "max_completion_tokens"`. OpenAI deprecates `max_tokens`. `max_completion_tokens` also bounds
  reasoning tokens, so the guard's reservation stays a true worst case;
* `temperature: null` (not sent), because its support is not documented for this model;
* `service_tier: "default"`. `auto` would follow the project's tier, and Fast mode costs 2x.

`ProviderConfig` refuses any other combination for a `gpt-6*` model. Moving to the Responses API is needed only for
a reasoning effort other than `none`.

**Accounting.** Every input token is charged at the highest input-side rate, which is the 12-hour cache write at
USD 0.25/M, 2.5x plain input. Cached reads are not discounted. Output is charged at USD 0.50/M. `completion_tokens`
includes reasoning tokens. If the reported reasoning tokens exceed `completion_tokens`, both are charged. A response
served on a non-standard tier is charged 2x and flagged. Missing usage is charged at the full reservation.

**Separate ledgers.** The pilot and the main campaign keep separate ledgers. Each ledger enforces only its own
limit. Worst case together: EUR 1.60 + EUR 7.50 = EUR 9.10, still below the EUR 10 authorisation. If both run,
lower the later campaign's `internal_eur` by what the pilot actually spent.

**Prerequisites.** Prometheus and Loki keep 7 days of data, so old windows have expired. The pilot needs freshly
recorded windows, investigated within 7 days.

```bash
# 0. traffic (free): start the generator and note its start time (UTC)
docker compose --profile traffic run -d --rm --no-deps --service-ports --name traffic-generator traffic \
  python traffic_generator.py --rps 3 --duration 25200 --scenario steady
# 1. windows (free, no LLM, ~75-90 min): the simulator injects the 2 scenarios through its own CLI
docker compose --profile simulator up -d incident-simulator
D=agents/eval-data/campaigns/pilot-gpt6-luna-2026-12 && mkdir -p "$D"
cp agents/campaign/pilot-gpt6-luna-2026-12.plan.template.json "$D/plan.json"   # then set traffic_started_at
python3 - "$D" <<'PY'        # FROZEN.json: hashes of the driver and the plan, written BEFORE any window
import hashlib, json, sys, datetime as dt; from pathlib import Path
root = Path(sys.argv[1]); agents = Path("agents")
files = ["scripts/run_full_campaign.py", str((root / "plan.json").relative_to(agents))]
(root / "FROZEN.json").write_text(json.dumps({"frozen_at": dt.datetime.now(dt.UTC).isoformat()[:19] + "Z",
  "statement": "Frozen BEFORE any window of this campaign was collected (data collection only, no LLM).",
  "sha256": {f: hashlib.sha256((agents / f).read_bytes()).hexdigest() for f in files}}, indent=1) + "\n")
PY
python -I -B agents/scripts/run_full_campaign.py preflight
python -I -B agents/scripts/run_full_campaign.py run --campaign "$D"
python -I -B agents/scripts/run_full_campaign.py build-windows --campaign "$D"
# 2. dry-run (free): must list only the operator gates
docker run --rm --network none -v "$PWD/agents/eval-data:/app/eval-data:ro" \
  autonomous-sre/agent-orchestrator-tests:0.1.0 \
  python -m sre_campaign.cli dry-run --manifest campaign/manifest.pilot-gpt6-luna-2026-12.json --eval-data /app/eval-data
# 3. approval: rebuild the test image so it contains this code and the manifests:
#      docker build --target test -t autonomous-sre/agent-orchestrator-tests:0.1.0 agents
#    then set "enabled": true, re-run the dry-run,
#    put its manifest_sha256 in agents/campaign/openai-campaign.env (SRE_CAMPAIGN_APPROVED) with the key
# 4. run (PAID) - only after explicit approval
docker run --rm --network sre-net --user "$(id -u):$(id -g)" --env-file agents/campaign/openai-campaign.env \
  -v "$PWD/agents/eval-data:/app/eval-data" autonomous-sre/agent-orchestrator-tests:0.1.0 \
  python -m sre_campaign.cli run --manifest campaign/manifest.pilot-gpt6-luna-2026-12.json --eval-data /app/eval-data
```

## Dynamic agents and the before/after comparison (prepared 2026-12-03, DISABLED)

The dynamic agents are new VERSIONS next to the old ones; the old ones are unchanged and still run:

| | Old | Dynamic |
|---|---|---|
| Metrics | v2: harness triage (~60 fixed queries) injected in the prompt, then catalogue bundles | v3 (`profile="v3"`): no triage; `list_metrics`, `explore_metric`, `query_metrics` (model-written PromQL, periods and resolution of its choice) + the bundles as optional shortcuts |
| Logs | v1: overview with `changes_to_report` / `suggested_calls`, fixed strategy in the prompt | v2 (`version="v2"`): `count_logs`, `log_timeline`, `search_logs` (filters, keywords, grouping, periods of its choice), optional `get_log_overview` without hints |
| Both | — | `record_investigation_step` journal; committed checks must be run (runtime gate); journal rules in the validator |

Campaign modes: **A** Metrics v2, **B** Logs v1, **D** Metrics v3, **E** Logs v2 (C: side by side, unused here).
Manifest: `campaign/manifest.dynamic-compare-2026-12.json` (`enabled: false`), dataset
`eval-data/campaigns/dynamic-compare-2026-12` (copies of the pilot windows W01-W03 and of the coverage windows
`dynamic-agents-2026-12` W01-W08 as W04-W11; see its `PROVENANCE.json`). 11 windows x (A, B, D, E) = 44
investigations. It needs its OWN approval: the pilot authorisation does not cover it.

```bash
# dry-run (free)
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD/agents/campaign:/app/campaign:ro" \
  -v "$PWD/agents/eval-data:/app/eval-data:ro" autonomous-sre/agent-orchestrator-tests:0.1.0 \
  python -m sre_campaign.cli dry-run --manifest campaign/manifest.dynamic-compare-2026-12.json --eval-data /app/eval-data
# approval: rebuild the image (it must contain the dynamic agents), set "enabled": true, re-run the dry-run, keep
# its manifest_sha256; then (PAID) - note --user (the pilot's first launch failed without it):
docker run --rm --network sre-net --user "$(id -u):$(id -g)" --env-file agents/campaign/openai-campaign.env \
  -e SRE_CAMPAIGN_APPROVED=<manifest_sha256 of the enabled manifest> \
  -v "$PWD/agents/campaign:/app/campaign:ro" -v "$PWD/agents/eval-data:/app/eval-data" \
  autonomous-sre/agent-orchestrator-tests:0.1.0 \
  python -m sre_campaign.cli run --manifest campaign/manifest.dynamic-compare-2026-12.json --eval-data /app/eval-data
# score (scorer v2) and autonomy measures
python -m sre_campaign.cli score --manifest campaign/manifest.dynamic-compare-2026-12.json --eval-data /app/eval-data
python -m sre_eval.autonomy /app/eval-data/campaigns/dynamic-compare-2026-12/llm/dynamic-compare-2026-12/records
```

The windows are investigated from Prometheus / Loki (7-day retention): the pilot windows expire around
2026-12-10, the coverage windows around 2026-12-10 too.

## Known limitations

* By default the provider sends `max_tokens` (gpt-4.1-mini, Groq). Reasoning models use
  `max_tokens_param: max_completion_tokens` (see the GPT-6 Luna section). On Chat Completions, GPT-6 models can only
  call tools with `reasoning_effort: none`.
* The chat-completions API reports tokens, not cost: `provider_reported_cost` stays empty, and the ledger cost is
  computed from verified prices. Cached-input discounts are ignored, which is conservative.
* The worst-case plan counts one request of overshoot beyond the cumulative token budgets (+25 %). The ledger is
  the hard limit.
* Each scenario is injected once. The repetitions re-investigate the same window, so they measure LLM variance,
  not incident variance.
* There is no traces agent: Tempo contributes only through service-graph metrics.
