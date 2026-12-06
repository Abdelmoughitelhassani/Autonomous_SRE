# Shared claims, evidence provenance and Metrics validator hardening (Phase 1)

Phase 1 gives every investigation agent's results one typed, source-agnostic form. That form is what the later
phases (correlation, RCA, independent verification, evaluation v2) will consume. Phase 1 does not change what
any model sees: prompts, tool schemas and the agents' output contracts are byte-identical
(`tests/unit/test_contracts.py::test_the_llm_facing_contracts_and_prompts_are_unchanged_by_the_claims_layer`).

## Evidence vs claim

| | Evidence (`contracts/evidence.py`) | Claim (`contracts/claims.py`) |
|---|---|---|
| What | What one query returned: `PrometheusEvidence` (`ev-`), `LogEvidence` (`lg-`), `TraceEvidence` (`tr-`) | What an agent asserts about a signal, in structured form |
| Written by | The tool collectors, from the guarded data source | The harness, deterministically, from the agent's validated output (never by a model) |
| Identity | `<prefix>-sha256(query_id\|query\|window)[:10]` (unchanged) | `cl-sha256(agent\|attempt\|origin\|period)[:12]` |
| Lives in | `InvestigationReport.evidence` (+ raw response on disk, `raw_sha256`) | `InvestigationReport.agent_findings[i].claims` (a `ClaimSet`) |

A claim only *points at* evidence by id. Every id in a claim resolves in the investigation's ledger.

## `SignalClaim`

| Field | Meaning | Source |
|---|---|---|
| `source_agent`, `origin` | The producing agent and the item of its output (`observation o1`, `finding f2`, `persistent_issue p1`) | harness |
| `component` | `ComponentName` (closed list; unknown components are rejected) | data first (series labels / PromQL), else the declared service |
| `signal` | `SignalKind` (Metrics vocabulary); `None` when the source does not name one | agent, closed vocabulary |
| `anomaly_type` | Logs findings only (`LogAnomalyType`) | agent, closed vocabulary |
| `direction` | `increase` / `decrease` / `flat` / `absent`; `None` if it cannot be established | Metrics: the observation's, checked by the validator. Logs: recomputed from the ledger rows by the system's contrast rule, never from the model |
| `period`, `baseline_period` | Incident and baseline windows of the cited evidence | ledger |
| `measures` | Numbers of the ledger rows the item is about (series statistics, log counts) | **ledger only**. A figure that matches no row gives no measure |
| `evidence_ids` | Cited ids that resolve in the ledger (unresolvable ones are left out) | agent ∩ ledger |
| `agent_confidence` | The agent's own confidence, when its contract has one (Logs) | agent |
| `validation_status`, `issue_codes` | `passed` / `passed_with_warnings` / `failed` / `not_validated`, and the codes of the validator issues whose `ref` is this item | validator verdict |

`validation_status` means the claim passed the agent's **deterministic validator**. It is not independent
verification (Phase 6). Free text (statements, summaries) and causal hypotheses are not claim fields: they cannot
be checked and stay in the agent output, reachable through `origin`.

`ClaimSet` = the claims of one agent's final output, plus its `attempt`, `report_verdict` and the `dropped`
items: those whose cited evidence resolves to nothing. Such an item is listed with its unresolved ids, never
presented as a claim.

## Adapters (`agents/metrics_analysis/claims.py`, `agents/logs_analysis/claims.py`)

They are pure functions `(output, ledger, verdict) -> ClaimSet`: deterministic, no LLM, no I/O.

* **Metrics**: one claim per observation. Measures come from the series selected exactly as the validator selects
  them (`workflow/validation.quoted_series`): the series the figures quote, or, without figures, the series of
  the declared service. With neither figures nor service, there are no measures, because nothing says which
  series is meant.
* **Logs**: one claim per finding and per persistent issue. Measures are the ledger row each observation
  designates (`validation._row`). The direction is the contrast of those rows (NEW/UP → increase,
  GONE/DOWN → decrease, none → flat), or `None` if the rows disagree or have no baseline.

`InvestigationService` builds both claim sets. A failure in an adapter is logged and leaves `claims` empty: it
never fails an investigation or changes a finding.

## Provenance (`tools/ledger.py`)

Every agent attempt runs inside `ledger.producing(agent, attempt)` (the LangGraph Metrics node and the Logs runner).
Records added, or served again from the ledger (`AgentRuntime` marks the ids every tool returns), are attributed
to that attempt.

* `ledger.ids_for(agent, attempt)` lists the records an attempt obtained.
* `ledger.with_provenance()` returns copies carrying `EvidenceProvenance(agent, attempt)`; the report stores those.
* The producer is a `ContextVar`, so concurrent agents on one ledger are attributed separately.
* Provenance never changes a record's id, content, raw data or `raw_sha256`.

## Metrics validator rules added in Phase 1

| Code | Severity | Rule |
|---|---|---|
| `direction_contradicted` | error | An `increase`/`decrease` observation whose cited series moved the other way |
| `flat_series_as_change` | error | An `increase`/`decrease` observation whose cited series stayed flat (incident mean within ±10 % of the baseline mean, the offline heuristic's band, and no spike above the baseline max or dip below the baseline mean) |
| `direction_without_values` | warning | A directional observation with neither `incident_value` nor `baseline_value` |
| `figures_from_different_series` | warning | `incident_value` and `baseline_value` match two different series. The direction is then checked against every series that either figure quotes, so mixing series cannot fake a direction |
| `direction_unverifiable` | warning | No series of the declared service, or no incident data, so the direction cannot be checked |
| `stale_evidence` | error | The observation cites a record that an earlier attempt obtained and this attempt did not (`attempt_ids` given by the workflow). The v2 rules also consider only the current attempt's records |
| `anomaly_acknowledged_without_citation` (v2) | warning | A strong deviation that is only mentioned (exact query-id or evidence-id token in uncertainties or summary, no substring), or whose record is cited for another series |

Which series a directional claim is checked against: with figures, the series those figures quote (if none
matches, `value_mismatch` already reports it). Without figures, the series of the declared service, or every
cited series if no service is declared. A series that is absent from the baseline counts as an increase.

`unaddressed_anomaly` (v2) now requires a **structured reference** to be cleared: an observation that cites the
deviation's evidence *and* is about that series (it quotes the series' figures, or declares its service when it
gives none). The prompt still allows "explain it in uncertainties", and the prompts are unchanged. So an exact
textual mention is an acknowledgement: it keeps `ignored_strong_evidence` from firing, as before, but the report
can no longer be plain `valid`.

## Backward compatibility

* Evidence ids, hashes and raw data are unchanged. `provenance` and `claims` are optional and left out of the
  serialised form when empty, so old reports and records load and serialise as before (tested on the recorded
  increment-1 reports).
* `validate_findings(..., attempt_ids=None)` (direct calls, recorded reports) keeps the whole-ledger behaviour.
* Regression on the 2026-11-30 change:
  * The Metrics offline replay of `full-2026-11-25b` W01/W02 is identical to `metrics_offline.txt`.
  * The Logs offline replay (W01, W02 × nominal/down/partial/one_service/flaky_once) has outputs and verdicts
    identical to `logs/runs/offline_final`.
  * Re-validating the recorded LLM reports of `groq-2026-10-17` changes no verdict. One report that was already
    invalid gains one warning.
