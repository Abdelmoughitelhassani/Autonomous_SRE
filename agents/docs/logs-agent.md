# Logs Analysis agent: semantics of its output

## Changes, persistent issues, weak signals

| Kind | Where | Condition (re-computed by the validator from the ledger) |
|---|---|---|
| **Change** | `findings` | at least one cited observation whose contrast is the one the anomaly type announces (`validation.CHANGE_REQUIRED`) |
| **Persistent issue** | `persistent_issues` | selects system-computed candidates (`candidate_ids`): ERROR-level signatures (ERROR, CRITICAL, FATAL, PANIC) with at least the persistent minimum of lines in the incident window AND in the baseline, contrast `none` or `DOWN` |
| **Weak signal** | `conclusion.further_investigation` | anything below these bars (e.g. 9 vs 0, 2 vs 1) |

Contrast classes (`tools/loki/tools.contrast`): two-sided binomial test incident vs baseline, p < 0.001, and
log2 ratio of the smoothed counts. NEW = baseline 0 and at least 11 lines in practice; UP = at least 5 lines,
log2 ratio >= 1; GONE / DOWN symmetric; `none` otherwise.

Every anomaly type announces a change: `new_error` NEW; `error_increase` NEW/UP; `error_decrease`,
`event_disappeared` GONE/DOWN; `restart`, `latency`, `dependency_failure`, `database`, `lock_wait`,
`resource_saturation` NEW/UP; `behaviour_change` any. Changing the type cannot get a `none` row accepted.
Samples and request / trace logs are context only: they never demonstrate a change.

## Severe changes must be reported (prompt v7, 2026-11-25)

Business rule: a signature at **WARNING level or above** (WARN, WARNING, ERROR, CRITICAL, FATAL, PANIC) whose
contrast is **NEW or UP** is an anomaly. The contrast is the only significance test: the model never re-judges it
("not significant", "only a warning" are not reasons). Origin: in the 2026-11-22 independent evaluation, E01's
`event_processing_failed` WARNING (47 vs 0, NEW) was missed in every validated output (0/3), and the validator
only checked ERROR levels.

* `tools/loki/changes.py` computes them from the successful overview records. `get_log_signatures` returns
  `changes_to_report` (each item = a ready observation: evidence id of that service's record, labels, counts,
  change) and `suggested_calls` (deterministic hints: the timeline of the first 3 items, and
  `get_database_logs` when the window has an ERROR-or-above line or a database-related warning).
* The validator re-computes them and requires a finding covering each one, whatever the status
  (`no_anomaly_with_new_errors` for `no_anomaly`, `severe_change_unreported` otherwise).
* INFO / DEBUG changes and GONE / DOWN rows are never required (they may be reported).
* Database groups (v7.2): every group of `get_database_logs` carries `change`, `log2_ratio` and `p`, rendered by
  the same `tools.contrast_row` as the overview rows (`stats.contrast`). The model copies the class; the validator
  recomputes it from the ledger counts and rejects a different one (`observation_mismatch`). Added after the
  11-25 runs where the model wrote `NEW` on groups of class `none` (4 vs 0). The class is derived at rendering,
  not stored in `LogCount`, so there is a single source of truth and evidence records are unchanged.

## Unsupported findings are pruned after the last attempt

When the last attempt is invalid only because of errors local to some findings (ref `fN` or `fN:lg-...`), the
runner removes those findings and validates the rest again (`validation.prune_unsupported`). If the remaining
output is fully valid, it is kept with the warning `findings_pruned` (outcome `validated_with_warnings`), the
summary is prefixed with `[validator removed unsupported finding(s) ...]` and the conclusion's references to
removed ids are dropped. Nothing is added or rewritten. No pruning when an error is global, when no finding would
remain, or when the pruned output is still invalid (e.g. the removed finding was the only cover of a severe change).
Origin: an E01 trial lost a valid NEW-WARNING finding because a second finding (2 vs 0 database lines) was rejected.

## Empty is not unavailable

* `limitations.unavailable_sources` may name only sources whose queries FAILED in the final attempt
  (`status: "error"`). With no failed query it must be empty (`unavailable_source_without_failure`); an entry
  naming an application service or PostgreSQL whose queries did not fail is an error
  (`unavailable_source_contradicted`). A service that logged nothing (idle, stopped) is not unavailable: that goes
  to `missing_data`. Origin: 11-22 Q02 / Q03 named the four services unavailable while Loki answered with empty
  results.
* `insufficient_data` is refused when an overview returned lines (`insufficient_data_with_data`).
* A failed overview can be retried once per service: the global call returns `retry_failed_overviews`
  (`get_log_signatures` with `service`); a successful retry replaces the failed record (same evidence id). Exact
  repeated calls stay refused by the shared runtime.

## Status and baseline assessment

* `status` describes CHANGES only. `no_anomaly` = the overview of every application service succeeded and there
  is **no new anomaly**. It does **not** mean the system is healthy.
* `baseline_assessment`: `healthy` (every overview succeeded and the baseline has no ERROR signature at the
  persistent minimum), `degraded` (there are persistent issues; required when there are), `unknown`.
* `insufficient_data`: no findings, no persistent issues, `unknown`.

## Persistent candidates (computed by the system)

`get_log_signatures` returns `persistent_candidates` (`tools/loki/persistence.py`): for each overview record,
the ERROR-level signatures at or above the persistent minimum in BOTH windows and without a rise, with counts,
rates per minute, contrast, `must_report` and a `candidate_id` (`pc-` + hash of evidence id and labels). The
model only selects and interprets them: a persistent issue lists `candidate_ids` and the candidates' evidence ids;
it copies no number. The validator re-computes the candidates from the ledger: an unknown id, a candidate whose
evidence id is not cited, or one of another component is an error; every `must_report` candidate must be selected
(`persistent_issue_unreported`). A candidate is never a finding. Observations remain accepted for a row the model
cites itself (same checks as before).

## Deduplication of Loki calls (per investigation)

* The collector reuses a SUCCESSFUL record of the same query (same template, LogQL and window) already in the
  investigation's ledger: Loki is not queried again; the record keeps its id, tool, `executed_at` and raw data.
  A failed query is retried. The ledger is per investigation, so nothing is reused across investigations.
* Within one agent attempt, a record already returned to the model is answered by a reference
  (`already_returned`, no content); a new attempt (new conversation) gets the content again, served from the
  ledger (`reused_without_new_query`). Exact repeated calls are still refused by the runtime (`repeated_call`).
* `sre_eval.logs_eval.redundant_calls` still counts a call answered only by references.

## Consistency of the structured output

* Contract: `anomaly_found` needs a finding; `degraded` exactly when there are persistent issues;
  `insufficient_data` has neither.
* Validator: every WARNING-or-above NEW/UP signature of the overview needs a finding (see above); every `lg-`
  token in any text must be a complete id of this investigation (`malformed_evidence_id`, `unknown_evidence`),
  as must the ids in `limitations.failed_queries`.
* The free summary is checked only for explicit statements contradicting the fields: the baseline named
  healthy / degraded / unknown (including "baseline assessment is ...", "baseline_assessment: ...", "baseline
  health is ..."), "no persistent issue" while some are listed, an unqualified "no (new) anomaly" while findings
  are reported: `summary_contradicts_fields`. The prompt asks for "baseline: <value>" in the summary.
  The authoritative sentence is `LogsInvestigationMetadata.headline`, built by the harness from the
  structured fields only.

## Persistence thresholds (heuristic, configurable)

Per window of `m` minutes:

* persistent minimum = `max(LOGS_PERSISTENT_MIN_LINES, ceil(LOGS_PERSISTENT_MIN_PER_MIN * m))`, defaults 10 lines and
  1 line/min;
* must report = `max(LOGS_PERSISTENT_MIN_LINES, ceil(LOGS_PERSISTENT_REQUIRED_PER_MIN * m))` for ERROR signatures,
  default 10 lines/min.

These values are **heuristic**. They were chosen from the 12 available windows (2.5-minute windows), which is a
small and single-fault sample:

* the only window with errors in both windows (pass4, contaminated baseline) has its pool-exhaustion ERROR
  signatures at about 49-157 lines/min in both windows; its next ERROR signature is 11 vs 7 lines;
* the 5 control windows have no ERROR signature with 5 lines or more in the baseline;
* steady WARNING signatures (HTTP 409 conflicts, rejected checkouts) reach 10-29 lines per window (up to about
  12/min) in all 5 controls with contrast `none`: this is normal behaviour, hence warnings never count;
* 10 lines is about the minimum for which NEW is significant (11 vs 0), so a persistent issue needs at least as
  much evidence per window as a new one.

The must-report value (10/min) sits in the wide gap between the largest non-massive ERROR rate seen (4.3/min) and
the massive ones (49/min and more); any value in that gap separates these windows equally well. It should be
revisited on windows of other faults, of other lengths and with real traffic.

## Failed queries

* A record with `status: "error"` is a failed query: its `incident_lines` is null, and the tool envelope lists
  it in `failed_queries`. It can never be cited in a finding or a persistent issue.
* The model must acknowledge failures (`limitations.failed_queries`, `unavailable_sources` or `missing_data`).
  `no_anomaly` and `healthy` need the overview of every service.
* Whatever the model writes, the harness records every failed query from the ledger:
  `LogsInvestigationMetadata.source_errors`, `overview_services_ok` and `overview_services_failed`, and
  `AgentFindings.source_errors` in the investigation report (the field is omitted when empty, so other agents'
  entries are serialised unchanged). Source errors are limitations, never evidence of an anomaly.
