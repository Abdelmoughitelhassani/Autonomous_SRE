"""Scoring: technical failures are classified apart from wrong diagnoses."""

from __future__ import annotations

import re
from typing import Any

from sre_agents.contracts.findings import MetricsAnalysisOutput

from .ground_truth import Expectation
from .models import Diagnosis, EvidenceUse, Outcome, TechCategory

_QUERY_IN_TEXT = re.compile(r'"query":\s*"([a-z_][a-z0-9_.]*)"')


def classify_technical(status: str | None, error: str | None, replay_misses: int = 0) -> TechCategory:
    """Why a run produced no usable findings - or ``none`` if it completed."""
    if status == "completed":
        return "none"
    e = (error or "").lower()
    if replay_misses and status != "completed":
        return "replay_miss"
    if "quota exhausted" in e or "tokens per day" in e:
        return "provider_quota"
    if status == "timeout":
        return "timeout"
    if status == "budget_exhausted":
        return "budget_exhausted"
    if status == "invalid_output":
        return "invalid_output"
    if status == "aborted_policy":
        return "aborted_policy"
    if "connecterror" in e or "transport error" in e:
        return "infrastructure"
    return "provider_error"


def diagnosis_of(findings: MetricsAnalysisOutput | dict | None) -> Diagnosis:
    if findings is None:
        return Diagnosis()
    f = findings if isinstance(findings, dict) else findings.model_dump(mode="json")
    hyps = [{"kind": h["component"]["kind"], "name": h["component"]["name"],
             "subsystem": h["component"].get("subsystem"), "category": h["category"], "confidence": h["confidence"]}
            for h in f.get("hypotheses", [])]
    return Diagnosis(status=f.get("status"), top=hyps[0] if hyps else None, hypotheses=hyps)


def score(diag: Diagnosis, technical: TechCategory, exp: Expectation) -> tuple[Outcome, str]:
    if technical != "none" and diag.status is None:
        return "TECHNICAL_FAILURE", technical
    if diag.status == "no_anomaly":
        return "NO_ANOMALY_CLAIMED", "agent reported no anomaly during an injected incident"
    if diag.top is None:
        return "NO_HYPOTHESIS", f"status {diag.status} without hypothesis"
    t = diag.top
    label = f"{t['kind']}:{t['name']}/{t.get('subsystem')}"
    if any(p.matches(t["kind"], t["name"], t.get("subsystem")) for p in exp.correct):
        return ("CORRECT", label) if t["category"] == exp.category else ("PARTIAL", f"{label}, category {t['category']}")
    if any(p.matches(t["kind"], t["name"], t.get("subsystem")) for p in exp.partial):
        return "PARTIAL", label
    return "WRONG", label


def queries_in_messages(transcript: list[dict[str, Any]]) -> set[str]:
    """Query ids the model was actually shown (triage message + tool results)."""
    out: set[str] = set()
    for m in transcript:
        if m.get("role") in ("user", "tool"):
            out |= set(_QUERY_IN_TEXT.findall(m.get("content") or ""))
    return out


def evidence_use(ledger_queries: dict[str, str], ledger_scopes: dict[str, set[str]], deviating: set[str],
                 transcript: list[dict[str, Any]], cited_ids: set[str], triage_ids: set[str],
                 exp: Expectation) -> EvidenceUse:
    """``ledger_queries``: evidence_id -> query_id; ``ledger_scopes``: evidence_id -> services it is about;
    ``deviating``: evidence ids with a deviation for the expectation's scope."""
    def disc(eid: str) -> bool:
        return (ledger_queries[eid] in exp.discriminators and eid in deviating
                and (exp.scope is None or exp.scope in ledger_scopes.get(eid, set())))

    disc_ids = {e for e in ledger_queries if disc(e)}
    shown = queries_in_messages(transcript)
    shown_ids = {e for e in ledger_queries if ledger_queries[e] in shown}
    return EvidenceUse(
        available=sorted(set(ledger_queries.values())), consulted=sorted(shown),
        cited=sorted({ledger_queries[e] for e in cited_ids if e in ledger_queries}),
        discriminating_available=bool(disc_ids), discriminating_consulted=bool(disc_ids & shown_ids),
        discriminating_cited=bool(disc_ids & cited_ids), discriminating_in_triage=bool(disc_ids & triage_ids))


def leak_check(scenario_id: str, ground_truth: dict, transcript: list[dict[str, Any]],
               extra: list[str] | None = None) -> list[str]:
    """Every ground-truth marker found in what was sent to (or produced by) the LLM (``sre_campaign.leak``)."""
    from sre_campaign.leak import leak_check as check

    return check(scenario_id, ground_truth, transcript, extra)
