"""Import the recorded Groq runs (increment-1 reports) as evaluator trial records.

Each report holds the evidence summaries the agent saw, the transcript and the findings.  The ledger is
rebuilt from the recorded evidence, so the *current* v1 and v2 validators can be applied to the
*recorded* findings on the *recorded* evidence - a like-for-like comparison of the validators.  The
LLM itself cannot be re-run (no hosted calls); what the model would have answered under v2 is NOT
evaluated here.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter

from sre_agents.contracts.evidence import AnyEvidence
from sre_agents.contracts.findings import MetricsAnalysisOutput
from sre_agents.tools.prometheus.evidence import EvidenceLedger
from sre_agents.workflow.validation import validate_findings

from .ground_truth import Expectation
from .models import TrialRecord
from .scoring import classify_technical, diagnosis_of, evidence_use, leak_check, score
from .trial import TRIAGE_TOOLS, ledger_views


_ANY_EVIDENCE: TypeAdapter[AnyEvidence] = TypeAdapter(AnyEvidence)


def ledger_from_report(report: dict[str, Any]) -> EvidenceLedger:
    ledger = EvidenceLedger()
    for e in report.get("evidence", []):
        ledger.add(_ANY_EVIDENCE.validate_python(e))
    return ledger


def _verdict(findings: MetricsAnalysisOutput | None, ledger: EvidenceLedger, profile: str) -> dict[str, Any]:
    v = validate_findings(findings, ledger, profile=profile)
    return {"verdict": v.verdict, "errors": sorted({i.code for i in v.issues if i.severity == "error"}),
            "warnings": sorted({i.code for i in v.issues if i.severity == "warning"}),
            "messages": [i.message for i in v.issues if i.severity == "error"][:4]}


def import_report(path: Path, *, window_id: str, scenario_id: str, ground_truth: dict,
                  exp: Expectation) -> list[TrialRecord]:
    report = json.loads(path.read_text(encoding="utf-8"))
    ledger = ledger_from_report(report)
    queries, scopes, deviating = ledger_views(ledger, exp)
    triage_ids = {e.evidence_id for e in ledger.all() if e.tool in TRIAGE_TOOLS}
    runs = report.get("agent_runs", [])
    records = []
    for i, run in enumerate(runs, 1):
        transcript = run.get("transcript", [])
        out = run.get("output") if run.get("status") == "completed" else None
        if out is None and i == len(runs) and run.get("status") == "completed":
            out = report.get("findings")
        findings = MetricsAnalysisOutput.model_validate(out) if out else None
        cited = {eid for o in (findings.observations if findings else []) for eid in o.evidence_ids}
        technical = classify_technical(run.get("status"), run.get("error"))
        diag = diagnosis_of(findings)
        outcome, detail = score(diag, technical, exp)
        notes = [f"source report: {path.parent.name}/{path.name}, attempt {i}/{len(runs)}"]
        if not transcript:
            notes.append("no transcript recorded: consulted evidence unknown")
        records.append(TrialRecord(
            trial_id=f"{window_id}-{path.stem[2:]}-a{i}", kind="legacy_recorded", window_id=window_id,
            scenario_id=scenario_id,
            config={"profile": "recorded (increment 1)", "llm": run.get("provider"), "model": run.get("model"),
                    "agent_version": run.get("agent_version"), "prompt_version": run.get("prompt_version")},
            agent_status=run.get("status"), stop_reason=run.get("stop_reason"), technical=technical,
            technical_detail=(run.get("error") or None),
            tools_called=[f"{c['function']['name']}({json.loads(c['function']['arguments'] or '{}').get('service', '')})"
                          for m in transcript if m.get("role") == "assistant" for c in (m.get("tool_calls") or [])],
            evidence=evidence_use(queries, scopes, deviating, transcript, cited, triage_ids, exp),
            diagnosis=diag, outcome=outcome, outcome_detail=detail,
            validation={"recorded": (report.get("validation") or {}).get("verdict") if i == len(runs) else None,
                        "v1": _verdict(findings, ledger, "v1"), "v2": _verdict(findings, ledger, "v2")},
            llm_calls=run["usage"]["llm_calls"], input_tokens=run["usage"]["input_tokens"],
            output_tokens=run["usage"]["output_tokens"], latency_ms=run["usage"]["duration_ms"],
            leak_hits=leak_check(scenario_id, ground_truth, transcript), notes=notes))
    return records
